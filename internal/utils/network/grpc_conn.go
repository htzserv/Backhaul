package network

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const grpcMaxFrameSize = 64 * 1024

type grpcDummyAddr string

func (a grpcDummyAddr) Network() string { return "grpc" }
func (a grpcDummyAddr) String() string  { return string(a) }

func writeGRPCFrame(w io.Writer, p []byte) error {
	for len(p) > 0 {
		chunk := p
		if len(chunk) > grpcMaxFrameSize {
			chunk = chunk[:grpcMaxFrameSize]
		}
		buf := make([]byte, 5+len(chunk))
		buf[0] = 0x00
		binary.BigEndian.PutUint32(buf[1:5], uint32(len(chunk)))
		copy(buf[5:], chunk)
		if _, err := w.Write(buf); err != nil {
			return err
		}
		p = p[len(chunk):]
	}
	return nil
}

type grpcFrameReader struct {
	r   io.Reader
	buf []byte
}

func (g *grpcFrameReader) Read(p []byte) (int, error) {
	if len(g.buf) > 0 {
		n := copy(p, g.buf)
		g.buf = g.buf[n:]
		return n, nil
	}
	var hdr [5]byte
	if _, err := io.ReadFull(g.r, hdr[:]); err != nil {
		return 0, err
	}
	msgLen := int(binary.BigEndian.Uint32(hdr[1:5]))
	if msgLen == 0 {
		return 0, nil
	}
	if msgLen > 4*1024*1024 {
		return 0, fmt.Errorf("grpc: frame too large (%d)", msgLen)
	}
	frame := make([]byte, msgLen)
	if _, err := io.ReadFull(g.r, frame); err != nil {
		return 0, err
	}
	n := copy(p, frame)
	if n < len(frame) {
		g.buf = append(g.buf[:0], frame[n:]...)
	}
	return n, nil
}

type grpcServerStreamConn struct {
	readMu     sync.Mutex
	fr         grpcFrameReader
	body       io.ReadCloser
	writeMu    sync.Mutex
	w          http.ResponseWriter
	flusher    http.Flusher
	closed     bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *grpcServerStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.fr.Read(p)
}

func (c *grpcServerStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if err := writeGRPCFrame(c.w, p); err != nil {
		return 0, err
	}
	c.flusher.Flush()
	return len(p), nil
}

func (c *grpcServerStreamConn) Close() error {
	c.writeMu.Lock()
	c.closed = true
	c.writeMu.Unlock()
	c.closeOnce.Do(func() {
		close(c.closeCh)
		_ = c.body.Close()
	})
	return nil
}

func (c *grpcServerStreamConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *grpcServerStreamConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *grpcServerStreamConn) SetDeadline(t time.Time) error      { return nil }
func (c *grpcServerStreamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *grpcServerStreamConn) SetWriteDeadline(t time.Time) error { return nil }

type GRPCServerConfig struct {
	ServiceName  string
	Token        string
	FallbackAddr string
	TLSConfig    *tls.Config
}

type GRPCListener struct {
	raw      net.Listener
	srv      *http.Server
	ctx      context.Context
	cancel   context.CancelFunc
	acceptCh chan net.Conn
}

func ListenGRPC(parentCtx context.Context, raw net.Listener, cfg GRPCServerConfig) (*GRPCListener, error) {
	serviceName := strings.Trim(strings.TrimSpace(cfg.ServiceName), "/")
	if serviceName == "" {
		serviceName = "backhaul.v1.Tunnel"
	}
	expectedPath := "/" + serviceName + "/Tun"

	var fallbackProxy http.Handler
	if fb := strings.TrimSpace(cfg.FallbackAddr); fb != "" {
		if !strings.HasPrefix(fb, "http://") && !strings.HasPrefix(fb, "https://") {
			fb = "http://" + fb
		}
		if u, err := url.Parse(fb); err == nil {
			fallbackProxy = httputil.NewSingleHostReverseProxy(u)
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	gl := &GRPCListener{
		raw:      raw,
		ctx:      ctx,
		cancel:   cancel,
		acceptCh: make(chan net.Conn, 128),
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != expectedPath ||
			!strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/grpc") ||
			(cfg.Token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Grpc-Token")), []byte(cfg.Token)) != 1) {
			if fallbackProxy != nil {
				fallbackProxy.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Encoding", "identity")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		sc := &grpcServerStreamConn{
			fr:         grpcFrameReader{r: r.Body},
			body:       r.Body,
			w:          w,
			flusher:    flusher,
			closeCh:    make(chan struct{}),
			localAddr:  raw.Addr(),
			remoteAddr: grpcDummyAddr(r.RemoteAddr),
		}

		select {
		case gl.acceptCh <- sc:
		case <-ctx.Done():
			_ = sc.Close()
			return
		case <-r.Context().Done():
			_ = sc.Close()
			return
		}

		select {
		case <-sc.closeCh:
		case <-r.Context().Done():
			_ = sc.Close()
		case <-ctx.Done():
			_ = sc.Close()
		}
	})

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := http2.ConfigureServer(httpSrv, &http2.Server{
		MaxConcurrentStreams: 256,
		IdleTimeout:          60 * time.Second,
	}); err != nil {
		cancel()
		return nil, err
	}
	gl.srv = httpSrv

	ln := raw
	if cfg.TLSConfig != nil {
		ln = tls.NewListener(raw, cfg.TLSConfig)
	}
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	go func() {
		<-ctx.Done()
		_ = httpSrv.Close()
	}()
	return gl, nil
}

func (gl *GRPCListener) Accept() (net.Conn, error) {
	select {
	case c := <-gl.acceptCh:
		return c, nil
	case <-gl.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (gl *GRPCListener) Close() error {
	gl.cancel()
	if gl.srv != nil {
		_ = gl.srv.Close()
	}
	return gl.raw.Close()
}

func (gl *GRPCListener) Addr() net.Addr {
	return gl.raw.Addr()
}

type grpcClientStreamConn struct {
	readMu     sync.Mutex
	fr         grpcFrameReader
	respBody   io.ReadCloser
	writeMu    sync.Mutex
	pw         *io.PipeWriter
	cancel     context.CancelFunc
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *grpcClientStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.fr.Read(p)
}

func (c *grpcClientStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := writeGRPCFrame(c.pw, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *grpcClientStreamConn) Close() error {
	_ = c.pw.Close()
	if c.cancel != nil {
		c.cancel()
	}
	if c.respBody != nil {
		_ = c.respBody.Close()
	}
	return nil
}

func (c *grpcClientStreamConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *grpcClientStreamConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *grpcClientStreamConn) SetDeadline(t time.Time) error      { return nil }
func (c *grpcClientStreamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *grpcClientStreamConn) SetWriteDeadline(t time.Time) error { return nil }

type GRPCClientConfig struct {
	RemoteAddr      string
	EdgeIP          string
	SNI             string
	Authority       string
	ServiceName     string
	Token           string
	UTLSFingerprint string
	TLSFragment     bool
	DialTimeout     time.Duration
	KeepAlive       time.Duration
	Nodelay         bool
	SO_RCVBUF       int
	SO_SNDBUF       int
	MSS             int
}

// GRPCClient reuses a single multiplexed HTTP/2 transport across all gRPC tunnel streams.
type GRPCClient struct {
	cfg         GRPCClientConfig
	sni         string
	authority   string
	serviceName string
	tr          *http2.Transport
}

func NewGRPCClient(cfg GRPCClientConfig) *GRPCClient {
	sni := cfg.SNI
	if sni == "" {
		if h, _, err := net.SplitHostPort(cfg.RemoteAddr); err == nil {
			sni = h
		} else {
			sni = "www.cloudflare.com"
		}
	}
	authority := cfg.Authority
	if authority == "" {
		authority = sni
	}
	serviceName := strings.Trim(strings.TrimSpace(cfg.ServiceName), "/")
	if serviceName == "" {
		serviceName = "backhaul.v1.Tunnel"
	}
	gc := &GRPCClient{
		cfg:         cfg,
		sni:         sni,
		authority:   authority,
		serviceName: serviceName,
	}
	gc.tr = &http2.Transport{
		AllowHTTP:       false,
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     15 * time.Second,
		DialTLSContext: func(dctx context.Context, networkName, addr string, _ *tls.Config) (net.Conn, error) {
			dialAddr := cfg.RemoteAddr
			if cfg.EdgeIP != "" {
				_, port, err := net.SplitHostPort(cfg.RemoteAddr)
				if err != nil {
					return nil, fmt.Errorf("grpc: invalid remote_addr: %w", err)
				}
				dialAddr = net.JoinHostPort(PickEdgeIP(cfg.EdgeIP), port)
			}
			rawConn, err := TcpDialer(dctx, dialAddr, "", cfg.DialTimeout, cfg.KeepAlive, cfg.Nodelay, 1, cfg.SO_RCVBUF, cfg.SO_SNDBUF, cfg.MSS)
			if err != nil {
				return nil, err
			}
			return DialUTLSFragmented(dctx, rawConn, sni, cfg.UTLSFingerprint, []string{"h2"}, cfg.TLSFragment)
		},
	}
	return gc
}

func (g *GRPCClient) CloseIdleConnections() {
	if g != nil && g.tr != nil {
		g.tr.CloseIdleConnections()
	}
}

func (g *GRPCClient) Dial(ctx context.Context) (net.Conn, error) {
	pr, pw := io.Pipe()
	streamCtx, streamCancel := context.WithCancel(ctx)
	reqURL := fmt.Sprintf("https://%s/%s/Tun", g.authority, g.serviceName)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, reqURL, pr)
	if err != nil {
		streamCancel()
		_ = pw.Close()
		return nil, err
	}
	req.Host = g.authority
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.64.0")
	if g.cfg.Token != "" {
		req.Header.Set("X-Grpc-Token", g.cfg.Token)
	}

	type respRes struct {
		resp *http.Response
		err  error
	}
	resCh := make(chan respRes, 1)
	go func() {
		resp, err := g.tr.RoundTrip(req)
		resCh <- respRes{resp, err}
	}()

	timeout := g.cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		streamCancel()
		_ = pw.Close()
		return nil, ctx.Err()
	case <-timer.C:
		streamCancel()
		_ = pw.Close()
		return nil, errors.New("grpc: dial timed out")
	case res := <-resCh:
		if res.err != nil {
			streamCancel()
			_ = pw.Close()
			return nil, res.err
		}
		if res.resp.StatusCode != http.StatusOK {
			_ = res.resp.Body.Close()
			streamCancel()
			_ = pw.Close()
			return nil, fmt.Errorf("grpc: unexpected HTTP status %d", res.resp.StatusCode)
		}
		return &grpcClientStreamConn{
			fr:         grpcFrameReader{r: res.resp.Body},
			respBody:   res.resp.Body,
			pw:         pw,
			cancel:     streamCancel,
			localAddr:  grpcDummyAddr("local"),
			remoteAddr: grpcDummyAddr(g.cfg.RemoteAddr),
		}, nil
	}
}

func DialGRPC(ctx context.Context, cfg GRPCClientConfig) (net.Conn, error) {
	return NewGRPCClient(cfg).Dial(ctx)
}
