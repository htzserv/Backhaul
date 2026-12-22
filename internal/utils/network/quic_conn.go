package network

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
)

func defaultQUICConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod:                15 * time.Second,
		MaxIdleTimeout:                 60 * time.Second,
		MaxIncomingStreams:             256,
		InitialStreamReceiveWindow:     512 * 1024,
		MaxStreamReceiveWindow:         6 * 1024 * 1024,
		InitialConnectionReceiveWindow: 1024 * 1024,
		MaxConnectionReceiveWindow:     15 * 1024 * 1024,
	}
}

type quicStreamConn struct {
	stream    quic.Stream
	conn      quic.Connection
	closeConn bool
	closeOnce sync.Once
}

func (q *quicStreamConn) Read(p []byte) (int, error)  { return q.stream.Read(p) }
func (q *quicStreamConn) Write(p []byte) (int, error) { return q.stream.Write(p) }
func (q *quicStreamConn) Close() error {
	var err error
	q.closeOnce.Do(func() {
		q.stream.CancelRead(0)
		q.stream.CancelWrite(0)
		err = q.stream.Close()
		if q.closeConn && q.conn != nil {
			_ = q.conn.CloseWithError(0, "closed")
		}
	})
	return err
}
func (q *quicStreamConn) LocalAddr() net.Addr                { return q.conn.LocalAddr() }
func (q *quicStreamConn) RemoteAddr() net.Addr               { return q.conn.RemoteAddr() }
func (q *quicStreamConn) SetDeadline(t time.Time) error      { return q.stream.SetDeadline(t) }
func (q *quicStreamConn) SetReadDeadline(t time.Time) error  { return q.stream.SetReadDeadline(t) }
func (q *quicStreamConn) SetWriteDeadline(t time.Time) error { return q.stream.SetWriteDeadline(t) }

type QUICServerConfig struct {
	BindAddr        string
	TLSConfig       *tls.Config
	PortHopRange    string
	PortHopInterval int
	Token           string
}

type QUICListener struct {
	listeners []*quic.Listener
	ctx       context.Context
	cancel    context.CancelFunc
	acceptCh  chan net.Conn
	primary   net.Addr
}

func ListenQUIC(parentCtx context.Context, cfg QUICServerConfig) (*QUICListener, error) {
	tlsCfg := cfg.TLSConfig.Clone()
	if len(tlsCfg.NextProtos) == 0 {
		tlsCfg.NextProtos = []string{"h3"}
	}
	tlsCfg.MinVersion = tls.VersionTLS13

	qCfg := defaultQUICConfig()
	ctx, cancel := context.WithCancel(parentCtx)
	ql := &QUICListener{
		ctx:      ctx,
		cancel:   cancel,
		acceptCh: make(chan net.Conn, 128),
	}

	addrs := []string{cfg.BindAddr}
	if lo, hi, ok := ParsePortHopRange(cfg.PortHopRange); ok {
		host, primaryPortStr, err := net.SplitHostPort(cfg.BindAddr)
		if err == nil {
			primaryPort, _ := strconv.Atoi(primaryPortStr)
			for p := lo; p <= hi; p++ {
				if p == primaryPort {
					continue
				}
				addrs = append(addrs, net.JoinHostPort(host, strconv.Itoa(p)))
			}
		}
	}

	for _, addr := range addrs {
		ln, err := quic.ListenAddr(addr, tlsCfg, qCfg)
		if err != nil {
			if len(ql.listeners) == 0 {
				cancel()
				return nil, fmt.Errorf("quic listen %s: %w", addr, err)
			}
			continue
		}
		if ql.primary == nil {
			ql.primary = ln.Addr()
		}
		ql.listeners = append(ql.listeners, ln)
		go ql.acceptConnLoop(ln)
	}

	return ql, nil
}

func (ql *QUICListener) acceptConnLoop(ln *quic.Listener) {
	for {
		conn, err := ln.Accept(ql.ctx)
		if err != nil {
			return
		}
		go ql.acceptStreamLoop(conn)
	}
}

func (ql *QUICListener) acceptStreamLoop(conn quic.Connection) {
	for {
		stream, err := conn.AcceptStream(ql.ctx)
		if err != nil {
			return
		}
		sc := &quicStreamConn{
			stream:    stream,
			conn:      conn,
			closeConn: false,
		}
		select {
		case ql.acceptCh <- sc:
		case <-ql.ctx.Done():
			_ = sc.Close()
			return
		}
	}
}

func (ql *QUICListener) Accept() (net.Conn, error) {
	select {
	case c := <-ql.acceptCh:
		return c, nil
	case <-ql.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (ql *QUICListener) Close() error {
	ql.cancel()
	for _, ln := range ql.listeners {
		_ = ln.Close()
	}
	return nil
}

func (ql *QUICListener) Addr() net.Addr {
	return ql.primary
}

type QUICClientConfig struct {
	RemoteAddr      string
	EdgeIP          string
	SNI             string
	Token           string
	PortHopRange    string
	PortHopInterval int
	DialTimeout     time.Duration
}

// QUICClient multiplexes multiple tunnel streams over a shared QUIC connection,
// automatically re-dialing if the connection drops or the port-hopping window rotates.
type QUICClient struct {
	cfg        QUICClientConfig
	dialMu     sync.Mutex
	mu         sync.Mutex
	conn       quic.Connection
	activeAddr string
	draining   []quic.Connection
}

func NewQUICClient(cfg QUICClientConfig) *QUICClient {
	return &QUICClient{cfg: cfg}
}

func (qc *QUICClient) Close() {
	qc.mu.Lock()
	c := qc.conn
	qc.conn = nil
	qc.activeAddr = ""
	oldList := qc.draining
	qc.draining = nil
	qc.mu.Unlock()
	if c != nil {
		_ = c.CloseWithError(0, "shutdown")
	}
	for _, dc := range oldList {
		if dc != nil && dc != c {
			_ = dc.CloseWithError(0, "shutdown")
		}
	}
}

func (qc *QUICClient) resolveTarget() (string, string, error) {
	host, port, err := net.SplitHostPort(qc.cfg.RemoteAddr)
	if err != nil {
		return "", "", fmt.Errorf("quic: invalid remote_addr: %w", err)
	}
	if qc.cfg.EdgeIP != "" {
		host = PickEdgeIP(qc.cfg.EdgeIP)
	}
	if lo, hi, ok := ParsePortHopRange(qc.cfg.PortHopRange); ok {
		hopPort := ActiveHopPort(qc.cfg.Token, lo, hi, qc.cfg.PortHopInterval, time.Now())
		port = strconv.Itoa(hopPort)
	}
	sni := qc.cfg.SNI
	if sni == "" {
		sni = "www.cloudflare.com"
	}
	return net.JoinHostPort(host, port), sni, nil
}

func (qc *QUICClient) Dial(ctx context.Context) (net.Conn, error) {
	dialCtx := ctx
	var cancel context.CancelFunc
	if qc.cfg.DialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, qc.cfg.DialTimeout)
		defer cancel()
	}

	// Fast path: reuse healthy existing QUIC connection without killing live streams.
	qc.mu.Lock()
	cur := qc.conn
	qc.mu.Unlock()
	if cur != nil && cur.Context().Err() == nil {
		if stream, serr := cur.OpenStreamSync(dialCtx); serr == nil {
			return &quicStreamConn{stream: stream, conn: cur, closeConn: false}, nil
		}
	}

	// Serialize redials so concurrent pool workers don't dial simultaneously and overwrite each other.
	qc.dialMu.Lock()
	defer qc.dialMu.Unlock()

	qc.mu.Lock()
	cur = qc.conn
	qc.mu.Unlock()
	if cur != nil && cur.Context().Err() == nil {
		if stream, serr := cur.OpenStreamSync(dialCtx); serr == nil {
			return &quicStreamConn{stream: stream, conn: cur, closeConn: false}, nil
		}
	}

	targetAddr, sni, err := qc.resolveTarget()
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3"},
	}
	newConn, err := quic.DialAddr(dialCtx, targetAddr, tlsCfg, defaultQUICConfig())
	if err != nil {
		return nil, err
	}
	stream, err := newConn.OpenStreamSync(dialCtx)
	if err != nil {
		_ = newConn.CloseWithError(0, "open stream failed")
		return nil, err
	}
	qc.mu.Lock()
	old := qc.conn
	qc.conn = newConn
	qc.activeAddr = targetAddr
	// Prune dead draining connections and let old drain gracefully instead of nuking live streams.
	kept := qc.draining[:0]
	for _, dc := range qc.draining {
		if dc != nil && dc.Context().Err() == nil {
			kept = append(kept, dc)
		}
	}
	if old != nil && old != newConn && old.Context().Err() == nil {
		kept = append(kept, old)
	}
	qc.draining = kept
	qc.mu.Unlock()
	return &quicStreamConn{stream: stream, conn: newConn, closeConn: false}, nil
}

func DialQUIC(ctx context.Context, cfg QUICClientConfig) (net.Conn, error) {
	host, port, err := net.SplitHostPort(cfg.RemoteAddr)
	if err != nil {
		return nil, fmt.Errorf("quic: invalid remote_addr: %w", err)
	}
	if cfg.EdgeIP != "" {
		host = PickEdgeIP(cfg.EdgeIP)
	}
	if lo, hi, ok := ParsePortHopRange(cfg.PortHopRange); ok {
		hopPort := ActiveHopPort(cfg.Token, lo, hi, cfg.PortHopInterval, time.Now())
		port = strconv.Itoa(hopPort)
	}
	targetAddr := net.JoinHostPort(host, port)

	sni := cfg.SNI
	if sni == "" {
		sni = "www.cloudflare.com"
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3"},
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if cfg.DialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, cfg.DialTimeout)
		defer cancel()
	}

	conn, err := quic.DialAddr(dialCtx, targetAddr, tlsCfg, defaultQUICConfig())
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(dialCtx)
	if err != nil {
		_ = conn.CloseWithError(0, "open stream failed")
		return nil, err
	}
	return &quicStreamConn{
		stream:    stream,
		conn:      conn,
		closeConn: true,
	}, nil
}
