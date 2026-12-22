package network

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const realityWindowSec = 30

// RealityServerConfig configures the active-probe-resistant REALITY listener.
type RealityServerConfig struct {
	Secret      string
	ShortID     string
	Dest        string   // e.g. "www.microsoft.com:443"
	ServerNames []string // optional SNI allowlist
	TLSConfig   *tls.Config
}

// RealityClientConfig configures the REALITY uTLS dialer.
type RealityClientConfig struct {
	SNI         string
	Fingerprint string
	Secret      string
	ShortID     string
	Fragment    bool
}

func computeRealitySessionID(secret, shortID string, clientRandom []byte, slot int64) []byte {
	mac := hmac.New(sha256.New, []byte("bh-reality-v1:"+secret))
	mac.Write([]byte(shortID))
	mac.Write([]byte{0})
	mac.Write(clientRandom)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], uint64(slot))
	mac.Write(sb[:])
	return mac.Sum(nil)
}

func verifyRealitySessionID(secret, shortID string, clientRandom, sessionID []byte, now time.Time) bool {
	if len(clientRandom) != 32 || len(sessionID) != 32 {
		return false
	}
	baseSlot := now.Unix() / realityWindowSec
	for delta := int64(-10); delta <= 10; delta++ {
		expected := computeRealitySessionID(secret, shortID, clientRandom, baseSlot+delta)
		if hmac.Equal(sessionID, expected) {
			return true
		}
	}
	return false
}

var realityAdaptiveMap sync.Map

func getRealityAdaptiveState(key string) *tlsAdaptiveState {
	v, _ := realityAdaptiveMap.LoadOrStore(key, &tlsAdaptiveState{sticky: -1})
	return v.(*tlsAdaptiveState)
}

// DialReality performs a uTLS handshake embedding the REALITY auth tag inside
// the TLS 1.3 ClientHello SessionID with automatic fragment -> no-fragment fallback.
func DialReality(ctx context.Context, rawConn net.Conn, cfg RealityClientConfig) (net.Conn, error) {
	sni := cfg.SNI
	if host, _, err := net.SplitHostPort(sni); err == nil && host != "" {
		sni = host
	}
	if sni == "" {
		sni = "www.cloudflare.com"
	}

	remoteKey := sni
	if rawConn != nil && rawConn.RemoteAddr() != nil {
		remoteKey = rawConn.RemoteAddr().String() + "|" + sni
	}
	st := getRealityAdaptiveState(remoteKey)
	st.mu.Lock()
	useFrag := cfg.Fragment
	mode := 0
	if !useFrag {
		mode = 1
	} else if st.sticky >= 0 && time.Since(st.stickyAt) < 10*time.Minute {
		mode = st.sticky
		useFrag = (mode == 0)
	} else {
		if st.sticky >= 0 {
			st.sticky = -1
		}
		mode = st.failCount % 2
		useFrag = (mode == 0)
	}
	st.mu.Unlock()

	targetConn := rawConn
	if useFrag {
		targetConn = &tlsRecordFragmentConn{Conn: rawConn}
	}

	uCfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	fp := strings.ToLower(strings.TrimSpace(cfg.Fingerprint))
	helloID := utls.HelloChrome_Auto
	switch fp {
	case "firefox":
		helloID = utls.HelloFirefox_Auto
	case "safari":
		helloID = utls.HelloSafari_Auto
	case "ios":
		helloID = utls.HelloIOS_Auto
	case "edge":
		helloID = utls.HelloEdge_Auto
	case "random", "randomized":
		helloID = utls.HelloRandomizedALPN
	}

	var uConn *utls.UConn
	if helloID != utls.HelloRandomizedALPN {
		if spec, serr := utls.UTLSIdToSpec(helloID); serr == nil {
			for _, ext := range spec.Extensions {
				if ks, ok := ext.(*utls.KeyShareExtension); ok {
					compact := make([]utls.KeyShare, 0, len(ks.KeyShares))
					hasX := false
					for _, sh := range ks.KeyShares {
						switch sh.Group {
						case utls.GREASE_PLACEHOLDER, utls.CurveP256, utls.CurveP384:
							compact = append(compact, sh)
						case utls.X25519:
							compact = append(compact, sh)
							hasX = true
						}
					}
					if !hasX {
						compact = append(compact, utls.KeyShare{Group: utls.X25519})
					}
					ks.KeyShares = compact
				}
				if sc, ok := ext.(*utls.SupportedCurvesExtension); ok {
					compact := make([]utls.CurveID, 0, len(sc.Curves))
					hasX := false
					for _, cid := range sc.Curves {
						switch cid {
						case utls.GREASE_PLACEHOLDER, utls.CurveP256, utls.CurveP384, utls.CurveP521:
							compact = append(compact, cid)
						case utls.X25519:
							compact = append(compact, cid)
							hasX = true
						}
					}
					if !hasX {
						compact = append(compact, utls.X25519)
					}
					sc.Curves = compact
				}
			}
			uConn = utls.UClient(targetConn, uCfg, utls.HelloCustom)
			if aerr := uConn.ApplyPreset(&spec); aerr != nil {
				uConn = utls.UClient(targetConn, uCfg, helloID)
			}
		}
	}
	if uConn == nil {
		uConn = utls.UClient(targetConn, uCfg, helloID)
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("reality: build handshake failed: %w", err)
	}
	if len(uConn.HandshakeState.Hello.Random) != 32 {
		rawConn.Close()
		return nil, errors.New("reality: missing 32-byte client random")
	}

	slot := time.Now().Unix() / realityWindowSec
	uConn.HandshakeState.Hello.SessionId = computeRealitySessionID(
		cfg.Secret,
		cfg.ShortID,
		uConn.HandshakeState.Hello.Random,
		slot,
	)
	if err := uConn.MarshalClientHello(); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("reality: marshal ClientHello failed: %w", err)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		st.mu.Lock()
		st.failCount++
		if st.sticky == mode {
			st.sticky = -1
		}
		st.mu.Unlock()
		rawConn.Close()
		return nil, fmt.Errorf("reality: TLS handshake failed: %w", err)
	}
	st.mu.Lock()
	st.failCount = 0
	st.sticky = mode
	st.stickyAt = time.Now()
	st.mu.Unlock()
	return uConn, nil
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

type parsedClientHello struct {
	ClientRandom []byte
	SessionID    []byte
	SNI          string
}

func readAndParseClientHello(conn net.Conn, timeout time.Duration) ([]byte, *parsedClientHello, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var raw bytes.Buffer
	var hsPayload bytes.Buffer
	expectedHSLen := -1

	for records := 0; records < 128; records++ {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return raw.Bytes(), nil, err
		}
		raw.Write(hdr[:])

		if hdr[0] != 0x16 || hdr[1] != 0x03 {
			return raw.Bytes(), nil, errors.New("not a TLS handshake record")
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > 16384 {
			return raw.Bytes(), nil, errors.New("invalid TLS record length")
		}

		body := make([]byte, recLen)
		n, err := io.ReadFull(conn, body)
		if err != nil {
			if n > 0 {
				raw.Write(body[:n])
			}
			return raw.Bytes(), nil, err
		}
		raw.Write(body)
		hsPayload.Write(body)

		b := hsPayload.Bytes()
		if expectedHSLen < 0 && len(b) >= 4 {
			if b[0] != 0x01 {
				return raw.Bytes(), nil, errors.New("not a ClientHello")
			}
			expectedHSLen = 4 + (int(b[1])<<16 | int(b[2])<<8 | int(b[3]))
			if expectedHSLen > 32768 {
				return raw.Bytes(), nil, errors.New("ClientHello too large")
			}
		}
		if expectedHSLen > 0 && hsPayload.Len() >= expectedHSLen {
			ch, err := parseClientHelloBytes(hsPayload.Bytes()[:expectedHSLen])
			return raw.Bytes(), ch, err
		}
	}
	return raw.Bytes(), nil, errors.New("ClientHello fragmented across too many records")
}

func parseClientHelloBytes(b []byte) (*parsedClientHello, error) {
	if len(b) < 39 || b[0] != 0x01 {
		return nil, errors.New("truncated ClientHello")
	}
	out := &parsedClientHello{
		ClientRandom: append([]byte(nil), b[6:38]...),
	}
	pos := 38
	sidLen := int(b[pos])
	pos++
	if pos+sidLen > len(b) {
		return nil, errors.New("truncated SessionID")
	}
	out.SessionID = append([]byte(nil), b[pos:pos+sidLen]...)
	pos += sidLen

	if pos+2 > len(b) {
		return out, nil
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(b) {
		return out, nil
	}
	compLen := int(b[pos])
	pos += 1 + compLen
	if pos+2 > len(b) {
		return out, nil
	}
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(b) {
		extEnd = len(b)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(b[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			listLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
			if listLen >= 3 && pos+2+listLen <= pos+extLen && b[pos+2] == 0x00 {
				nameLen := int(binary.BigEndian.Uint16(b[pos+3 : pos+5]))
				if pos+5+nameLen <= pos+extLen {
					out.SNI = string(b[pos+5 : pos+5+nameLen])
				}
			}
		}
		pos += extLen
	}
	return out, nil
}

// RealityListener intercepts incoming TCP connections, authenticates REALITY
// ClientHellos, and transparently proxies unauthorized probes to RealityDest.
type RealityListener struct {
	raw         net.Listener
	cfg         RealityServerConfig
	ctx         context.Context
	cancel      context.CancelFunc
	acceptCh    chan net.Conn
	hsSem       chan struct{}
	fallbackSem chan struct{}
	replayMu    sync.Mutex
	seenReplay  map[[32]byte]int64
}

func ListenReality(parentCtx context.Context, raw net.Listener, cfg RealityServerConfig) *RealityListener {
	ctx, cancel := context.WithCancel(parentCtx)
	rl := &RealityListener{
		raw:         raw,
		cfg:         cfg,
		ctx:         ctx,
		cancel:      cancel,
		acceptCh:    make(chan net.Conn, 128),
		hsSem:       make(chan struct{}, 128),
		fallbackSem: make(chan struct{}, 64),
		seenReplay:  make(map[[32]byte]int64),
	}
	go rl.acceptLoop()
	go rl.pruneReplayLoop()
	return rl
}

func (rl *RealityListener) pruneReplayLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-rl.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Unix() - realityWindowSec*12
			rl.replayMu.Lock()
			for k, ts := range rl.seenReplay {
				if ts < cutoff {
					delete(rl.seenReplay, k)
				}
			}
			rl.replayMu.Unlock()
		}
	}
}

func (rl *RealityListener) checkAndMarkReplay(sid []byte) bool {
	if len(sid) != 32 {
		return false
	}
	var key [32]byte
	copy(key[:], sid)
	rl.replayMu.Lock()
	defer rl.replayMu.Unlock()
	if _, exists := rl.seenReplay[key]; exists {
		return false
	}
	rl.seenReplay[key] = time.Now().Unix()
	return true
}

func (rl *RealityListener) sniAllowed(sni string) bool {
	if len(rl.cfg.ServerNames) == 0 {
		return true
	}
	for _, allowed := range rl.cfg.ServerNames {
		if strings.EqualFold(strings.TrimSpace(allowed), strings.TrimSpace(sni)) {
			return true
		}
	}
	return false
}

func (rl *RealityListener) acceptLoop() {
	for {
		conn, err := rl.raw.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || rl.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case rl.hsSem <- struct{}{}:
			go rl.handleIncoming(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (rl *RealityListener) handleIncoming(conn net.Conn) {
	hsReleased := false
	releaseHS := func() {
		if !hsReleased {
			hsReleased = true
			<-rl.hsSem
		}
	}
	defer releaseHS()

	rawBytes, ch, err := readAndParseClientHello(conn, 6*time.Second)
	authed := err == nil &&
		ch != nil &&
		rl.sniAllowed(ch.SNI) &&
		verifyRealitySessionID(rl.cfg.Secret, rl.cfg.ShortID, ch.ClientRandom, ch.SessionID, time.Now()) &&
		rl.checkAndMarkReplay(ch.SessionID)

	if !authed {
		// Release handshake slot BEFORE fallback proxying so scanner probes cannot DoS real clients.
		releaseHS()
		select {
		case rl.fallbackSem <- struct{}{}:
			defer func() { <-rl.fallbackSem }()
			rl.proxyToDest(conn, rawBytes)
		default:
			_ = conn.Close()
		}
		return
	}

	pConn := &prefixConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(rawBytes), conn),
	}
	tlsConn := tls.Server(pConn, rl.cfg.TLSConfig)
	hsCtx, cancel := context.WithTimeout(rl.ctx, 10*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		tlsConn.Close()
		return
	}

	select {
	case rl.acceptCh <- tlsConn:
	case <-rl.ctx.Done():
		tlsConn.Close()
	}
}

func (rl *RealityListener) proxyToDest(clientConn net.Conn, initialBytes []byte) {
	defer clientConn.Close()
	dest := strings.TrimSpace(rl.cfg.Dest)
	if dest == "" {
		return
	}
	if _, _, err := net.SplitHostPort(dest); err != nil {
		dest = net.JoinHostPort(dest, "443")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	destConn, err := dialer.DialContext(rl.ctx, "tcp", dest)
	if err != nil {
		return
	}
	defer destConn.Close()

	_ = clientConn.SetDeadline(time.Now().Add(30 * time.Second))
	_ = destConn.SetDeadline(time.Now().Add(30 * time.Second))
	if len(initialBytes) > 0 {
		if _, err := destConn.Write(initialBytes); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(destConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, destConn)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-rl.ctx.Done():
	}
}

func (rl *RealityListener) Accept() (net.Conn, error) {
	select {
	case c := <-rl.acceptCh:
		return c, nil
	case <-rl.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (rl *RealityListener) Close() error {
	rl.cancel()
	return rl.raw.Close()
}

func (rl *RealityListener) Addr() net.Addr {
	return rl.raw.Addr()
}
