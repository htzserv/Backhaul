package network

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

func LoadOrGenerateTLSConfig(certFile, keyFile, commonName string, nextProtos []string) (*tls.Config, error) {
	var cert tls.Certificate
	var err error

	if certFile != "" && keyFile != "" {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
	} else {
		if commonName == "" {
			commonName = "www.cloudflare.com"
		}
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
		serialNumber, err := rand.Int(rand.Reader, serialLimit)
		if err != nil {
			return nil, err
		}
		tmpl := x509.Certificate{
			SerialNumber: serialNumber,
			Subject: pkix.Name{
				CommonName:   commonName,
				Organization: []string{"Web Services"},
			},
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              []string{commonName},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		}
		derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
		if err != nil {
			return nil, err
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
		keyBytes, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return nil, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
		cert, err = tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if len(nextProtos) > 0 {
		cfg.NextProtos = nextProtos
	}
	return cfg, nil
}

func BuildClientTLSConfig(sni string, nextProtos []string) *tls.Config {
	if host, _, err := net.SplitHostPort(sni); err == nil {
		sni = host
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
	}
	if len(nextProtos) > 0 {
		cfg.NextProtos = nextProtos
	}
	return cfg
}

func DialUTLS(ctx context.Context, rawConn net.Conn, sni, fingerprint string, nextProtos []string) (net.Conn, error) {
	if host, _, err := net.SplitHostPort(sni); err == nil {
		sni = host
	}
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "none" || fp == "go" || fp == "stdlib" {
		tlsConn := tls.Client(rawConn, BuildClientTLSConfig(sni, nextProtos))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, fmt.Errorf("TLS handshake failed: %w", err)
		}
		return tlsConn, nil
	}

	uCfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         nextProtos,
	}

	var uConn *utls.UConn
	if fp == "random" || fp == "randomized" {
		uConn = utls.UClient(rawConn, uCfg, utls.HelloRandomizedALPN)
	} else {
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
		}
		spec, err := utls.UTLSIdToSpec(helloID)
		if err == nil {
			hasH2 := false
			for _, p := range nextProtos {
				if p == "h2" {
					hasH2 = true
					break
				}
			}
			alpnSet := false
			filtered := make([]utls.TLSExtension, 0, len(spec.Extensions))
			for _, ext := range spec.Extensions {
				if len(nextProtos) > 0 && !hasH2 {
					if _, isALPS := ext.(*utls.ApplicationSettingsExtension); isALPS {
						continue
					}
				}
				if ks, ok := ext.(*utls.KeyShareExtension); ok {
					compactShares := make([]utls.KeyShare, 0, len(ks.KeyShares))
					hasX25519 := false
					for _, share := range ks.KeyShares {
						switch share.Group {
						case utls.GREASE_PLACEHOLDER, utls.CurveP256, utls.CurveP384:
							compactShares = append(compactShares, share)
						case utls.X25519:
							compactShares = append(compactShares, share)
							hasX25519 = true
						}
					}
					if !hasX25519 {
						compactShares = append(compactShares, utls.KeyShare{Group: utls.X25519})
					}
					ks.KeyShares = compactShares
				}
				if sc, ok := ext.(*utls.SupportedCurvesExtension); ok {
					compactCurves := make([]utls.CurveID, 0, len(sc.Curves))
					hasX25519 := false
					for _, cid := range sc.Curves {
						switch cid {
						case utls.GREASE_PLACEHOLDER, utls.CurveP256, utls.CurveP384, utls.CurveP521:
							compactCurves = append(compactCurves, cid)
						case utls.X25519:
							compactCurves = append(compactCurves, cid)
							hasX25519 = true
						}
					}
					if !hasX25519 {
						compactCurves = append(compactCurves, utls.X25519)
					}
					sc.Curves = compactCurves
				}
				if len(nextProtos) > 0 {
					if alpn, ok := ext.(*utls.ALPNExtension); ok {
						alpn.AlpnProtocols = nextProtos
						alpnSet = true
					}
				}
				filtered = append(filtered, ext)
			}
			if len(nextProtos) > 0 && !alpnSet {
				filtered = append(filtered, &utls.ALPNExtension{AlpnProtocols: nextProtos})
			}
			spec.Extensions = filtered
			uConn = utls.UClient(rawConn, uCfg, utls.HelloCustom)
			if err := uConn.ApplyPreset(&spec); err != nil {
				uConn = utls.UClient(rawConn, uCfg, utls.HelloRandomizedALPN)
			}
		} else {
			uConn = utls.UClient(rawConn, uCfg, utls.HelloRandomizedALPN)
		}
	}

	if err := uConn.HandshakeContext(ctx); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("uTLS handshake failed: %w", err)
	}
	return uConn, nil
}

// findClientHelloSNISplit locates the midpoint of the SNI hostname inside a TLS ClientHello
// handshake payload so fragmentation cleanly bisects the SNI across 2-3 records instead of
// generating 50+ micro-records for post-quantum Chrome ClientHellos.
func findClientHelloSNISplit(payload []byte) (int, bool) {
	if len(payload) < 44 || payload[0] != 0x01 {
		return 0, false
	}
	pos := 38
	sidLen := int(payload[pos])
	pos += 1 + sidLen
	if pos+2 > len(payload) {
		return 0, false
	}
	csLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(payload) {
		return 0, false
	}
	compLen := int(payload[pos])
	pos += 1 + compLen
	if pos+2 > len(payload) {
		return 0, false
	}
	extTotal := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(payload) {
		extEnd = len(payload)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(payload[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 7 {
			nameLen := int(binary.BigEndian.Uint16(payload[pos+3 : pos+5]))
			if nameLen >= 2 && pos+5+nameLen <= pos+extLen {
				return pos + 5 + (nameLen / 2), true
			}
		}
		pos += extLen
	}
	return 0, false
}

// tlsRecordFragmentConn splits the initial TLS ClientHello handshake record
// into 2-3 standard RFC-5246/8446 TLS handshake records cutting precisely across
// the SNI extension with small random delays so SNI-reading DPIs cannot parse it,
// while staying fast and compatible with post-quantum ClientHellos and REALITY.
type tlsRecordFragmentConn struct {
	net.Conn
	firstWriteDone bool
}

func (f *tlsRecordFragmentConn) Write(p []byte) (int, error) {
	if f.firstWriteDone || len(p) <= 40 {
		f.firstWriteDone = true
		return f.Conn.Write(p)
	}
	f.firstWriteDone = true

	// Check if p begins with a complete TLS Handshake record (0x16, major, minor, lenHi, lenLo)
	if p[0] == 0x16 && len(p) >= 5 {
		recLen := int(binary.BigEndian.Uint16(p[3:5]))
		if recLen > 0 && 5+recLen <= len(p) {
			major, minor := p[1], p[2]
			payload := p[5 : 5+recLen]
			tail := p[5+recLen:]

			var cuts []int
			if sniMid, ok := findClientHelloSNISplit(payload); ok && sniMid > 1 && sniMid < len(payload) {
				// Split once early (pre-SNI header) and once right in the middle of the SNI hostname
				firstCut := 24 + mrand.Intn(17) // 24..40 bytes
				if firstCut < sniMid-4 {
					cuts = []int{firstCut, sniMid, len(payload)}
				} else {
					cuts = []int{sniMid, len(payload)}
				}
			} else if len(payload) > 120 {
				c1 := 32 + mrand.Intn(17)
				c2 := c1 + 48 + mrand.Intn(33)
				if c2 < len(payload) {
					cuts = []int{c1, c2, len(payload)}
				} else {
					cuts = []int{c1, len(payload)}
				}
			} else {
				cuts = []int{len(payload) / 2, len(payload)}
			}

			offset := 0
			for i, end := range cuts {
				if end <= offset {
					continue
				}
				chunk := payload[offset:end]
				rec := make([]byte, 5+len(chunk))
				rec[0] = 0x16
				rec[1] = major
				rec[2] = minor
				binary.BigEndian.PutUint16(rec[3:5], uint16(len(chunk)))
				copy(rec[5:], chunk)

				if _, err := f.Conn.Write(rec); err != nil {
					return offset, err
				}
				offset = end
				if i < len(cuts)-1 {
					time.Sleep(time.Duration(2+mrand.Intn(4)) * time.Millisecond)
				}
			}
			if len(tail) > 0 {
				if _, err := f.Conn.Write(tail); err != nil {
					return 5 + recLen, err
				}
			}
			return len(p), nil
		}
	}

	// Fallback TCP-level split if not a single TLS handshake record
	splitAt := 16 + mrand.Intn(24)
	if splitAt >= len(p) {
		splitAt = len(p) / 2
	}
	n1, err := f.Conn.Write(p[:splitAt])
	if err != nil {
		return n1, err
	}
	time.Sleep(2 * time.Millisecond)
	n2, err := f.Conn.Write(p[splitAt:])
	return n1 + n2, err
}

type tlsAdaptiveState struct {
	mu        sync.Mutex
	failCount int
	sticky    int // -1 = none, 0 = requested, 1 = no-fragment uTLS, 2 = stdlib TLS
	stickyAt  time.Time
}

var tlsAdaptiveMap sync.Map

func getTLSAdaptiveState(key string) *tlsAdaptiveState {
	v, _ := tlsAdaptiveMap.LoadOrStore(key, &tlsAdaptiveState{sticky: -1})
	return v.(*tlsAdaptiveState)
}

func DialUTLSFragmented(ctx context.Context, rawConn net.Conn, sni, fingerprint string, nextProtos []string, fragment bool) (net.Conn, error) {
	remoteKey := sni
	if rawConn != nil && rawConn.RemoteAddr() != nil {
		remoteKey = rawConn.RemoteAddr().String() + "|" + sni
	}
	st := getTLSAdaptiveState(remoteKey)
	st.mu.Lock()
	mode := 0
	if st.sticky >= 0 && time.Since(st.stickyAt) < 10*time.Minute {
		mode = st.sticky
	} else {
		if st.sticky >= 0 {
			st.sticky = -1
		}
		if fragment {
			mode = st.failCount % 3
		} else if st.failCount%2 == 1 {
			mode = 2
		}
	}
	st.mu.Unlock()

	var conn net.Conn
	var err error
	switch mode {
	case 0:
		if fragment {
			conn, err = DialUTLS(ctx, &tlsRecordFragmentConn{Conn: rawConn}, sni, fingerprint, nextProtos)
		} else {
			conn, err = DialUTLS(ctx, rawConn, sni, fingerprint, nextProtos)
		}
	case 1:
		conn, err = DialUTLS(ctx, rawConn, sni, fingerprint, nextProtos)
	default:
		conn, err = DialUTLS(ctx, rawConn, sni, "stdlib", nextProtos)
	}

	st.mu.Lock()
	if err == nil {
		st.failCount = 0
		st.sticky = mode
		st.stickyAt = time.Now()
	} else {
		st.failCount++
		if st.sticky == mode {
			st.sticky = -1
		}
	}
	st.mu.Unlock()
	return conn, err
}


var edgePickCounter atomic.Uint64

// PickEdgeIP selects the next clean edge IP from a single or comma-separated list in round-robin order.
func PickEdgeIP(edgeSpec string) string {
	edgeSpec = strings.TrimSpace(edgeSpec)
	if edgeSpec == "" {
		return ""
	}
	if !strings.Contains(edgeSpec, ",") {
		return edgeSpec
	}
	rawParts := strings.Split(edgeSpec, ",")
	edges := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if s := strings.TrimSpace(p); s != "" {
			edges = append(edges, s)
		}
	}
	if len(edges) == 0 {
		return ""
	}
	idx := edgePickCounter.Add(1) - 1
	return edges[idx%uint64(len(edges))]
}
