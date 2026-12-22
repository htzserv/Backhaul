package network

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestObfsConnRoundTrip(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	client := WrapObfsClient(cRaw, "secret-token-123", 48)
	server := WrapObfsServer(sRaw, "secret-token-123", 48)

	payload := bytes.Repeat([]byte("backhaul-obfs-payload-"), 1500) // > 16KB multi-chunk
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Write(payload)
		errCh <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("server read failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("obfs round-trip payload mismatch")
	}
}

func TestGRPCFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := []byte("hello-grpc-tunnel-stream-v1.2.0")
	if err := writeGRPCFrame(&buf, want, nil); err != nil {
		t.Fatalf("writeGRPCFrame failed: %v", err)
	}
	fr := &grpcFrameReader{r: &buf}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(fr, got); err != nil {
		t.Fatalf("grpcFrameReader failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("expected %q, got %q", string(want), string(got))
	}
}

func TestRealityHandshakeAndFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Dummy fallback destination to verify unauthorized probes are proxied
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	go func() {
		conn, err := fbLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("FALLBACK_OK"))
	}()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := LoadOrGenerateTLSConfig("", "", "www.example.com", []string{"h2", "http/1.1"})
	if err != nil {
		t.Fatal(err)
	}

	rl := ListenReality(ctx, rawLn, RealityServerConfig{
		Secret:      "my-reality-secret",
		ShortID:     "abcd1234",
		Dest:        fbLn.Addr().String(),
		ServerNames: []string{"www.example.com"},
		TLSConfig:   tlsCfg,
	})
	defer rl.Close()

	// 1. Authorized REALITY client succeeds
	srvDone := make(chan []byte, 1)
	go func() {
		sc, err := rl.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		b := make([]byte, 4)
		_, _ = io.ReadFull(sc, b)
		srvDone <- b
	}()

	rawCli, err := net.DialTimeout("tcp", rl.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rCli, err := DialReality(ctx, rawCli, RealityClientConfig{
		SNI:         "www.example.com",
		Fingerprint: "chrome",
		Secret:      "my-reality-secret",
		ShortID:     "abcd1234",
		Fragment:    true,
	})
	if err != nil {
		t.Fatalf("DialReality failed: %v", err)
	}
	if _, err := rCli.Write([]byte("PING")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	rCli.Close()

	select {
	case got := <-srvDone:
		if string(got) != "PING" {
			t.Fatalf("expected PING, got %q", string(got))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for REALITY server accept")
	}

	// 2. Unauthorized active probe gets transparently proxied to Dest
	probe, err := net.DialTimeout("tcp", rl.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	resp := make([]byte, 11)
	_ = probe.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(probe, resp); err != nil {
		t.Fatalf("expected fallback response, got error: %v", err)
	}
	if string(resp) != "FALLBACK_OK" {
		t.Fatalf("unexpected fallback response: %q", string(resp))
	}
}
