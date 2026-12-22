package network

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"time"
)

const (
	obfsSaltSize = 16
	obfsMaxChunk = 16384
	obfsMaxPad   = 255
)

// ObfsConn wraps a net.Conn with AES-256-GCM authenticated encryption,
// XOR-masked frame length headers, and optional random packet-size padding.
type ObfsConn struct {
	net.Conn
	token       string
	isServer    bool
	maxPad      int
	checkReplay func([obfsSaltSize]byte) bool

	writeMu   sync.Mutex
	wInit     bool
	wKey      [32]byte
	wAEAD     cipher.AEAD
	wSeq      uint64
	wPlainBuf []byte
	wFrameBuf []byte

	readMu    sync.Mutex
	rInit     bool
	rKey      [32]byte
	rAEAD     cipher.AEAD
	rSeq      uint64
	rCtBuf    []byte
	rPlainBuf []byte
	readBuf   []byte
}

func WrapObfsClient(conn net.Conn, token string, maxPad int) net.Conn {
	return newObfsConn(conn, token, false, maxPad)
}

func WrapObfsServer(conn net.Conn, token string, maxPad int) net.Conn {
	return newObfsConn(conn, token, true, maxPad)
}

func newObfsConn(conn net.Conn, token string, isServer bool, maxPad int) *ObfsConn {
	if maxPad < 0 {
		maxPad = 0
	}
	if maxPad > obfsMaxPad {
		maxPad = obfsMaxPad
	}
	return &ObfsConn{
		Conn:     conn,
		token:    token,
		isServer: isServer,
		maxPad:   maxPad,
	}
}

func deriveObfsKey(token string, salt []byte, dir string) [32]byte {
	h := sha256.New()
	h.Write([]byte("backhaul-obfs-v1:"))
	h.Write([]byte(token))
	h.Write([]byte(":"))
	h.Write([]byte(dir))
	h.Write([]byte(":"))
	h.Write(salt)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

func obfsLenMask(key *[32]byte, seq uint64) uint16 {
	var buf [40]byte
	copy(buf[:32], key[:])
	binary.BigEndian.PutUint64(buf[32:], seq)
	sum := sha256.Sum256(buf[:])
	return binary.BigEndian.Uint16(sum[:2])
}

func obfsNonce(seq uint64) []byte {
	var n [12]byte
	binary.BigEndian.PutUint64(n[4:], seq)
	return n[:]
}

func (c *ObfsConn) initWriteLocked() error {
	if c.wInit {
		return nil
	}
	var salt [obfsSaltSize]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return err
	}
	if _, err := c.Conn.Write(salt[:]); err != nil {
		return err
	}
	dir := "c2s"
	if c.isServer {
		dir = "s2c"
	}
	c.wKey = deriveObfsKey(c.token, salt[:], dir)
	block, err := aes.NewCipher(c.wKey[:])
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	c.wAEAD = aead
	c.wInit = true
	return nil
}

func (c *ObfsConn) initReadLocked() error {
	if c.rInit {
		return nil
	}
	var salt [obfsSaltSize]byte
	if _, err := io.ReadFull(c.Conn, salt[:]); err != nil {
		return err
	}
	if c.isServer && c.checkReplay != nil && !c.checkReplay(salt) {
		return errors.New("obfs: replayed salt rejected")
	}
	dir := "s2c"
	if c.isServer {
		dir = "c2s"
	}
	c.rKey = deriveObfsKey(c.token, salt[:], dir)
	block, err := aes.NewCipher(c.rKey[:])
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	c.rAEAD = aead
	c.rInit = true
	return nil
}

func (c *ObfsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.initWriteLocked(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for written < len(p) {
		chunk := p[written:]
		if len(chunk) > obfsMaxChunk {
			chunk = chunk[:obfsMaxChunk]
		}

		padLen := 0
		if c.maxPad > 0 && len(chunk) < 512 {
			padLen = 1 + mrand.IntN(c.maxPad)
		}

		plainNeed := 2 + len(chunk) + padLen
		if cap(c.wPlainBuf) < plainNeed {
			c.wPlainBuf = make([]byte, plainNeed)
		}
		plain := c.wPlainBuf[:plainNeed]
		binary.BigEndian.PutUint16(plain[:2], uint16(len(chunk)))
		copy(plain[2:], chunk)
		for i := 2 + len(chunk); i < plainNeed; i++ {
			plain[i] = byte(mrand.Uint32())
		}

		seq := c.wSeq
		c.wSeq++
		frameCap := 2 + plainNeed + c.wAEAD.Overhead()
		if cap(c.wFrameBuf) < frameCap {
			c.wFrameBuf = make([]byte, 2, frameCap)
		}
		frame := c.wAEAD.Seal(c.wFrameBuf[:2], obfsNonce(seq), plain, nil)
		ctLen := len(frame) - 2
		mask := obfsLenMask(&c.wKey, seq)
		binary.BigEndian.PutUint16(frame[:2], uint16(ctLen)^mask)

		if _, err := c.Conn.Write(frame); err != nil {
			return written, err
		}
		written += len(chunk)
	}
	return written, nil
}

func (c *ObfsConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	if err := c.initReadLocked(); err != nil {
		return 0, err
	}

	var hdr [2]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return 0, err
	}

	seq := c.rSeq
	c.rSeq++
	ctLen := int(binary.BigEndian.Uint16(hdr[:]) ^ obfsLenMask(&c.rKey, seq))
	maxCT := 2 + obfsMaxChunk + obfsMaxPad + c.rAEAD.Overhead()
	if ctLen <= c.rAEAD.Overhead()+2 || ctLen > maxCT {
		return 0, fmt.Errorf("obfs: invalid frame length %d", ctLen)
	}

	if cap(c.rCtBuf) < ctLen {
		c.rCtBuf = make([]byte, ctLen)
	}
	ct := c.rCtBuf[:ctLen]
	if _, err := io.ReadFull(c.Conn, ct); err != nil {
		return 0, err
	}

	plain, err := c.rAEAD.Open(c.rPlainBuf[:0], obfsNonce(seq), ct, nil)
	if err != nil {
		return 0, errors.New("obfs: authentication failed")
	}
	c.rPlainBuf = plain
	if len(plain) < 2 {
		return 0, errors.New("obfs: truncated frame")
	}
	chunkLen := int(binary.BigEndian.Uint16(plain[:2]))
	if 2+chunkLen > len(plain) {
		return 0, errors.New("obfs: corrupt payload length")
	}

	payload := plain[2 : 2+chunkLen]
	n := copy(p, payload)
	if n < len(payload) {
		c.readBuf = append(c.readBuf[:0], payload[n:]...)
	}
	return n, nil
}

type obfsListener struct {
	net.Listener
	token     string
	maxPad    int
	replayMu  sync.Mutex
	seenSalt  map[[obfsSaltSize]byte]int64
	lastPrune int64
}

func ListenObfs(raw net.Listener, token string, maxPad int) net.Listener {
	return &obfsListener{
		Listener: raw,
		token:    token,
		maxPad:   maxPad,
		seenSalt: make(map[[obfsSaltSize]byte]int64),
	}
}

func (l *obfsListener) checkAndMarkSalt(salt [obfsSaltSize]byte) bool {
	now := time.Now().Unix()
	l.replayMu.Lock()
	defer l.replayMu.Unlock()
	if _, dup := l.seenSalt[salt]; dup {
		return false
	}
	const maxSalts = 8192
	if len(l.seenSalt) >= 1024 && (now-l.lastPrune >= 30 || len(l.seenSalt) >= maxSalts) {
		l.lastPrune = now
		cutoff := now - 300
		for k, ts := range l.seenSalt {
			if ts < cutoff {
				delete(l.seenSalt, k)
			}
		}
		if len(l.seenSalt) >= maxSalts {
			// Hard cap under flood so unauthenticated probes cannot exhaust RAM or CPU.
			clear(l.seenSalt)
		}
	}
	l.seenSalt[salt] = now
	return true
}

func (l *obfsListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	oc := newObfsConn(c, l.token, true, l.maxPad)
	oc.checkReplay = l.checkAndMarkSalt
	return oc, nil
}
