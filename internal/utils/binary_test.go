package utils

import (
	"testing"
	"time"
)

func TestEqualToken(t *testing.T) {
	if !EqualToken("secret-123", "secret-123") {
		t.Fatal("expected matching tokens to be equal")
	}
	if EqualToken("secret-123", "secret-124") || EqualToken("a", "ab") {
		t.Fatal("expected mismatched tokens to return false")
	}
}

func TestNextJitteredInterval(t *testing.T) {
	base := 10 * time.Second
	if got := NextJitteredInterval(base, 0); got != base {
		t.Fatalf("expected %v with 0 jitter, got %v", base, got)
	}
	for i := 0; i < 64; i++ {
		got := NextJitteredInterval(base, 20)
		if got < 8*time.Second || got > 12*time.Second {
			t.Fatalf("jittered interval out of [8s,12s]: %v", got)
		}
	}
}
