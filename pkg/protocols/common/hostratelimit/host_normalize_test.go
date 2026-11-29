package hostratelimit

import (
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestNormalizeHostPortWebSocketDefaults(t *testing.T) {
	if got, want := NormalizeHostPort("wss://example.com"), "example.com:443"; got != want {
		t.Fatalf("wss default port: got %q, want %q", got, want)
	}
	if got, want := NormalizeHostPort("https://example.com"), "example.com:443"; got != want {
		t.Fatalf("https default port: got %q, want %q", got, want)
	}
	if got, want := NormalizeHostPort("ws://example.com"), "example.com:80"; got != want {
		t.Fatalf("ws default port: got %q, want %q", got, want)
	}
	if got, want := NormalizeHostPort("wss://example.com:8443/socket"), "example.com:8443"; got != want {
		t.Fatalf("explicit wss port: got %q, want %q", got, want)
	}
}

func TestNormalizeHostPortFoldsHostCase(t *testing.T) {
	// The same host spelled with different case must share one key, or each
	// spelling gets its own rate limiter and backoff bucket.
	variants := []string{
		"http://Example.COM",
		"http://example.com",
		"http://EXAMPLE.com:80/path",
		"Example.COM",
		"example.com:80",
	}
	want := "example.com:80"
	for _, v := range variants {
		if got := NormalizeHostPort(v); got != want {
			t.Fatalf("NormalizeHostPort(%q): got %q, want %q", v, got, want)
		}
	}
	if got, want := NormalizeHostPort("https://Example.COM"), "example.com:443"; got != want {
		t.Fatalf("https case fold: got %q, want %q", got, want)
	}
}

func TestNormalizeHostPortPreservesIPv6Zone(t *testing.T) {
	// A zone identifier names a local interface and can be case-sensitive,
	// so "Eth0" and "eth0" are different hosts and must not share a key.
	a := NormalizeHostPort("http://[FE80::1%25Eth0]:8080/")
	b := NormalizeHostPort("http://[fe80::1%25eth0]:8080/")
	if a == b {
		t.Fatalf("zone identifiers folded together: both %q", a)
	}
	if a != "fe80::1%Eth0:8080" {
		t.Fatalf("zone spelling changed: got %q", a)
	}
}

func TestPerHostRateLimitPoolSharesCaseVariants(t *testing.T) {
	pool := NewPerHostRateLimitPool(16, time.Hour, time.Hour, &types.Options{})
	t.Cleanup(pool.Close)

	first, err := pool.GetOrCreate("http://Example.COM")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"http://example.com", "http://EXAMPLE.com:80/path", "Example.COM"} {
		got, err := pool.GetOrCreate(v)
		if err != nil {
			t.Fatal(err)
		}
		if got != first {
			t.Fatalf("GetOrCreate(%q) created a second limiter for the same host", v)
		}
	}

	otherPort, err := pool.GetOrCreate("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if otherPort == first {
		t.Fatal("example.com:443 shares the limiter of example.com:80")
	}
}
