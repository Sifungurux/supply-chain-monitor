package scanner

import (
	"context"
	"net"
	"reflect"
	"strings"
	"testing"
)

func fakeDNS(t *testing.T, answers map[string][]string) {
	t.Helper()
	orig := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = orig })
	lookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		ips, ok := answers[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []net.IPAddr
		for _, s := range ips {
			out = append(out, net.IPAddr{IP: net.ParseIP(s)})
		}
		return out, nil
	}
}

// S-3: the oras points of use resolve once, vet, and pin the dial.
func TestDialPin(t *testing.T) {
	fakeDNS(t, map[string][]string{
		"ghcr.io":              {"2606:50c0::1", "140.82.121.33"}, // v4 preferred
		"registry-1.docker.io": {"3.3.3.3"},                       // docker.io dials here
		"rebind.example":       {"203.0.113.7", "169.254.169.254"},
		"v6only.example":       {"2606:4700::1111"},
		"lan.example":          {"192.168.150.20"},
	})
	cases := []struct {
		ref, want, errHas string
	}{
		{ref: "ghcr.io/org/app:1", want: "ghcr.io:443:140.82.121.33"},
		{ref: "docker.io/library/nginx:1", want: "registry-1.docker.io:443:3.3.3.3"},
		{ref: "ghcr.io:8443/org/app:1", want: "ghcr.io:8443:140.82.121.33"},
		{ref: "v6only.example/app:1", want: "v6only.example:443:[2606:4700::1111]"},
		// one bad answer among good ones is enough to refuse
		{ref: "rebind.example/app:1", errHas: "link-local"},
		{ref: "lan.example/app:1", errHas: "private"},
		// FAIL CLOSED: ValidateRef tolerates this at registration; a fetch must not
		{ref: "unreachable-registry.invalid/app:1", errHas: "did not resolve"},
		{ref: "foo.svc.cluster.local/app:1", errHas: "in-cluster"},
		{ref: "alpine:3.19", want: ""}, // host-less: oras refuses it itself
		// non-canonical registry tokens are refused, not trusted to match the pin
		{ref: "GHCR.IO/org/app:1", errHas: "lower-case"},
		{ref: "ghcr.io:0443/org/app:1", errHas: "canonical port"},
		{ref: "ghcr.io:99999/org/app:1", errHas: "canonical port"},
		{ref: "ghcr.io:/org/app:1", errHas: "canonical port"},
		{ref: "[2606:4700::1111]:5000/app:1", want: "[2606:4700::1111]:5000:[2606:4700::1111]"},
		{ref: "[::1]:5000/app:1", errHas: "loopback"},
		{ref: "169.254.169.254/latest/meta-data:1", errHas: "link-local"},
	}
	for _, c := range cases {
		got, err := dialPin(context.Background(), c.ref, false)
		if c.errHas != "" {
			if err == nil || !strings.Contains(err.Error(), c.errHas) {
				t.Errorf("dialPin(%q) = %q, %v; want error containing %q", c.ref, got, err, c.errHas)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("dialPin(%q) = %q, %v; want %q", c.ref, got, err, c.want)
		}
	}
}

func TestDialPin_AllowlistedHostIsNotPinned(t *testing.T) {
	t.Setenv(RefHostAllowlistEnv, "scm-registry:5000")
	fakeDNS(t, nil) // any lookup would fail: proves none happens
	got, err := dialPin(context.Background(), "scm-registry:5000/sboms/app:1", true)
	if err != nil || got != "" {
		t.Fatalf("allowlisted = %q, %v; want no pin and no lookup", got, err)
	}
}

func TestWithDialPin_GoesBeforeTheFlagTerminator(t *testing.T) {
	got := withDialPin([]string{"pull", "-o", "/d", "--", "ghcr.io/a:1"}, "--resolve", "ghcr.io:443:1.2.3.4")
	want := []string{"pull", "-o", "/d", "--resolve", "ghcr.io:443:1.2.3.4", "--", "ghcr.io/a:1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := withDialPin([]string{"pull", "--", "x"}, "--resolve", ""); !reflect.DeepEqual(got, []string{"pull", "--", "x"}) {
		t.Fatalf("empty pin changed args: %q", got)
	}
}

// The fetch path fails closed BEFORE oras runs: no oras on PATH is needed
// for this to pass, which is the point.
func TestFetch_UnresolvableHostFailsClosed(t *testing.T) {
	fakeDNS(t, nil)
	_, cleanup, err := NewRegistryFetcher(true, "", "").Fetch(context.Background(), "unreachable-registry.invalid/app:1.0")
	cleanup()
	if err == nil || !strings.Contains(err.Error(), "did not resolve") {
		t.Fatalf("Fetch of an unresolvable host = %v, want it refused before oras ran", err)
	}
}

// Under --plain-http oras dials port 80; a key on 443 would never match
// and oras would resolve the host itself.
func TestDialPin_PlainHTTPKeysPort80(t *testing.T) {
	fakeDNS(t, map[string][]string{"reg.example": {"203.0.113.9"}})
	for _, c := range []struct{ ref, want string }{
		{"reg.example/app:1", "reg.example:80:203.0.113.9"},
		{"reg.example:5000/app:1", "reg.example:5000:203.0.113.9"},
	} {
		if got, err := dialPin(context.Background(), c.ref, true); err != nil || got != c.want {
			t.Errorf("dialPin(%q, plainHTTP) = %q, %v; want %q", c.ref, got, err, c.want)
		}
	}
}
