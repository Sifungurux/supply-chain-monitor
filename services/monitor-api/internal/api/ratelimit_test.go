package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiter_AllowsUpToBurstThenDenies(t *testing.T) {
	l := newRateLimiter(1, 3) // 1/sec sustained, burst of 3

	for i := 0; i < 3; i++ {
		if !l.allow("key-a") {
			t.Fatalf("request %d: expected allow (within burst), got denied", i)
		}
	}
	if l.allow("key-a") {
		t.Fatal("expected the 4th immediate request to be denied once the burst is exhausted")
	}
}

func TestRateLimiter_RefillsOverTime(t *testing.T) {
	l := newRateLimiter(100, 1) // fast refill so the test doesn't need to sleep long

	if !l.allow("key-a") {
		t.Fatal("expected the first request to be allowed")
	}
	if l.allow("key-a") {
		t.Fatal("expected the second immediate request to be denied (burst of 1, already spent)")
	}

	time.Sleep(20 * time.Millisecond) // at 100 tokens/sec, ~2 tokens accumulate

	if !l.allow("key-a") {
		t.Fatal("expected a request to be allowed again after enough time passed to refill")
	}
}

func TestRateLimiter_KeysAreIndependent(t *testing.T) {
	l := newRateLimiter(1, 1)

	if !l.allow("key-a") {
		t.Fatal("expected key-a's first request to be allowed")
	}
	if l.allow("key-a") {
		t.Fatal("expected key-a's second immediate request to be denied")
	}
	if !l.allow("key-b") {
		t.Fatal("expected key-b to have its own independent bucket, unaffected by key-a's usage")
	}
}

func TestRateLimiter_DoesNotExceedBurstAfterLongIdle(t *testing.T) {
	l := newRateLimiter(1000, 2)

	if !l.allow("key-a") {
		t.Fatal("expected the first request to be allowed")
	}

	// At 1000 tokens/sec, 50ms is enough elapsed time to add 50 tokens if
	// capping were broken -- far more than enough to fully refill the 1
	// token spent above back up to a full bucket of 2. That's the correct,
	// intended behavior of a token bucket: unlike a fixed quota, a long
	// enough idle period always earns back up to the full burst, no
	// matter how much was spent before it, and the cap below exists only
	// to stop it going *past* burst (i.e. accumulating all 50 potential
	// tokens), not to keep it perpetually reduced by past spend.
	time.Sleep(50 * time.Millisecond)

	allowed := 0
	for i := 0; i < 10; i++ {
		if l.allow("key-a") {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("expected exactly 2 more allowed requests (bucket fully refilled to burst after the idle, then capped there), got %d", allowed)
	}
}

// The bound is the whole point of the bounded variant: the auth-failure
// limiter is keyed by client IP, which a stranger chooses, so an
// unbounded map is a memory leak whose size an attacker controls.
func TestBoundedRateLimiter_MapStaysBounded(t *testing.T) {
	const maxKeys = 100
	l := newBoundedRateLimiter(1, 10, maxKeys)

	// Far more distinct keys than the cap, each used once -- exactly the
	// shape of an attacker rotating source addresses.
	for i := 0; i < maxKeys*50; i++ {
		l.allow("attacker-" + itoa(i))
		if got := l.size(); got > maxKeys {
			t.Fatalf("after %d distinct keys the map holds %d, cap is %d", i+1, got, maxKeys)
		}
	}
	if got := l.size(); got == 0 {
		t.Fatal("map is empty -- eviction cannot be so eager that nothing is tracked at all")
	}
}

// Eviction is LRU by last use, so a SUSTAINED attacker is never
// forgiven: every attempt refreshes their bucket, keeping it off the
// eviction list while genuinely idle keys are dropped around them.
//
// Worth being precise about what this does NOT claim. A key that is
// drained and then goes quiet WILL eventually be evicted -- and that is
// correct, not a hole: at 1 token/sec it would have refilled on its own
// in a few seconds anyway, so dropping it forgives nothing that time
// was not about to forgive. What must not happen is forgiving someone
// who is still hammering.
func TestBoundedRateLimiter_SustainedAttackerIsNotForgivenByEviction(t *testing.T) {
	const maxKeys = 50
	l := newBoundedRateLimiter(1, 5, maxKeys)

	for i := 0; i < 5; i++ {
		l.allow("attacker")
	}
	if l.allow("attacker") {
		t.Fatal("precondition: the attacker should be out of tokens")
	}

	// Flood with unrelated keys, forcing eviction repeatedly, while the
	// attacker keeps trying -- which is what a real one does.
	for i := 0; i < maxKeys*10; i++ {
		l.allow("other-" + itoa(i))
		if l.allow("attacker") {
			t.Fatalf("attacker was forgiven after %d evictions while still actively trying", i+1)
		}
	}
}

// maxKeys 0 means unbounded, which is what the original per-API-key
// limiter relies on -- its key space is already bounded by withAuth
// running first.
func TestRateLimiter_UnboundedByDefault(t *testing.T) {
	l := newRateLimiter(1, 1)
	for i := 0; i < 500; i++ {
		l.allow("key-" + itoa(i))
	}
	if got := l.size(); got != 500 {
		t.Errorf("tracked %d keys, want 500 -- an unbounded limiter must not evict", got)
	}
}

// itoa avoids pulling strconv into this file for one use.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// ClientAddress decides what the failed-auth throttle buckets on, and
// getting it wrong fails in one of two directions: honour a forged
// header and the throttle catches nobody; ignore a real one and every
// caller behind the proxy shares one bucket, so a single attacker locks
// the rest out.
func TestClientAddress(t *testing.T) {
	const proxyCIDR = "10.42.0.0/16"

	cases := []struct {
		name  string
		cidrs string
		peer  string // RemoteAddr
		xff   string
		want  string
		why   string
	}{
		{
			name:  "trusted peer, XFF honoured",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321", // Traefik's pod
			xff:   "203.0.113.9",
			want:  "203.0.113.9",
			why:   "the real client behind a proxy this deployment put there",
		},
		{
			// THE ATTACK. Without conditional trust this returns the
			// forged value and the attacker gets a fresh bucket per
			// request simply by changing a header.
			name:  "untrusted peer, forged XFF ignored",
			cidrs: proxyCIDR,
			peer:  "198.51.100.66:40000",
			xff:   "203.0.113.9",
			want:  "198.51.100.66",
			why:   "a header from a non-proxy buys nothing; it is throttled on the address it actually connected from",
		},
		{
			// Rotating the forgery must not rotate the bucket either.
			name:  "untrusted peer, rotated forgery still one bucket",
			cidrs: proxyCIDR,
			peer:  "198.51.100.66:40001",
			xff:   "192.0.2.77",
			want:  "198.51.100.66",
			why:   "same socket peer as above, so the same bucket despite a different forged header",
		},
		{
			// S-6: with no proxy trusted, nothing may pick the bucket but
			// the socket. Before S-6 this returned the header.
			name:  "empty setting keys on the peer",
			cidrs: "",
			peer:  "198.51.100.66:40000",
			xff:   "203.0.113.9",
			want:  "198.51.100.66",
			why:   "an unconfigured deployment trusts no proxy, so a forged header must not choose the bucket",
		},
		{
			name:  "trusted peer, no XFF, falls back to socket",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321",
			want:  "10.42.0.7",
		},
		{
			name:  "trusted peer, XFF chain: rightmost untrusted hop",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321",
			xff:   "203.0.113.9, 10.42.0.7, 10.42.0.8",
			want:  "203.0.113.9",
			why:   "trusted proxies appended themselves on the right; the first untrusted hop from the right is the client",
		},
		{
			// THE S-6 ATTACK. An appending proxy (Envoy) passes the
			// client's own header through and adds the real address on
			// the right. Taking the first value keyed on the forgery.
			name:  "trusted appending proxy, client-forged first value ignored",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321",
			xff:   "192.0.2.77, 203.0.113.9",
			want:  "203.0.113.9",
			why:   "the left end is whatever the client sent; only what the proxy appended is evidence",
		},
		{
			name:  "trusted peer, garbage hop before any untrusted address falls back to socket",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321",
			xff:   "not-an-ip, 10.42.0.8",
			want:  "10.42.0.7",
			why:   "a proxy writes addresses; anything else was client-supplied, so share a bucket",
		},
		{
			name:  "trusted peer, every hop trusted: the rightmost, not the left end",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321",
			xff:   "10.42.0.99, 10.42.0.9",
			want:  "10.42.0.9",
			why:   "the direct peer wrote the rightmost hop; further left is only as honest as the hops before it",
		},
		{
			// N-4: a LAN client outside the proxy range forging a public
			// address to its left must still key on itself, whatever it
			// forges -- which only holds when the trusted range is the
			// proxy's, not all of RFC1918.
			name:  "narrow proxy range: LAN client forging a public hop keys on itself",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321",
			xff:   "203.0.113.77, 192.168.150.20",
			want:  "192.168.150.20",
			why:   "192.168.150.20 is not a proxy, so it is the client; the forged 203.0.113.77 is ignored",
		},
		{
			name:  "trusted peer, blank XFF falls back to socket",
			cidrs: proxyCIDR,
			peer:  "10.42.0.7:54321",
			xff:   "   ",
			want:  "10.42.0.7",
		},
		{
			name:  "multiple trusted CIDRs, peer in the second",
			cidrs: "10.42.0.0/16, 172.16.0.0/12",
			peer:  "172.16.5.4:1234",
			xff:   "203.0.113.9",
			want:  "203.0.113.9",
		},
		{
			// Conservative direction: share a bucket rather than escape one.
			name:  "unparseable RemoteAddr is not trusted",
			cidrs: proxyCIDR,
			peer:  "not-an-address",
			xff:   "203.0.113.9",
			want:  "not-an-address",
			why:   "cannot prove the peer is a proxy, so the header is ignored",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trusted, err := ParseTrustedProxies(tc.cidrs)
			if err != nil {
				t.Fatalf("ParseTrustedProxies(%q): %v", tc.cidrs, err)
			}
			r := httptest.NewRequest(http.MethodGet, "/api/v1/artifacts", nil)
			r.RemoteAddr = tc.peer
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := ClientAddress(r, trusted); got != tc.want {
				t.Errorf("ClientAddress = %q, want %q\n  %s", got, tc.want, tc.why)
			}
		})
	}
}

// N-4: a proxy that adds its own X-Forwarded-For LINE (rather than
// appending to the client's) must not leave the client-written first
// line in charge of the bucket.
func TestClientAddress_JoinsMultipleHeaderLines(t *testing.T) {
	trusted, err := ParseTrustedProxies("10.42.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/artifacts", nil)
		r.RemoteAddr = "10.42.0.7:54321"
		r.Header.Add("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i)) // client-forged line
		r.Header.Add("X-Forwarded-For", "203.0.113.9")                   // proxy-written line
		if got := ClientAddress(r, trusted); got != "203.0.113.9" {
			t.Fatalf("forged line %d: ClientAddress = %q, want the proxy-written 203.0.113.9", i, got)
		}
	}
}

// A malformed entry must not silently empty the set: an empty set means
// "trust every peer", so a typo would WIDEN trust while reading like a
// narrowing.
func TestParseTrustedProxies_RejectsMalformed(t *testing.T) {
	if _, err := ParseTrustedProxies("10.42.0.0/16, nonsense"); err == nil {
		t.Fatal("a malformed CIDR was accepted; a typo must not silently disable the trust boundary")
	}
	empty, err := ParseTrustedProxies("  ,  ")
	if err != nil {
		t.Fatalf("whitespace-only should parse as unconfigured, got %v", err)
	}
	if empty.Configured() {
		t.Error("whitespace-only should be unconfigured")
	}
}
