package scanner

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

// How long clamdPool trusts a lookup: short enough to start using
// replicas the autoscaler adds during a scan.
const clamdResolveEvery = 10 * time.Second

// How long one replica gets to accept a connection before the next is
// tried. A replica that was just scaled away does not refuse, it hangs.
const clamdDialTimeout = 5 * time.Second

// clamdPool sends each file of one scan to the clamd replica with the
// fewest of that scan's files in progress. Through a normal Service
// every connection goes to a random replica, busy or not: once one falls
// behind, files pile up on it while the others sit half idle.
//
// addr's host is expected to resolve to every replica (a headless
// Service). If it resolves to one address, everything goes there.
//
// ponytail: counts this scan's files only, other scans are not seen. A
// replica they slow down still finishes ours later and so gets fewer.
type clamdPool struct {
	addr   string
	lookup func(ctx context.Context, host string) ([]string, error)

	mu       sync.Mutex
	hosts    []string
	resolved time.Time
	busy     map[string]int
}

func newClamdPool(addr string) *clamdPool {
	return &clamdPool{addr: addr, lookup: net.DefaultResolver.LookupHost, busy: map[string]int{}}
}

// refresh looks the replicas up again when the last answer is old. A
// failed lookup keeps the replicas already known.
func (p *clamdPool) refresh(ctx context.Context, host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.hosts) > 0 && time.Since(p.resolved) < clamdResolveEvery {
		return
	}
	if hosts, err := p.lookup(ctx, host); err == nil && len(hosts) > 0 {
		p.hosts = hosts
	} else if len(p.hosts) == 0 {
		p.hosts = []string{host} // let the dial report what is wrong
		return
	}
	p.resolved = time.Now()
}

// take picks the least busy replica not in tried, at random among
// equals, and counts a file against it. last reports that no other
// replica is left to try.
func (p *clamdPool) take(tried map[string]bool) (host string, last bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	left := 0
	for _, i := range rand.Perm(len(p.hosts)) {
		h := p.hosts[i]
		if tried[h] {
			continue
		}
		left++
		if host == "" || p.busy[h] < p.busy[host] {
			host = h
		}
	}
	if host != "" {
		p.busy[host]++
	}
	return host, left <= 1
}

func (p *clamdPool) release(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.busy[host]--
}

// drop forgets a replica that did not answer, until the next lookup.
// The last one stays, so there is always something to dial.
func (p *clamdPool) drop(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.hosts) < 2 {
		return
	}
	var keep []string
	for _, h := range p.hosts {
		if h != host {
			keep = append(keep, h)
		}
	}
	p.hosts = keep
}

// dial connects to the least busy replica, moving on to the next if one
// does not answer. Closing the connection frees its place.
func (p *clamdPool) dial(ctx context.Context) (net.Conn, error) {
	host, port, err := net.SplitHostPort(p.addr)
	if err != nil {
		return nil, err
	}
	p.refresh(ctx, host)

	tried := map[string]bool{}
	var lastErr error
	for {
		h, last := p.take(tried)
		if h == "" {
			return nil, lastErr
		}
		tried[h] = true
		var d net.Dialer
		if !last {
			d.Timeout = clamdDialTimeout
		}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(h, port))
		if err == nil {
			return &pooledConn{Conn: conn, release: func() { p.release(h) }}, nil
		}
		p.release(h)
		if ctx.Err() != nil {
			return nil, err
		}
		p.drop(h)
		lastErr = err
	}
}

type pooledConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *pooledConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
