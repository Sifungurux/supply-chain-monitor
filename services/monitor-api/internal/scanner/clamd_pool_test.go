package scanner

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// startFakeReplicas runs one fake clamd per host, all on one port as
// behind a headless Service, and returns a pool that resolves to them.
func startFakeReplicas(t *testing.T, reply map[string]func([]byte) string) *clamdPool {
	t.Helper()
	port := "0"
	var hosts []string
	for host, fn := range reply {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
		if err != nil {
			t.Skipf("cannot listen on %s: %v", host, err) // e.g. no IPv6 here
		}
		_, port, _ = net.SplitHostPort(ln.Addr().String())
		serveFakeClamd(t, ln, fn)
		hosts = append(hosts, host)
	}
	p := newClamdPool(net.JoinHostPort("clamd.test", port))
	p.lookup = func(context.Context, string) ([]string, error) { return hosts, nil }
	return p
}

func TestClamdPool_SlowReplicaGetsFewerFiles(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	replica := func(name string, delay time.Duration) func([]byte) string {
		return func([]byte) string {
			mu.Lock()
			got[name]++
			mu.Unlock()
			time.Sleep(delay)
			return "stream: OK"
		}
	}
	p := startFakeReplicas(t, map[string]func([]byte) string{
		"127.0.0.1": replica("slow", 100*time.Millisecond),
		"::1":       replica("fast", 2*time.Millisecond),
	})
	path := writeTempFile(t, []byte("x"))

	const files = 200
	slots := make(chan struct{}, clamdConcurrency)
	var wg sync.WaitGroup
	for range files {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if _, err := p.scanFile(context.Background(), path); err != nil {
				t.Errorf("scanFile: %v", err)
			}
		})
	}
	wg.Wait()

	if got["slow"]+got["fast"] != files {
		t.Fatalf("replicas saw %v, want %d files in all", got, files)
	}
	// At random it would be about half.
	if got["slow"] == 0 || got["slow"] > files/4 {
		t.Errorf("slow replica got %d of %d files, want some but well under half", got["slow"], files)
	}
	for h, n := range p.busy {
		if n != 0 {
			t.Errorf("%s still counts %d files after the scan", h, n)
		}
	}
}

func TestClamdPool_DeadReplicaIsSkipped(t *testing.T) {
	addr := startFakeClamd(t, func([]byte) string { return "stream: OK" })
	_, port, _ := net.SplitHostPort(addr)
	p := newClamdPool(net.JoinHostPort("clamd.test", port))
	// Nothing listens on ::1 at this port.
	p.lookup = func(context.Context, string) ([]string, error) { return []string{"::1", "127.0.0.1"}, nil }
	path := writeTempFile(t, []byte("x"))

	for range 20 {
		if _, err := p.scanFile(context.Background(), path); err != nil {
			t.Fatalf("scanFile: %v, want the live replica used", err)
		}
	}
	if len(p.hosts) != 1 || p.hosts[0] != "127.0.0.1" {
		t.Errorf("hosts = %v, want the dead replica dropped", p.hosts)
	}
}

func TestClamdPool_LooksUpAgainAndKeepsReplicasWhenThatFails(t *testing.T) {
	p := newClamdPool("clamd.test:3310")
	hosts, lookups := []string{"a"}, 0
	var fail error
	p.lookup = func(context.Context, string) ([]string, error) { lookups++; return hosts, fail }
	ctx := context.Background()

	p.refresh(ctx, "clamd.test")
	p.refresh(ctx, "clamd.test")
	if lookups != 1 {
		t.Errorf("%d lookups for back-to-back files, want 1", lookups)
	}

	hosts = []string{"a", "b"} // the autoscaler added one
	p.resolved = time.Now().Add(-clamdResolveEvery)
	p.refresh(ctx, "clamd.test")
	if len(p.hosts) != 2 {
		t.Errorf("hosts = %v, want the new replica used", p.hosts)
	}

	hosts, fail = nil, errors.New("dns down")
	p.resolved = time.Now().Add(-clamdResolveEvery)
	p.refresh(ctx, "clamd.test")
	if len(p.hosts) != 2 {
		t.Errorf("hosts = %v, want the known replicas kept when the lookup fails", p.hosts)
	}
}
