package artifact

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// SaveDocument's cap is what keeps Postgres under its memory limit when
// many scans finish together; this fails if more than maxDocWrites run.
func TestHoldDocWriteSlotCapsConcurrency(t *testing.T) {
	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer holdDocWriteSlot()()
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
			running.Add(-1)
		}()
	}
	wg.Wait()
	if got := peak.Load(); got != maxDocWrites {
		t.Fatalf("peak concurrent writes = %d, want %d", got, maxDocWrites)
	}
}
