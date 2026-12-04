package p2pact

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// The other device is heard all the time but our parts are not acknowledged (its receiving
// is out of step with our numbering): after 10 s the pair starts afresh, as after a restart,
// and delivery goes on.
func TestStalledPairReset(t *testing.T) {
	a, b := node(t, "Mac", true, nil), node(t, "Phone", true, nil)
	defer a.Close()
	defer b.Close()
	var mu sync.Mutex
	var logs []string
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, strings.TrimSpace(f))
	}
	pair(t, a, b)
	echo(t, a, b, []byte("before"), 5*time.Second)
	// our numbering jumps far past what b takes: every new part is "beyond the window" and
	// its ack never moves, while b keeps sending (acks, keepalives)
	a.mu.Lock()
	ps := a.peers[b.ID.Addr()]
	ps.st.next += 3 * gotMax
	boot0 := a.bootFor(ps)
	a.mu.Unlock()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if _, err := a.Call(ctx, b.ID.Addr(), 64, 1, []byte("stuck")); err != nil {
		t.Fatalf("call after the stall: %v", err)
	}
	if d := time.Since(start); d < 9*time.Second {
		t.Fatalf("reset too early: %v", d)
	}
	a.mu.Lock()
	boot1, resets := a.bootFor(ps), ps.bootOut
	a.mu.Unlock()
	if resets == 0 || boot1 == boot0 || boot1 == b.boot {
		t.Fatalf("no new boot id for the pair: %08x -> %08x", boot0, boot1)
	}
	echo(t, a, b, []byte("after"), 5*time.Second)
	echo(t, b, a, []byte("and back"), 5*time.Second)
	b.mu.Lock()
	seen := b.peers[a.ID.Addr()].boot
	b.mu.Unlock()
	if seen != boot1 {
		t.Fatalf("the device knows boot id %08x, ours is %08x", seen, boot1)
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, l := range logs {
		found = found || strings.Contains(l, "delivery stalled")
	}
	if !found {
		t.Fatalf("the reset was not logged: %v", logs)
	}
}

// Dropped input is logged once in 10 s for a reason, with the count.
func TestDropLogRateLimit(t *testing.T) {
	a := node(t, "Mac", true, nil)
	defer a.Close()
	b := node(t, "Phone", true, nil)
	defer b.Close()
	pair(t, a, b)
	var mu sync.Mutex
	var logs []string
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, f)
	}
	a.mu.Lock()
	ps := a.peers[b.ID.Addr()]
	now := time.Now()
	for i := 0; i < 5; i++ {
		_ = ps.st.receive(now.Add(time.Duration(i)*time.Second), []byte{fMsg, 0xff}, nil) // truncated part number
	}
	_ = ps.st.receive(now.Add(11*time.Second), []byte{fMsg, 0xff}, nil)
	a.mu.Unlock()
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	n := 0
	for _, l := range logs {
		if strings.Contains(l, "dropped input") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d logs, want 2: %v", n, logs)
	}
}
