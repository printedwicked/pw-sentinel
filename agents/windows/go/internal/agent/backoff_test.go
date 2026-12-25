package agent

import (
	"testing"
	"time"
)

func TestRetryDelay(t *testing.T) {
	min := func(d time.Duration) time.Duration { return d - d/5 }
	max := func(d time.Duration) time.Duration { return d + d/5 }
	for _, c := range []struct {
		fails int
		base  time.Duration
	}{
		{0, 5 * time.Minute}, {1, 5 * time.Minute}, {2, 10 * time.Minute}, {3, 20 * time.Minute},
		{4, 30 * time.Minute}, {10, 30 * time.Minute}, {1000, 30 * time.Minute},
	} {
		for _, u := range []float64{0, 0.25, 0.5, 0.999} {
			d := RetryDelay(c.fails, u)
			if d < min(c.base) || d > max(c.base) {
				t.Errorf("fails=%d u=%v: %v outside ±20%% of %v", c.fails, u, d, c.base)
			}
		}
		if RetryDelay(c.fails, 0.5) != c.base {
			t.Errorf("fails=%d: centre %v, want %v", c.fails, RetryDelay(c.fails, 0.5), c.base)
		}
		if RetryDelay(c.fails, 0) >= RetryDelay(c.fails, 0.9) {
			t.Errorf("fails=%d: jitter not spreading", c.fails)
		}
	}
	// a bad u (out of range) falls back to the centre rather than something wild
	if RetryDelay(1, 7) != 5*time.Minute || RetryDelay(1, -1) != 5*time.Minute {
		t.Error("out-of-range u")
	}
}

func TestForceSpacing(t *testing.T) {
	a := &Agent{force: make(chan struct{}, 1)}
	if !a.Force() {
		t.Fatal("first force dropped")
	}
	if a.Force() {
		t.Fatal("second force inside 20 s accepted")
	}
	a.lastForce -= int64(21 * time.Second) // pretend 21 s passed
	<-a.force
	if !a.Force() {
		t.Fatal("force after the window dropped")
	}
}
