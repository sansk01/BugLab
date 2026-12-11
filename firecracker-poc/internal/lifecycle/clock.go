package lifecycle

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Clock abstracts time lookup and timer creation so production code uses wall-clock
// UTC time while tests can inject deterministic clocks without sleeping.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

// Timer represents a one-shot timer produced by Clock.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

type realClock struct{}

// NewRealClock returns a Clock backed by the standard Go runtime clock.
func NewRealClock() Clock {
	return realClock{}
}

func (realClock) Now() time.Time {
	return time.Now().UTC()
}

func (realClock) NewTimer(d time.Duration) Timer {
	return &realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (rt *realTimer) C() <-chan time.Time {
	return rt.t.C
}

func (rt *realTimer) Stop() bool {
	return rt.t.Stop()
}

// contextWithClock creates a context cancelled with context.DeadlineExceeded when d
// expires on clk, or when parent is cancelled.
func contextWithClock(parent context.Context, clk Clock, d time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if d <= 0 {
		ctx, cancelCause := context.WithCancelCause(parent)
		cancelCause(context.DeadlineExceeded)
		return ctx, func() {}
	}
	if _, ok := clk.(realClock); ok || clk == nil {
		return context.WithTimeout(parent, d)
	}

	ctx, cancelCause := context.WithCancelCause(parent)
	timer := clk.NewTimer(d)
	done := make(chan struct{})
	var stopOnce sync.Once
	var wg sync.WaitGroup
	wg.Add(1)

	stop := func() {
		stopOnce.Do(func() {
			close(done)
			timer.Stop()
			cancelCause(nil)
		})
		wg.Wait()
	}

	go func() {
		defer wg.Done()
		defer timer.Stop()
		select {
		case <-timer.C():
			cancelCause(context.DeadlineExceeded)
		case <-ctx.Done():
		case <-done:
		}
	}()

	return ctx, stop
}

func isDeadlineExceeded(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	return errors.Is(context.Cause(ctx), context.DeadlineExceeded)
}
