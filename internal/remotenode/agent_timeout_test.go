package remotenode

import (
	"context"
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestRunCheckerGuardedAppliesTimeoutArgument(t *testing.T) {
	agent := newTestAgent(t, "")
	block := make(chan struct{})
	defer close(block)
	seenCtx := make(chan context.Context, 1)
	checker := &stubChecker{fn: func(_ int64, ctx context.Context, mon monitor.Monitor) monitor.Result {
		seenCtx <- ctx
		<-block
		return upResult(mon)
	}}

	parentCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	result := agent.runCheckerGuarded(parentCtx, checker, monitor.Monitor{ID: 11, Kind: monitor.KindTCP}, 30*time.Millisecond)
	if result.Status != monitor.StatusDown {
		t.Fatalf("status = %q, want down", result.Status)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("timeout argument did not bound the check: %s", elapsed)
	}

	select {
	case ctx := <-seenCtx:
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("checker context has no deadline")
		}
		if until := deadline.Sub(started); until <= 0 || until > 200*time.Millisecond {
			t.Fatalf("checker deadline = %s after start, want the 30ms timeout", until)
		}
	default:
		t.Fatal("checker was not called")
	}
}
