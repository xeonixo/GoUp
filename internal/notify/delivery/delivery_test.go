package delivery

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func retryAfter(err error) time.Duration {
	var later interface{ RetryAfter() time.Duration }
	if errors.As(err, &later) {
		return later.RetryAfter()
	}
	return 0
}

func TestEachContinuesLongListsWithoutRepeating(t *testing.T) {
	recipients := make([]int, 12)
	for i := range recipients {
		recipients[i] = i
	}
	var sent [12]atomic.Int32
	round := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		return Each(ctx, SharedServer, recipients, func(i int) string { return fmt.Sprintf("%s-%d", t.Name(), i) }, func(ctx context.Context, i int) error {
			select {
			case <-time.After(40 * time.Millisecond):
				sent[i].Add(1)
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}
	err := round()
	if retryAfter(err) == 0 {
		t.Fatalf("a round that ran out of time must ask for another one, err = %v", err)
	}
	for range 20 {
		if err = round(); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	for i := range sent {
		if n := sent[i].Load(); n != 1 {
			t.Errorf("recipient %d got %d messages", i, n)
		}
	}
}

func TestEachHangingServersDoNotStarveOthers(t *testing.T) {
	recipients := make([]int, 20) // the first 19 hang, more than run at once
	for i := range recipients {
		recipients[i] = i
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var reached atomic.Bool
	err := Each(ctx, OwnServers, recipients, func(i int) string { return fmt.Sprintf("%s-%d", t.Name(), i) }, func(ctx context.Context, i int) error {
		if i == 19 {
			reached.Store(true)
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if err == nil || !reached.Load() {
		t.Fatalf("reached = %v, err = %v", reached.Load(), err)
	}
}

func TestRateLimited(t *testing.T) {
	base := errors.New("limited")
	resp := func(code int, header string) *http.Response {
		return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": {header}}}
	}
	for _, tc := range []struct {
		resp *http.Response
		body time.Duration
		want time.Duration
	}{
		{resp(429, "7"), 0, 7 * time.Second},
		{resp(429, "7"), 3 * time.Second, 3 * time.Second},
		{resp(429, ""), 0, defaultRetryAfter},
		{resp(429, "-5"), 0, defaultRetryAfter},
		{resp(429, "9999999999"), 0, maxRetryAfter},
		{resp(500, "7"), 0, 0},
	} {
		err := RateLimited(tc.resp, tc.body, base)
		if got := retryAfter(fmt.Errorf("wrapped: %w", err)); got != tc.want || !errors.Is(err, base) {
			t.Errorf("%d %v: %v, want %v", tc.resp.StatusCode, tc.resp.Header, got, tc.want)
		}
	}
	at := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	if got := retryAfter(RateLimited(resp(429, at), 0, base)); got < 80*time.Second || got > 90*time.Second {
		t.Errorf("date header: %v", got)
	}
}
