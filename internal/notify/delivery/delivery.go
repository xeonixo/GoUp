// Package delivery holds what all notifiers share: sending to several recipients at once, not
// sending twice on a retry, and reporting rate limits.
package delivery

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"goup/internal/monitor"
)

const (
	dedupeTTL = 2 * time.Hour
	// maxErrors keeps the stored error readable when a channel has many recipients.
	maxErrors = 5
	// resumeAfter continues a long recipient list with the next retry sweep.
	resumeAfter = time.Second

	defaultRetryAfter = time.Minute
	maxRetryAfter     = time.Hour
)

// Mode says how the recipients of a channel depend on each other.
type Mode int

const (
	// OwnServers: every recipient may have a server of its own. Many at once, and the time is
	// divided between the rounds so that hanging servers cannot use it up.
	OwnServers Mode = iota
	// SharedServer: one server for all, such as the SMTP relay. Some providers allow only three
	// connections per account.
	SharedServer
)

func (m Mode) limit() int {
	if m == SharedServer {
		return 3
	}
	return 16
}

// Parallel calls send for every index with limited concurrency and waits for all calls.
func Parallel(ctx context.Context, mode Mode, n int, send func(ctx context.Context, i int)) {
	limit := mode.limit()
	var perCall time.Duration
	if deadline, ok := ctx.Deadline(); ok && mode == OwnServers && n > limit {
		rounds := (n + limit - 1) / limit
		perCall = max(time.Until(deadline)/time.Duration(rounds), time.Second)
	}
	slots := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i := range n {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			callCtx := ctx
			if perCall > 0 {
				var cancel context.CancelFunc
				callCtx, cancel = context.WithTimeout(ctx, perCall)
				defer cancel()
			}
			send(callCtx, i)
		})
	}
	wg.Wait()
}

// Each sends to every recipient that did not get this message yet. key identifies recipient and
// message, so a retry only reaches those who are still missing.
func Each[T any](ctx context.Context, mode Mode, recipients []T, key func(T) string, send func(context.Context, T) error) error {
	var open []T
	for _, recipient := range recipients {
		if !Delivered(key(recipient)) {
			open = append(open, recipient)
		}
	}
	errs := make([]error, len(open))
	Parallel(ctx, mode, len(open), func(ctx context.Context, i int) {
		if errs[i] = ctx.Err(); errs[i] != nil {
			return
		}
		if errs[i] = send(ctx, open[i]); errs[i] == nil {
			MarkDelivered(key(open[i]))
		}
	})
	return Join(ctx, errs)
}

// Join sums up the results of one round, one entry per recipient. If the time ran out while
// messages were still getting through, the error asks for another round without using up a retry.
func Join(ctx context.Context, results []error) error {
	var failed []error
	for _, err := range results {
		if err != nil {
			failed = append(failed, err)
		}
	}
	if len(failed) == 0 {
		return nil
	}
	err := error(joined(failed))
	if len(failed) < len(results) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &RetryLater{After: resumeAfter, Err: err}
	}
	return err
}

type joined []error

func (j joined) Unwrap() []error { return j }

func (j joined) Error() string {
	texts := make([]string, 0, maxErrors+1)
	for i, err := range j {
		if i == maxErrors {
			texts = append(texts, fmt.Sprintf("and %d more", len(j)-maxErrors))
			break
		}
		texts = append(texts, err.Error())
	}
	return strings.Join(texts, "; ")
}

// RetryLater asks the dispatcher to try again after a while without using up an attempt.
type RetryLater struct {
	After time.Duration
	Err   error
}

func (e *RetryLater) Error() string             { return e.Err.Error() }
func (e *RetryLater) Unwrap() error             { return e.Err }
func (e *RetryLater) RetryAfter() time.Duration { return e.After }

// RateLimited wraps err for an HTTP 429 answer; any other answer leaves it unchanged. after is what
// the response body asks for, or 0 to use the Retry-After header.
func RateLimited(resp *http.Response, after time.Duration, err error) error {
	if resp.StatusCode != http.StatusTooManyRequests {
		return err
	}
	if after <= 0 {
		header := strings.TrimSpace(resp.Header.Get("Retry-After"))
		if seconds, convErr := strconv.Atoi(header); convErr == nil {
			after = time.Duration(min(seconds, int(maxRetryAfter/time.Second))) * time.Second
		} else if at, dateErr := http.ParseTime(header); dateErr == nil {
			after = time.Until(at)
		}
	}
	if after <= 0 {
		after = defaultRetryAfter
	}
	return &RetryLater{After: min(after, maxRetryAfter), Err: err}
}

var (
	dedupeMu   sync.Mutex
	dedupeSeen = map[string]time.Time{}
)

// Key identifies a transition for one recipient of a tenant's channel. It only uses what the retry
// queue stores. Alerts about remote nodes have no monitor ID, hence the target.
func Key(channel string, tenant any, recipient any, t monitor.Transition) string {
	return fmt.Sprintf("%s|%v|%v|%d|%s|%s|%s|%d|%t", channel, tenant, recipient, t.Monitor.ID, t.Monitor.Kind, t.Monitor.Target, t.Current, t.CheckedAt.UnixMilli(), t.Reminder)
}

// Delivered reports whether the message with this key got through in the last two hours. After a
// restart a retry may repeat a message once; that is accepted.
func Delivered(key string) bool {
	dedupeMu.Lock()
	defer dedupeMu.Unlock()
	at, ok := dedupeSeen[key]
	return ok && time.Since(at) < dedupeTTL
}

// MarkDelivered remembers that the message with this key got through.
func MarkDelivered(key string) {
	dedupeMu.Lock()
	defer dedupeMu.Unlock()
	now := time.Now()
	dedupeSeen[key] = now
	if len(dedupeSeen) > 2048 {
		for k, at := range dedupeSeen {
			if now.Sub(at) > dedupeTTL {
				delete(dedupeSeen, k)
			}
		}
	}
}
