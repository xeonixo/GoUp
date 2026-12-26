package remotenode

import (
	"log/slog"
	"sync"
)

// reportQueue is the in-memory FIFO collector and pending buffer for report
// results. Results produced by workers are pushed here and flushed in batches
// once per scheduler tick. When a flush fails, the batch is put back at the
// front and retried on the next tick. On overflow the oldest result is dropped
// (with a warning) so fresh results keep flowing.
type reportQueue struct {
	mu     sync.Mutex
	items  []reportResult
	logger *slog.Logger
}

func (q *reportQueue) push(items ...reportResult) {
	if len(items) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pushLocked(items...)
}

func (q *reportQueue) pushLocked(items ...reportResult) {
	for _, item := range items {
		if len(q.items) >= reportQueueCapacity {
			oldest := q.items[0]
			q.items = q.items[1:]
			q.warnDrop(oldest)
		}
		q.items = append(q.items, item)
	}
}

// pushFront re-queues a batch that failed to flush so FIFO order is preserved.
func (q *reportQueue) pushFront(items ...reportResult) {
	if len(items) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	merged := make([]reportResult, 0, len(items)+len(q.items))
	merged = append(merged, items...)
	merged = append(merged, q.items...)
	if len(merged) > reportQueueCapacity {
		overflow := merged[:len(merged)-reportQueueCapacity]
		merged = merged[len(merged)-reportQueueCapacity:]
		for _, item := range overflow {
			q.warnDrop(item)
		}
	}
	q.items = merged
}

// take removes and returns up to max results, oldest first.
func (q *reportQueue) take(max int) []reportResult {
	q.mu.Lock()
	defer q.mu.Unlock()
	if max > len(q.items) {
		max = len(q.items)
	}
	if max <= 0 {
		return nil
	}
	batch := make([]reportResult, max)
	copy(batch, q.items[:max])
	q.items = q.items[max:]
	return batch
}

func (q *reportQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

func (q *reportQueue) warnDrop(item reportResult) {
	if q.logger != nil {
		q.logger.Warn("pending report buffer full; dropping oldest result",
			"monitor_id", item.MonitorID, "capacity", reportQueueCapacity)
	}
}
