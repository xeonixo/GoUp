package monitor

import (
	"sync"
	"testing"
	"time"
)

// Monitor IDs are per-tenant sequences: the same numeric ID in two tenants belongs to
// two different monitors. The process-wide dispatch lock must therefore be namespaced,
// or a slow notifier in tenant A freezes an unrelated monitor in tenant B.
func TestDispatchLockIsNamespacedPerTenant(t *testing.T) {
	tenantA := NewTenantDispatcher(nil, &runnerTestStore{}, 1)
	tenantB := NewTenantDispatcher(nil, &runnerTestStore{}, 2)

	unlockOnce := sync.Once{}
	unlockRaw := lockMonitorDispatch(tenantA.lockNamespace, 7)
	unlockA := func() { unlockOnce.Do(unlockRaw) }

	// Another tenant must not wait on tenant A's lock for the same numeric ID.
	across := make(chan struct{})
	go func() {
		unlockB := lockMonitorDispatch(tenantB.lockNamespace, 7)
		unlockB()
		close(across)
	}()
	select {
	case <-across:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("dispatch lock of tenant B waits on tenant A's lock for the same monitor ID")
	}

	// Within one tenant the same monitor must still serialize: the lock is held
	// until it is released.
	within := make(chan struct{})
	go func() {
		unlockInner := lockMonitorDispatch(tenantA.lockNamespace, 7)
		unlockInner()
		close(within)
	}()
	select {
	case <-within:
		t.Fatal("same-tenant lock was not held")
	case <-time.After(100 * time.Millisecond):
	}
	unlockA()
	select {
	case <-within:
	case <-time.After(2 * time.Second):
		t.Fatal("same-tenant lock was not released")
	}
}
