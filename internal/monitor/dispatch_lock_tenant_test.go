package monitor

import (
	"testing"
	"time"
)

// Monitor IDs are per-tenant sequences: the same numeric ID in two tenants belongs to
// two different monitors. The process-wide dispatch lock must therefore be namespaced,
// or a slow notifier in tenant A freezes an unrelated monitor in tenant B.
func TestDispatchLockIsNamespacedPerTenant(t *testing.T) {
	tenantA := NewTenantDispatcher(nil, &runnerTestStore{}, 1)
	tenantB := NewTenantDispatcher(nil, &runnerTestStore{}, 2)

	unlockA := lockMonitorDispatch(tenantA.lockNamespace, 7)
	defer unlockA()

	acquired := make(chan struct{})
	go func() {
		unlockB := lockMonitorDispatch(tenantB.lockNamespace, 7)
		unlockB()
		close(acquired)
	}()
	select {
	case <-acquired:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("dispatch lock of tenant B waits on tenant A's lock for the same monitor ID")
	}

	// Within one tenant the lock must still serialize.
	unlockA2 := lockMonitorDispatch(tenantA.lockNamespace, 7)
	blocked := make(chan struct{})
	go func() {
		unlockInner := lockMonitorDispatch(tenantA.lockNamespace, 7)
		unlockInner()
		close(blocked)
	}()
	select {
	case <-blocked:
		t.Fatal("same-tenant lock was not held")
	case <-time.After(100 * time.Millisecond):
	}
	unlockA2()
	<-blocked
}
