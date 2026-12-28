package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"goup/internal/monitor"
)

var errDispatchWriteFailure = errors.New("database refuses writes")

type dispatchWriteFailureStore struct {
	*Store
	failWrites   bool
	announcedErr error
	enqueueErr   error
}

func (s *dispatchWriteFailureStore) SaveMonitorResult(ctx context.Context, result monitor.Result) error {
	if s.failWrites {
		return errDispatchWriteFailure
	}
	return s.Store.SaveMonitorResult(ctx, result)
}

func (s *dispatchWriteFailureStore) SaveMonitorResultIfCurrent(ctx context.Context, result monitor.Result, checkHash string) (bool, error) {
	if s.failWrites {
		return false, errDispatchWriteFailure
	}
	return s.Store.SaveMonitorResultIfCurrent(ctx, result, checkHash)
}

func (s *dispatchWriteFailureStore) RecordMonitorState(ctx context.Context, monitorID int64, status monitor.Status, message string, checkedAt time.Time) error {
	if s.failWrites {
		return errDispatchWriteFailure
	}
	return s.Store.RecordMonitorState(ctx, monitorID, status, message, checkedAt)
}

func (s *dispatchWriteFailureStore) RecordNotificationEvent(ctx context.Context, monitorID, endpointID int64, eventType string, deliveredAt *time.Time, errorMessage string) error {
	if s.failWrites {
		return errDispatchWriteFailure
	}
	return s.Store.RecordNotificationEvent(ctx, monitorID, endpointID, eventType, deliveredAt, errorMessage)
}

func (s *dispatchWriteFailureStore) SetMonitorAnnouncedStatus(ctx context.Context, monitorID int64, status monitor.Status) error {
	if s.failWrites || s.announcedErr != nil {
		return errDispatchWriteFailure
	}
	return s.Store.SetMonitorAnnouncedStatus(ctx, monitorID, status)
}

func (s *dispatchWriteFailureStore) SetMonitorLastAlert(ctx context.Context, monitorID int64, at *time.Time) error {
	if s.failWrites {
		return errDispatchWriteFailure
	}
	return s.Store.SetMonitorLastAlert(ctx, monitorID, at)
}

func (s *dispatchWriteFailureStore) EnqueueNotificationRetry(ctx context.Context, params monitor.NotificationRetryParams) error {
	if s.failWrites || s.enqueueErr != nil {
		return errDispatchWriteFailure
	}
	return s.Store.EnqueueNotificationRetry(ctx, params)
}

func TestProcessResultAnnouncesOnceDuringWriteFailuresAndRecovery(t *testing.T) {
	ctx, base, id, _, snapshot, started, notifier := newGenerationFixture(t)
	store := &dispatchWriteFailureStore{Store: base, failWrites: true}
	dispatcher := monitor.NewDispatcher(nil, store, notifier)
	dispatcher.SetLockNamespace(t.Name())

	if ok := dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown}); ok {
		t.Fatal("unsaved result reported success")
	}
	if ok := dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Second), Status: monitor.StatusDown}); ok {
		t.Fatal("second unsaved result reported success")
	}
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("notifications while writes fail = %d, want one: %+v", len(captured), captured)
	}

	store.failWrites = false
	if ok := dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(2 * time.Second), Status: monitor.StatusDown}); !ok {
		t.Fatal("result was not saved after writes recovered")
	}
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("notifications after recovery = %d, want no duplicate: %+v", len(captured), captured)
	}
	stored, err := base.ListMonitorResults(ctx, id, 10)
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored results = %d, want baseline and recovered save (err %v)", len(stored), err)
	}
}

func TestProcessResultDoesNotAlertForCanceledUnsavedResult(t *testing.T) {
	ctx, base, id, _, snapshot, started, notifier := newGenerationFixture(t)
	store := &dispatchWriteFailureStore{Store: base, failWrites: true}
	dispatcher := monitor.NewDispatcher(nil, store, notifier)
	dispatcher.SetLockNamespace(t.Name())
	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if ok := dispatcher.ProcessResult(canceled, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Second), Status: monitor.StatusDown}); ok {
		t.Fatal("canceled unsaved result reported success")
	}
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("canceled result changed notifications to %d, want the original one", len(captured))
	}
}

func TestProcessResultDoesNotRepeatAlertWhenAnnouncedWriteFails(t *testing.T) {
	ctx, base, id, _, snapshot, started, notifier := newGenerationFixture(t)
	store := &dispatchWriteFailureStore{Store: base, announcedErr: errDispatchWriteFailure}
	dispatcher := monitor.NewDispatcher(nil, store, notifier)
	dispatcher.SetLockNamespace(t.Name())

	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
	secondDispatcher := monitor.NewDispatcher(nil, store, notifier)
	secondDispatcher.SetLockNamespace(t.Name())
	secondDispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Second), Status: monitor.StatusDown})
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("notifications with announced writes failing = %d, want one", len(captured))
	}

	store.announcedErr = nil
	thirdDispatcher := monitor.NewDispatcher(nil, store, notifier)
	thirdDispatcher.SetLockNamespace(t.Name())
	thirdDispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(2 * time.Second), Status: monitor.StatusDown})
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("notifications after announced writes recover = %d, want no duplicate", len(captured))
	}
}

func TestProcessResultDoesNotRepeatAlertWhenRetryEnqueueFails(t *testing.T) {
	ctx, base, id, _, snapshot, started, baseNotifier := newGenerationFixture(t)
	notifier := &retryIntegrationNotifier{endpointID: baseNotifier.endpointID, fail: true}
	store := &dispatchWriteFailureStore{Store: base, announcedErr: errDispatchWriteFailure, enqueueErr: errDispatchWriteFailure}
	dispatcher := monitor.NewDispatcher(nil, store, notifier)
	dispatcher.SetLockNamespace(t.Name())

	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Second), Status: monitor.StatusDown})
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("delivery attempts with retry and announced writes failing = %d, want one", len(captured))
	}

	store.announcedErr = nil
	store.enqueueErr = nil
	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(2 * time.Second), Status: monitor.StatusDown})
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("delivery attempts after writes recover = %d, want no duplicate", len(captured))
	}
}

func TestProcessResultRequiresConfirmationForUnsavedResult(t *testing.T) {
	for _, tc := range []struct {
		name            string
		previousFailure bool
		wantCalls       int
	}{
		{name: "unconfirmed", wantCalls: 0},
		{name: "confirmed by stored streak", previousFailure: true, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, base, id, _, snapshot, started, notifier := newGenerationFixture(t)
			snapshot.Monitor.ConfirmAfter = 2
			if tc.previousFailure {
				if err := base.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: started.Add(-time.Second), Status: monitor.StatusDown}); err != nil {
					t.Fatalf("save previous failure: %v", err)
				}
			}
			store := &dispatchWriteFailureStore{Store: base, failWrites: true}
			dispatcher := monitor.NewDispatcher(nil, store, notifier)
			dispatcher.SetLockNamespace(t.Name())
			if ok := dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown}); ok {
				t.Fatal("unsaved result reported success")
			}
			if captured := notifier.captured(); len(captured) != tc.wantCalls {
				t.Fatalf("notifications = %d, want %d: %+v", len(captured), tc.wantCalls, captured)
			}
		})
	}
}

func TestProcessResultDoesNotRepeatAlertWhenOnlyRetryEnqueueFails(t *testing.T) {
	ctx, base, id, _, snapshot, started, baseNotifier := newGenerationFixture(t)
	notifier := &retryIntegrationNotifier{endpointID: baseNotifier.endpointID, fail: true}
	store := &dispatchWriteFailureStore{Store: base, enqueueErr: errDispatchWriteFailure}
	dispatcher := monitor.NewDispatcher(nil, store, notifier)
	dispatcher.SetLockNamespace(t.Name())

	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Second), Status: monitor.StatusDown})
	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("delivery attempts with only retry enqueue failing = %d, want one", len(captured))
	}
}
