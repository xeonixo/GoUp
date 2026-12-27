package monitor

import (
	"testing"
	"time"
)

func berlinWindow(t *testing.T, startLocal, endLocal time.Time) MaintenanceWindow {
	t.Helper()
	return MaintenanceWindow{
		StartsAt: startLocal.UTC(), EndsAt: endLocal.UTC(),
		Timezone: "Europe/Berlin", Recurrence: RecurrenceDaily, Scope: MaintenanceScopeAll,
	}
}

// TestMaintenanceWindowKeepsWallClockEndAcrossDST covers the night the clock goes back: the daily
// window must end at its configured local time, not an hour early (which alerted during planned
// work).
func TestMaintenanceWindowKeepsWallClockEndAcrossDST(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip("tzdata unavailable")
	}
	w := berlinWindow(t, time.Date(2026, 10, 20, 23, 0, 0, 0, berlin), time.Date(2026, 10, 21, 6, 0, 0, 0, berlin))
	if !w.ActiveAt(time.Date(2026, 10, 25, 5, 30, 0, 0, berlin)) {
		t.Fatalf("window ended before its configured 06:00 local time")
	}
	if w.ActiveAt(time.Date(2026, 10, 25, 6, 30, 0, 0, berlin)) {
		t.Fatalf("window still active after its configured 06:00 local time")
	}
}

// TestMaintenanceFullDayCoversTheWholeDSTDay keeps a 00:00-24:00 window covering the complete local
// day, including the hour that is repeated.
func TestMaintenanceFullDayCoversTheWholeDSTDay(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip("tzdata unavailable")
	}
	w := berlinWindow(t, time.Date(2026, 10, 20, 0, 0, 0, 0, berlin), time.Date(2026, 10, 21, 0, 0, 0, 0, berlin))
	if !w.ActiveAt(time.Date(2026, 10, 25, 23, 30, 0, 0, berlin)) {
		t.Fatalf("full-day window does not cover the late hour of the DST day")
	}
}

// TestMaintenanceWindowDoesNotOverrunOnSpringDST covers the night the clock goes forward: the
// window must not run an hour longer and hide real outages.
func TestMaintenanceWindowDoesNotOverrunOnSpringDST(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip("tzdata unavailable")
	}
	w := berlinWindow(t, time.Date(2027, 3, 20, 23, 0, 0, 0, berlin), time.Date(2027, 3, 21, 6, 0, 0, 0, berlin))
	if w.ActiveAt(time.Date(2027, 3, 28, 6, 30, 0, 0, berlin)) {
		t.Fatalf("window ran past its configured 06:00 local time")
	}
	if !w.ActiveAt(time.Date(2027, 3, 28, 5, 30, 0, 0, berlin)) {
		t.Fatalf("window ended before its configured 06:00 local time")
	}
}
