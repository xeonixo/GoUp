package httpserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A monitor with a long history takes a while to delete. Reloading the page must not undo that.
func TestDeleteMonitorOutlivesTheRequest(t *testing.T) {
	wait := deleteMonitorsWait
	t.Cleanup(func() { deleteMonitorsWait = wait })
	deleteMonitorsWait = 0

	e := newSecEnv(t)
	e.addUser(e.a, "admin")
	e.seed(e.a, 0)
	waitGone := func(id int64) {
		t.Helper()
		for range 200 {
			if _, err := e.a.st.GetMonitorSnapshot(t.Context(), id); errors.Is(err, sql.ErrNoRows) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Errorf("monitor %d still exists", id)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
	if _, _, err := e.s.deleteMonitors(req, e.a.st, []int64{e.a.monitorID}); err != nil {
		t.Fatal(err)
	}
	waitGone(e.a.monitorID)

	rec := e.do(secReq{method: http.MethodPost, path: "/" + e.a.Slug + "/monitors/delete", cookies: e.a.cookies["admin"],
		form: map[string][]string{"id": {fmt.Sprint(e.a.remoteID)}}})
	if location := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(location, "notice=") {
		t.Errorf("delete: %d %s", rec.Code, location)
	}
	waitGone(e.a.remoteID) // before the test closes the database
}
