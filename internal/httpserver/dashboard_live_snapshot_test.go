package httpserver

import (
	"fmt"
	"reflect"
	"testing"
)

func TestParseDashboardLiveRequestedBoardGroupsKeepsCommas(t *testing.T) {
	got := parseDashboardLiveRequestedBoardGroups("Web, Production")
	want := []string{"Web, Production"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("groups = %q, want %q", got, want)
	}
}

func TestParseDashboardLiveRequestedBoardGroupsReadsRepeatedValues(t *testing.T) {
	got := parseDashboardLiveRequestedBoardGroups("Web, Production", "DB", "Web, Production")
	want := []string{"Web, Production", "DB"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("groups = %q, want %q", got, want)
	}
}

func TestFilterDashboardLiveSnapshotBoardGroupsFallsBackToWholeBoard(t *testing.T) {
	snapshot := dashboardLiveSnapshotResponse{
		BoardHTML:       "whole board",
		BoardHash:       "whole hash",
		BoardGroupsHTML: map[string]string{"Web": "web html", "DB": "db html"},
		BoardGroupsHash: map[string]string{"Web": "web hash", "DB": "db hash"},
	}

	t.Run("unknown group", func(t *testing.T) {
		got := filterDashboardLiveSnapshotBoardGroups(snapshot, []string{"Web", "missing"})
		if got.BoardHTML != snapshot.BoardHTML || got.BoardHash != snapshot.BoardHash || !reflect.DeepEqual(got.BoardGroupsHTML, snapshot.BoardGroupsHTML) {
			t.Fatalf("incomplete request did not fall back to the whole board: %+v", got)
		}
	})

	t.Run("over cap", func(t *testing.T) {
		groups := make([]string, 65)
		snapshot.BoardGroupsHTML = make(map[string]string, len(groups))
		snapshot.BoardGroupsHash = make(map[string]string, len(groups))
		for i := range groups {
			groups[i] = fmt.Sprintf("group-%d", i)
			snapshot.BoardGroupsHTML[groups[i]] = "html"
			snapshot.BoardGroupsHash[groups[i]] = "hash"
		}
		got := filterDashboardLiveSnapshotBoardGroups(snapshot, groups)
		if got.BoardHTML != snapshot.BoardHTML || got.BoardHash != snapshot.BoardHash || len(got.BoardGroupsHTML) != len(groups) {
			t.Fatalf("over-cap request did not fall back to the whole board: %+v", got)
		}
	})
}

func TestFilterDashboardLiveSnapshotBoardGroupsOmitsWholeBoardHash(t *testing.T) {
	snapshot := dashboardLiveSnapshotResponse{
		BoardHTML:       "whole board",
		BoardHash:       "whole hash",
		BoardGroupsHTML: map[string]string{"Web, Production": "web html", "DB": "db html"},
		BoardGroupsHash: map[string]string{"Web, Production": "web hash", "DB": "db hash"},
	}
	got := filterDashboardLiveSnapshotBoardGroups(snapshot, []string{"Web, Production"})
	if got.BoardHTML != "" || got.BoardHash != "" {
		t.Fatalf("partial response carries a whole-board fragment or hash: %+v", got)
	}
	if !reflect.DeepEqual(got.BoardGroupsHTML, map[string]string{"Web, Production": "web html"}) || !reflect.DeepEqual(got.BoardGroupsHash, map[string]string{"Web, Production": "web hash"}) {
		t.Fatalf("partial response groups = %+v / %+v", got.BoardGroupsHTML, got.BoardGroupsHash)
	}
}
