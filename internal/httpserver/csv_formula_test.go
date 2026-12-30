package httpserver

import "testing"

func TestCSVTextCell(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"=1+1", "'=1+1"},
		{"+2+2", "'+2+2"},
		{"-2-2", "'-2-2"},
		{"@SUM(A1:A2)", "'@SUM(A1:A2)"},
		{"\t=1+1", "'\t=1+1"},
		{"\r=1+1", "'\r=1+1"},
		{"plain text", "plain text"},
		{"1+1", "1+1"},
		{"99.95%", "99.95%"},
		{"2026-01-02", "2026-01-02"},
		{"", ""},
	} {
		if got := csvTextCell(tc.in); got != tc.want {
			t.Errorf("csvTextCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
