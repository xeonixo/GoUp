package httpserver

import "testing"

// isTimeoutMessage hides the latency of results that carry no real measurement. Aggregated
// checkers report these newer wordings instead of a socket timeout.
func TestIsTimeoutMessageRecognizesAggregateWordings(t *testing.T) {
	timeouts := []string{
		"timeout",
		"request timed out",
		"context deadline exceeded",
		"dial tcp: i/o timeout",
		"check budget exhausted",
		"ICMP dual stack check budget exhausted",
		"no addresses",
		"resolving resolver host dns.example returned no addresses",
		"no address",
		"tcp connect failed: no address for the selected family",
		"IPv6 n/a (no address)",
		"canceled",
		"IPv6 canceled",
	}
	for _, message := range timeouts {
		if !isTimeoutMessage(message) {
			t.Errorf("isTimeoutMessage(%q) = false, want true", message)
		}
	}

	fine := []string{
		"",
		"HTTP 200 OK",
		"ICMP dual stack ok",
		"up",
	}
	for _, message := range fine {
		if isTimeoutMessage(message) {
			t.Errorf("isTimeoutMessage(%q) = true, want false", message)
		}
	}
}
