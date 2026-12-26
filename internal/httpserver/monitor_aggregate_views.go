package httpserver

import (
	"goup/internal/monitor"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// info is a translation key.
func aggregateServiceStatus(items []monitorView) (label string, class string, info string) {
	if len(items) == 0 {
		return "UNKNOWN", "status-UNKNOWN", "dashboard.group.status.no_monitors"
	}
	hasDown := false
	hasDegraded := false
	hasUnknown := false
	hasPaused := false
	hasUp := false
	hasMaintenance := false
	for _, item := range items {
		switch item.StatusLabel {
		case "MAINTENANCE":
			// Planned work neither makes a group look broken nor healthy.
			hasMaintenance = true
		case "DOWN":
			hasDown = true
		case "DEGRADED":
			hasDegraded = true
		case "UP":
			hasUp = true
		case "PAUSED":
			hasPaused = true
		default:
			hasUnknown = true
		}
	}
	if hasMaintenance && !hasDown && !hasDegraded && !hasUnknown && !hasPaused && !hasUp {
		return "MAINTENANCE", "status-MAINTENANCE", "dashboard.group.status.maintenance"
	}
	hasOnlyDown := hasDown && !hasUp && !hasDegraded && !hasUnknown && !hasPaused
	hasOnlyUnknown := hasUnknown && !hasUp && !hasDown && !hasDegraded && !hasPaused
	switch {
	case hasOnlyDown:
		return "DOWN", "status-DOWN", "dashboard.group.status.outage"
	case hasOnlyUnknown:
		return "UNKNOWN", "status-UNKNOWN", "dashboard.group.status.unknown"
	case hasDown:
		return "DEGRADED", "status-DEGRADED", "dashboard.group.status.outage"
	case hasDegraded:
		return "DEGRADED", "status-DEGRADED", "dashboard.group.status.degraded"
	// A paused monitor is switched off on purpose and does not make its group look broken.
	case hasUp && !hasUnknown:
		return "UP", "status-UP", "dashboard.group.status.all_up"
	case hasPaused && !hasUp && !hasUnknown:
		return "PAUSED", "status-PAUSED", "dashboard.group.status.paused"
	default:
		return "DEGRADED", "status-DEGRADED", "dashboard.group.status.mixed"
	}
}

func aggregateServiceTrendPoints(items []monitorView) []trendPointView {
	if len(items) == 0 {
		return nil
	}
	buckets := make([]trendPointView, len(items[0].TrendPoints))
	type aggregate struct {
		totalChecks     int
		effectiveChecks int
		upChecks        int
		latencyChecks   int
		latencySum      int
		hasMinMS        bool
		minMS           int
		maxMS           int
	}
	agg := make([]aggregate, len(items[0].TrendPoints))
	for i, point := range items[0].TrendPoints {
		buckets[i] = trendPointView{
			BucketRaw: point.BucketRaw,
			Format:    point.Format,
			Class:     "trend-none",
			Label:     "Keine Daten",
		}
	}
	for _, item := range items {
		for i, point := range item.TrendPoints {
			if i >= len(agg) || point.EffectiveChecks <= 0 {
				continue
			}
			agg[i].totalChecks += point.Checks
			agg[i].effectiveChecks += point.EffectiveChecks
			agg[i].upChecks += point.UpChecks
			agg[i].latencyChecks += point.LatencyChecks
			agg[i].latencySum += point.LatencySumMS
			if point.LatencyChecks > 0 && (!agg[i].hasMinMS || point.MinMS < agg[i].minMS) {
				agg[i].hasMinMS = true
				agg[i].minMS = point.MinMS
			}
			if point.LatencyChecks > 0 && point.MaxMS > agg[i].maxMS {
				agg[i].maxMS = point.MaxMS
			}
		}
	}
	for i := range buckets {
		if agg[i].effectiveChecks <= 0 {
			continue
		}
		buckets[i].Percent = float64(uptimeBasisPoints(agg[i].upChecks, agg[i].effectiveChecks)) / 100
		buckets[i].Checks = agg[i].totalChecks
		buckets[i].UpChecks = agg[i].upChecks
		buckets[i].EffectiveChecks = agg[i].effectiveChecks
		buckets[i].LatencySumMS = agg[i].latencySum
		buckets[i].LatencyChecks = agg[i].latencyChecks
		if agg[i].latencyChecks > 0 {
			buckets[i].AvgMS = agg[i].latencySum / agg[i].latencyChecks
		}
		buckets[i].MinMS = agg[i].minMS
		buckets[i].MaxMS = agg[i].maxMS
		buckets[i].Label = formatUptimePercent(agg[i].upChecks, agg[i].effectiveChecks) + " Uptime · " + strconv.Itoa(agg[i].effectiveChecks) + " Checks"
		switch {
		case agg[i].upChecks == agg[i].effectiveChecks:
			buckets[i].Class = "trend-up"
		case agg[i].upChecks == 0:
			buckets[i].Class = "trend-down"
		default:
			buckets[i].Class = "trend-degraded"
		}
	}
	return buckets
}

// uptimeShort reduces an uptime label such as "99.95% Uptime / 24h" to its percentage for the board column.
func uptimeShort(label string) string {
	if value, _, _ := strings.Cut(label, " "); strings.HasSuffix(value, "%") {
		if value == "100.00%" {
			return "100%"
		}
		return value
	}
	return "—"
}

func (v monitorView) UptimeShort() string             { return uptimeShort(v.UptimeLabel) }
func (v monitorServiceGroupView) UptimeShort() string { return uptimeShort(v.UptimeLabel) }

func summarizeTrendPoints(points []trendPointView) string {
	up, effective := 0, 0
	for _, point := range points {
		up += point.UpChecks
		effective += point.EffectiveChecks
	}
	if effective == 0 {
		return "Keine Daten"
	}
	return formatUptimePercent(up, effective) + " Uptime"
}

func (s *Server) redirectDashboardPath(r *http.Request, trend string, notice string, errText string) string {
	base := s.tenantAppBase(r)
	values := url.Values{}
	if strings.TrimSpace(trend) != "" {
		values.Set("trend", strings.TrimSpace(trend))
	}
	if strings.TrimSpace(notice) != "" {
		values.Set("notice", strings.TrimSpace(notice))
	}
	if strings.TrimSpace(errText) != "" {
		values.Set("error", strings.TrimSpace(errText))
	}
	encoded := values.Encode()
	if encoded == "" {
		return base
	}
	return base + "?" + encoded
}

func reorderMonitorIDs(items []int64, draggedID int64, targetID int64) ([]int64, bool) {
	if draggedID == targetID {
		return items, true
	}
	draggedIndex := -1
	targetIndex := -1
	for idx, item := range items {
		if item == draggedID {
			draggedIndex = idx
		}
		if item == targetID {
			targetIndex = idx
		}
	}
	if draggedIndex == -1 || targetIndex == -1 {
		return nil, false
	}
	reordered := make([]int64, 0, len(items))
	for idx, item := range items {
		if idx == draggedIndex {
			continue
		}
		reordered = append(reordered, item)
	}
	if draggedIndex < targetIndex {
		targetIndex--
	}
	updated := make([]int64, 0, len(items))
	updated = append(updated, reordered[:targetIndex]...)
	updated = append(updated, draggedID)
	updated = append(updated, reordered[targetIndex:]...)
	return updated, true
}

func monitorGroupingTokens(value string) []string {
	replacer := strings.NewReplacer("-", " ", "_", " ", "/", " ", ".", " ", "(", " ", ")", " ", ":", " ")
	normalized := strings.ToLower(strings.TrimSpace(replacer.Replace(value)))
	if normalized == "" {
		return nil
	}

	stopWords := map[string]struct{}{
		"https":      {},
		"http":       {},
		"tcp":        {},
		"icmp":       {},
		"smtp":       {},
		"imap":       {},
		"dns":        {},
		"sdns":       {},
		"doh":        {},
		"dot":        {},
		"doq":        {},
		"doh3":       {},
		"udp":        {},
		"whois":      {},
		"heartbeat":  {},
		"tls":        {},
		"starttls":   {},
		"monitor":    {},
		"check":      {},
		"health":     {},
		"status":     {},
		"server":     {},
		"service":    {},
		"prod":       {},
		"production": {},
		"staging":    {},
		"stage":      {},
		"test":       {},
		"validation": {},
	}

	parts := strings.Fields(normalized)
	filtered := make([]string, 0, len(parts))
	for _, part := range parts {
		if _, blocked := stopWords[part]; blocked {
			continue
		}
		filtered = append(filtered, part)
	}
	return filtered
}

func monitorTargetHost(target string) string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err == nil {
			return parsed.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return host
	}
	return trimmed
}

func monitorKindLabel(kind monitor.Kind) string {
	switch kind {
	case monitor.KindHTTPS:
		return "HTTP(S)"
	case monitor.KindTCP:
		return "TCP"
	case monitor.KindICMP:
		return "ICMP"
	case monitor.KindSMTP:
		return "SMTP"
	case monitor.KindIMAP:
		return "IMAP"
	case monitor.KindDNS:
		return "DNS"
	case monitor.KindSDNS:
		return "Secure DNS"
	case monitor.KindUDP:
		return "UDP"
	case monitor.KindWhois:
		return "WHOIS"
	case monitor.KindHeartbeat:
		return "Heartbeat"
	case monitor.KindPrometheus:
		return "Prometheus"
	case monitor.KindGRPC:
		return "gRPC"
	default:
		return strings.ToUpper(string(kind))
	}
}
