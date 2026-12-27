package sqlite

import "testing"

func TestRateDiskSpace(t *testing.T) {
	const (
		mib = uint64(1) << 20
		gib = uint64(1) << 30
	)
	tests := []struct {
		name        string
		free, total uint64
		want        DiskLevel
	}{
		{"unknown total", 0, 0, DiskOK},
		{"empty disk", 0, 10 * gib, DiskFull},
		{"below the fixed limit", 100 * mib, 100 * gib, DiskFull},
		{"low on a large disk", 500 * mib, 10 * gib, DiskLow},
		{"enough", 2 * gib, 10 * gib, DiskOK},
		{"small volume: full below its share", 10 * mib, 1 * gib, DiskFull},
		{"small volume: low below its share", 50 * mib, 1 * gib, DiskLow},
		{"small volume: enough", 500 * mib, 1 * gib, DiskOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RateDiskSpace(tt.free, tt.total); got != tt.want {
				t.Errorf("RateDiskSpace(%d, %d) = %v, want %v", tt.free, tt.total, got, tt.want)
			}
		})
	}
}
