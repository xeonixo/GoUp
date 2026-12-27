package sqlite

func freeDiskSpace(dir string) (uint64, error) {
	free, _, err := DiskSpace(dir)
	return free, err
}

// DiskLevel rates the free space of the data directory.
type DiskLevel int

const (
	DiskOK DiskLevel = iota
	DiskLow
	// DiskFull means that writes, and with them checks and alerts, will soon fail.
	DiskFull
)

// RateDiskSpace uses fixed limits, and a share of the filesystem where that is
// less, so that a small volume does not count as low all the time.
func RateDiskSpace(free, total uint64) DiskLevel {
	switch {
	case total == 0: // unknown
		return DiskOK
	case free < min(200<<20, total/50):
		return DiskFull
	case free < min(1<<30, total/10):
		return DiskLow
	}
	return DiskOK
}
