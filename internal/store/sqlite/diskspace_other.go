//go:build !unix

package sqlite

import "math"

// DiskSpace is not implemented on this platform; total is 0 and space checks pass.
func DiskSpace(string) (free, total uint64, err error) {
	return math.MaxUint64, 0, nil
}
