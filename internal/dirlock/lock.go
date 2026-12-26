// Package dirlock serializes cooperating processes on a stable local directory.
package dirlock

import (
	"errors"
	"os"
)

// ErrBusy indicates another open file description holds the lock.
var ErrBusy = errors.New("directory locked")

// TryAcquire takes an exclusive advisory lock until dir is closed. Each
// contender must independently open the same directory and keep it open.
// Never replace or rename that directory while it is in service.
func TryAcquire(dir *os.File) error {
	return tryAcquire(dir)
}
