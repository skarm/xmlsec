//go:build darwin || linux

package dirlock

import (
	"errors"
	"os"
	"runtime"
	"syscall"
)

func tryAcquire(dir *os.File) error {
	err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	runtime.KeepAlive(dir)

	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrBusy
	}

	return err
}

// Private checks ownership by the effective user, exact permissions and,
// for files, absence of other hard links. Callers must also check file type.
func Private(info os.FileInfo, mode os.FileMode) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)

	return ok && int64(stat.Uid) == int64(os.Geteuid()) && info.Mode().Perm() == mode &&
		(info.IsDir() || stat.Nlink == 1)
}
