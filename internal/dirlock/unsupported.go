//go:build !darwin && !linux

package dirlock

import (
	"errors"
	"os"
)

func tryAcquire(*os.File) error {
	return errors.ErrUnsupported
}

// Private fails closed when the owner cannot be verified.
func Private(os.FileInfo, os.FileMode) bool { return false }
