//go:build !linux

package pool

import (
	"errors"
	"os"
)

var errNotLinux = errors.New("not Linux")

func getInfo(*os.File) error                                 { return errNotLinux }
func setLimits(*os.File, uint32, int64, int64) error         { return errNotLinux }
func hasLimits(*os.File, uint32, int64, int64) (bool, error) { return false, errNotLinux }
