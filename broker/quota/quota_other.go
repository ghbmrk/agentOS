//go:build !linux

package quota

import (
	"errors"
	"os"
)

var errNotLinux = errors.New("not Linux")

func getInfo(*os.File) error                                 { return errNotLinux }
func setProject(*os.File, uint32, bool) error                { return errNotLinux }
func getProject(*os.File) (uint32, error)                    { return 0, errNotLinux }
func setLimits(*os.File, uint32, int64, int64) error         { return errNotLinux }
func hasLimits(*os.File, uint32, int64, int64) (bool, error) { return false, errNotLinux }
func statUsage(*os.File) (Usage, error)                      { return Usage{}, errNotLinux }
func enforced(fn func() error) error                         { return fn() }
