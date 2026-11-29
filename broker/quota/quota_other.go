//go:build !linux

package quota

import (
	"errors"
	"os"
)

var errNotLinux = errors.New("not Linux")

func setProject(*os.File, uint32, bool) error { return errNotLinux }
func getProject(*os.File) (uint32, error)     { return 0, errNotLinux }
func statUsage(*os.File) (Usage, error)       { return Usage{}, errNotLinux }
func enforced(fn func() error) error          { return fn() }
