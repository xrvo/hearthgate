//go:build !unix

package monitor_test

import "errors"

func mkfifo(string) error { return errors.New("not supported") }
