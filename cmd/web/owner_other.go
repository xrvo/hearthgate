//go:build !linux

package main

import (
	"errors"
	"io"
)

// becomeOwner: web runs only in its Linux container, where it can drop
// privileges.
func becomeOwner(string, string, io.Writer) error {
	return errors.New("the web UI runs only on Linux, in the hearthgate container")
}
