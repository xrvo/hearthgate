//go:build unix

package monitor

import "syscall"

// requestLogOpenFlags: don't follow a link, don't wait on a FIFO.
const requestLogOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
