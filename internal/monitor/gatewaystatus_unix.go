//go:build unix

package monitor

import "syscall"

// statusOpenFlags refuse a symbolic link and keep a FIFO from blocking the
// open; Read then rejects anything that isn't a regular file.
const statusOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
