//go:build !unix

package monitor

// statusOpenFlags: no extra flags off Unix; the Lstat and Fstat checks in
// readStatusFile still refuse links and non-regular files.
const statusOpenFlags = 0
