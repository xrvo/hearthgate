//go:build !unix

package project

// DirOwner reports no owner where there are no Unix file owners.
func DirOwner(string) (uid, gid int, ok bool) { return 0, 0, false }

// FileOwner reports no owner where there are no Unix file owners.
func FileOwner(string) (uid, gid int, ok bool) { return 0, 0, false }

// ChownTree does nothing where there are no Unix file owners.
func ChownTree(string, int, int) {}
