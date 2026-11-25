package main

import proj "github.com/xrvo/hearthgate/internal/project"

// dirOwner returns the owner of the project directory. Inside the ctl
// container that is the host user who checked the project out.
func dirOwner(dir string) (uid, gid int, ok bool) { return proj.DirOwner(dir) }
