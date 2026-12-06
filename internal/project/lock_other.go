//go:build !unix

package project

import "os"

// tryFlock always succeeds where there are no flocks: Hearthgate runs on
// Linux, and this only lets the package build elsewhere.
func tryFlock(*os.File) (bool, error) { return true, nil }

func unflock(*os.File) {}
