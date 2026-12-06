package main

// writeConfig stores a new hearthgate.yml. CB6: without -config that is
// <dir>/hearthgate.yml itself; there is no link any more.
func (a *app) writeConfig(content []byte) error {
	return a.project().WriteConfig(content)
}
