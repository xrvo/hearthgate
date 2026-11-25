package main

// writeConfig stores a new hearthgate.yml, owned like the project directory.
func (a *app) writeConfig(content []byte) error { return a.project().WriteConfig(content) }
