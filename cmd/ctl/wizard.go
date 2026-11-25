package main

// writeConfig stores a new hearthgate.yml, owned like the project directory.
// Without -config that is generated/hearthgate.yml, and ctl then makes the
// top-level link to it.
func (a *app) writeConfig(content []byte) error {
	p := a.project()
	if err := p.WriteConfig(content); err != nil {
		return err
	}
	return p.SettleConfig()
}
