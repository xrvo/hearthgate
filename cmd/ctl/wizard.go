package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	proj "github.com/xrvo/hearthgate/internal/project"
)

// interview asks the questions. It returns errNoAnswer, having asked nothing
// that was answered, when there is nobody to ask.
func (a *app) interview() (*proj.Answers, error) {
	// Stand-ins that are valid, so each answer is judged on its own.
	w := &proj.Answers{Address: "192.0.2.1", Host: "a.example.org", Target: "a:1"}
	fmt.Fprintf(a.out, "There is no %s yet. Four questions will write one; press Ctrl-C to stop.\n\n", filepath.Base(a.cfgPath))

	questions := []struct {
		prompt string
		field  string
		set    func(string)
		empty  string // what to say when the answer may not be empty
	}{
		{"Public IP address or hostname of your VPS: ", "edge.address", func(s string) { w.Address = s }, "the VPS address is needed: it is where home connects to"},
		{"SSH user on the VPS that can run docker, such as root or ubuntu\n(leave empty to install the edge yourself): ", "edge.ssh", func(s string) { w.SSHUser = s }, ""},
		{"First hostname to publish, such as photos.yourdomain.com: ", "publish", func(s string) { w.Host = strings.ToLower(s) }, "a hostname is needed: it is the public name of your service"},
		{"Home container and port it should reach, such as immich-server:2283: ", "publish", func(s string) { w.Target = s }, "a target is needed, as container:port"},
	}
	for i, q := range questions {
		for {
			answer, err := a.ask(q.prompt)
			if err != nil {
				if errors.Is(err, errNoAnswer) && i > 0 {
					return nil, errCancelled
				}
				return nil, err
			}
			if answer == "" && q.empty != "" {
				fmt.Fprintf(a.out, "  %s\n", q.empty)
				continue
			}
			q.set(answer)
			if p := w.Problem(q.field); p != "" {
				fmt.Fprintf(a.out, "  %s\n", p)
				continue
			}
			break
		}
	}
	return w, nil
}

// writeConfig stores a new hearthgate.yml, owned like the project directory.
func (a *app) writeConfig(content []byte) error { return a.project().WriteConfig(content) }
