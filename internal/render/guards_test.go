package render

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type logged struct {
	Services map[string]struct {
		Logging struct {
			Driver  string            `yaml:"driver"`
			Options map[string]string `yaml:"options"`
		} `yaml:"logging"`
		Command []string `yaml:"command"`
	} `yaml:"services"`
}

func wantLogCap(t *testing.T, what string, data []byte) logged {
	t.Helper()
	var c logged
	if err := yaml.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Services) == 0 {
		t.Fatalf("%s has no services", what)
	}
	for name, svc := range c.Services {
		l := svc.Logging
		if l.Driver != "json-file" || l.Options["max-size"] != "10m" || l.Options["max-file"] != "3" {
			t.Errorf("%s: service %s must cap its log (json-file, max-size 10m, max-file 3), has %+v", what, name, l)
		}
	}
	return c
}

// A container's log grows without bound under the default driver settings; a
// noisy or compromised one could fill the host's disk.
func TestEveryServiceCapsItsLog(t *testing.T) {
	home, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	c := wantLogCap(t, "docker-compose.yml", home)
	for _, svc := range []string{"gateway", "caddy", "stream", "hearthgate", "ctl"} {
		if _, ok := c.Services[svc]; !ok {
			t.Errorf("docker-compose.yml has no %s service", svc)
		}
	}
	files, _ := mustRender(t, sample)
	edge := wantLogCap(t, "edge compose", files[EdgeDir+"docker-compose.yml"].Content)
	if len(edge.Services) != 2 {
		t.Errorf("edge compose has %d services, want tunnel and proxy", len(edge.Services))
	}
}

// guardRegexp builds, from the compose file's own start-up script, the
// regexp the guard in the caddy or stream service holds every line of the
// config to.
func guardRegexp(t *testing.T, svc string) *regexp.Regexp {
	t.Helper()
	data, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var c logged
	if err := yaml.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	script := strings.Join(c.Services[svc].Command, "\n")
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`\b(S|IP|HOST)='([^']*)'`).FindAllStringSubmatch(script, -1) {
		vars[m[1]] = m[2]
	}
	m := regexp.MustCompile(`(?m)^OK="(.*)"$`).FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("%s: no OK=\"...\" whitelist in its command", svc)
	}
	re := m[1]
	for k, v := range vars {
		re = strings.ReplaceAll(re, "$$"+k, v) // compose writes $$ for the shell's $
	}
	if strings.Contains(re, "$") {
		t.Fatalf("%s: whitelist still has a variable after substitution: %s", svc, re)
	}
	return regexp.MustCompile("^(?:" + re + ")$")
}

// What the guards accept is what render emits, and nothing that gives root
// code or file access in the container.
func TestStreamAndCaddyGuardsAcceptRenderedConfigsOnly(t *testing.T) {
	good := sample + "tls: {ca: letsencrypt-staging, email: me@example.com}\nmonitoring: {traffic: true}\n"
	variants := []string{sample, good, sample + "tls: {ca: internal}\n", "edge: {address: 203.0.113.5}\npublish: {a.example.com: app:80}\n"}
	cases := []struct {
		svc, path string
		bad       []string
	}{
		{"stream", HomeDir + "stream/nginx.conf", []string{
			"load_module /etc/hearthgate/evil.so;", "include /etc/passwd;", "perl_modules x;", "js_import x;",
			"lua_package_path x;", "user root;", "daemon on;", "worker_processes 1; load_module x;",
			"listen 10.0.0.1:80; proxy_pass 1.2.3.4:5;", "ssl_certificate /data/x;", "access_log /etc/x;",
			"error_log /etc/cron.d/x;", "pid /etc/x;", "return 200 ok;", "listen $x:80;", "}}",
		}},
		{"caddy", HomeDir + "caddy/Caddyfile", []string{
			"file_server", "\tfile_server browse", "\troot * /data", "root * /data", "import /etc/x", "\timport hearthgate_log x", "exec cat /data",
			"templates", "\"file_server\"", "admin :2019", "storage file_system /x", "tls /data/a.pem /data/a.key",
			"\treverse_proxy unix//run/x.sock", "\treverse_proxy app:80 {", "respond \"x\"", "acme_ca https://evil.example",
			"a.example.com { file_server }", "\toutput file /etc/cron.d/x {", "{$X}", "handle {", "\\",
		}},
	}
	for _, tc := range cases {
		re := guardRegexp(t, tc.svc)
		for _, v := range variants {
			files, _ := mustRender(t, v)
			for _, l := range strings.Split(content(t, files, tc.path), "\n") {
				if !re.MatchString(l) {
					t.Errorf("%s guard refuses a line render emits: %q", tc.svc, l)
				}
			}
		}
		for _, l := range tc.bad {
			if re.MatchString(l) {
				t.Errorf("%s guard accepts %q", tc.svc, l)
			}
		}
	}
}
