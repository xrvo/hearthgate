package render

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// TestEdgeHashSpec pins 45899's hash to the definition in spikes/formats.md.
func TestEdgeHashSpec(t *testing.T) {
	files := Files{
		EdgeCompose:       {Content: []byte("a")},
		EdgeNginxConf:     {Content: []byte("bc")},
		HomeCaddyJSON:     {Content: []byte("not covered")},
		EdgeWireGuardConf: {Content: []byte("")},
	}
	sum := sha256.Sum256([]byte("compose.yml\x001\x00a" + "nginx/nginx.conf\x002\x00bc" + "wireguard/wg0.conf\x000\x00"))
	if got, want := EdgeHash(files), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("EdgeHash = %s, want %s", got, want)
	}
	if got := EdgeAnswer("ab"); got != "hearthgate-edge files=sha256:ab" {
		t.Fatalf("EdgeAnswer = %q", got)
	}
}

func TestRenderedFilesContract(t *testing.T) {
	if len(FileAction) != 7 {
		t.Fatalf("FileAction has %d files, want the 7 rendered files", len(FileAction))
	}
	// Home's files apply by themselves; each edge file has a command.
	for path, a := range FileAction {
		if home := strings.HasPrefix(path, HomePrefix); home != (len(a.Commands()) == 0) {
			t.Errorf("%s: %d has commands %q", path, a, a.Commands())
		}
	}
	// Every renderer refuses an empty Input.
	for _, f := range []func(Input) (Files, error){RenderHomeTunnel, RenderCaddy, RenderEdgeTunnel, RenderEdgeCompose, RenderAll} {
		if files, err := f(Input{}); err == nil || files != nil {
			t.Fatalf("a renderer given no input returned %v, %v", files.Paths(), err)
		}
	}
}
