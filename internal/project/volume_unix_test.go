//go:build unix

package project

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/xrvo/hearthgate/internal/render"
)

// Files get their mode whatever the umask: 0640 in /out, the given mode in
// /data, under a umask that would strip group read (077) or add nothing
// (000).
func TestWriteModesIgnoreTheUmask(t *testing.T) {
	for _, mask := range []int{0o077, 0o000, 0o027} {
		old := syscall.Umask(mask)
		v, _ := testVolumes(t)
		err := v.WriteHome(render.HomeCaddyJSON, []byte("{}"))
		if err == nil {
			err = v.WriteData(SettingsFile, []byte("x"), DataFileMode)
		}
		if err == nil {
			err = v.WriteData(SSHPublicKeyFile, []byte("x"), 0o644)
		}
		syscall.Umask(old)
		if err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]os.FileMode{
			filepath.Join(v.Out, "caddy", "caddy.json"): render.HomeFileMode,
			filepath.Join(v.Data, SettingsFile):         DataFileMode,
			filepath.Join(v.Data, SSHPublicKeyFile):     0o644,
		} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != want {
				t.Errorf("umask %03o: %s: %v, want %v", mask, path, info.Mode().Perm(), want)
			}
		}
	}
}
