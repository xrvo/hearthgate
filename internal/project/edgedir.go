package project

// This file holds the look at the edge directory that SendEdge takes before
// it writes anything there: an install must not put Hearthgate's files over
// a directory someone else filled without the user saying so.
//
// What reaches the VPS's shell: the edge directory (edgeSendDir), constants,
// and the owner ID once it passed ValidEdgeOwnerID. The names the edge
// answers with are untrusted text: they are compared and, cleaned and cut,
// shown; never put on a command line.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// EdgeOwnerFile is the file, in the edge directory, that says which
// Hearthgate installed there: it holds that Hearthgate's EdgeOwner.ID.
const EdgeOwnerFile = ".hearthgate-owner"

// EdgeOwner is what SendEdge needs to tell an edge directory this Hearthgate
// installed from one it didn't.
type EdgeOwner struct {
	// ID identifies this Hearthgate: its deploy key's SHA256 fingerprint,
	// which must pass ValidEdgeOwnerID. Every send writes it in
	// EdgeOwnerFile.
	ID string
	// Replace installs into a directory that holds files Hearthgate didn't
	// put there: the user said so after being shown them.
	Replace bool
	// TakeOver is the ID of the other Hearthgate the user was told has the
	// edge, and chose to take it over from: an EdgeOwnerFile naming it
	// needs no question. Any other one still asks.
	TakeOver string
}

// mayInstall reports whether an install into d goes ahead without asking.
func (o EdgeOwner) mayInstall(d *EdgeDir) bool {
	return o.Replace || d.Ours(o.ID) || (o.TakeOver != "" && d.HasOwner && d.Owner == o.TakeOver)
}

// reEdgeOwnerID is the grammar of EdgeOwner.ID: an SSH key's SHA256
// fingerprint, as ssh.FingerprintSHA256 writes it.
var reEdgeOwnerID = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// ValidEdgeOwnerID reports whether id may go on the send script's command
// line: its grammar admits no quote, space or shell character.
func ValidEdgeOwnerID(id string) bool { return reEdgeOwnerID.MatchString(id) }

// Limits on the listing: how many names the edge prints, and how much of a
// name is kept and shown.
const (
	edgeListMax     = 20
	edgeNameMaxRune = 60
	// edgeNamesShown is how many names the question shows before "and N
	// more".
	edgeNamesShown = 5
)

// edgeOwnNames are the entries Hearthgate's own install leaves at the top of
// the edge directory: the first element of each of EdgeFilePaths, the
// .incoming/ a send unpacks into, and the nginx.conf kept aside while the
// new one is tested. EdgeOwnerFile is not one: Ours reads it.
var edgeOwnNames = func() []string {
	out := []string{render.EdgeIncomingDir, edgeNginxKept}
	for _, p := range EdgeFilePaths {
		first, _, _ := strings.Cut(p, "/")
		if !slices.Contains(out, first) {
			out = append(out, first)
		}
	}
	return out
}()

// EdgeDir is what the edge directory holds, as edgeListScript saw it.
type EdgeDir struct {
	// Names are its entries, at most edgeListMax, in the shell's order,
	// as the edge printed them (untrusted).
	Names []string
	// Total is how many entries it has, at least len(Names).
	Total int
	// HasOwner is set when it has an EdgeOwnerFile; Owner is that file's
	// start, cut to the characters of ValidEdgeOwnerID's grammar.
	HasOwner bool
	Owner    string
}

// Ours reports whether an install into d needs no question: d is missing or
// empty, its EdgeOwnerFile names id, or it has no EdgeOwnerFile and holds
// nothing but the entries Hearthgate's own install leaves (an edge installed
// before the owner file existed). An owner file naming another Hearthgate
// asks.
func (d *EdgeDir) Ours(id string) bool {
	if d.Total == 0 {
		return true
	}
	if d.HasOwner {
		return d.Owner == id
	}
	if d.Total > len(d.Names) {
		return false
	}
	for _, n := range d.Names {
		if !slices.Contains(edgeOwnNames, n) {
			return false
		}
	}
	return true
}

// edgeListScript lists the edge directory: each entry's name as a
// "name:<name>" record, at most edgeListMax of them, then "total:<n>", then
// "owner:<first bytes>" when EdgeOwnerFile is a file, each record ended by a
// NUL byte, so a name with a newline stays one name. A missing directory
// prints nothing. dir must pass edgeSendDir.
func edgeListScript(dir string) (string, error) {
	qdir, err := edgeSendDir(dir)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`if [ ! -e %[1]s ] && [ ! -L %[1]s ]; then exit 0; fi
[ ! -L %[1]s ] && [ -d %[1]s ] && [ -r %[1]s ] && [ -x %[1]s ] || { echo "edge directory is not a readable directory" >&2; exit 1; }
cd %[1]s || exit 1
if [ -n "${ZSH_VERSION:-}" ]; then emulate sh 2>/dev/null || true; fi
n=0
for f in * .[!.]* ..?*; do
  if [ -e "$f" ] || [ -L "$f" ]; then
    n=$((n+1))
    if [ "$n" -le %[2]d ]; then printf 'name:%%s\000' "$f"; fi
  fi
done
printf 'total:%%d\000' "$n"
if [ -f %[3]s ] && [ ! -L %[3]s ]; then printf 'owner:'; head -c 80 %[3]s | tr -cd 'A-Za-z0-9+/:'; printf '\000'; fi
exit 0
`, qdir, edgeListMax, EdgeOwnerFile), nil
}

// parseEdgeDir reads edgeListScript's output. Records it doesn't know are
// skipped; it keeps at most edgeListMax names whatever the edge printed.
func parseEdgeDir(out []byte) *EdgeDir {
	d := &EdgeDir{}
	for _, rec := range strings.Split(string(out), "\x00") {
		switch {
		case strings.HasPrefix(rec, "name:"):
			if n := strings.TrimPrefix(rec, "name:"); n != "" && len(d.Names) < edgeListMax {
				d.Names = append(d.Names, n)
			}
		case strings.HasPrefix(rec, "total:"):
			if n, err := strconv.Atoi(strings.TrimPrefix(rec, "total:")); err == nil && n >= 0 {
				d.Total = n
			}
		case strings.HasPrefix(rec, "owner:"):
			d.HasOwner = true
			d.Owner = strings.TrimPrefix(rec, "owner:")
		}
	}
	d.Total = max(d.Total, len(d.Names))
	return d
}

// ListEdgeDir asks the edge what its directory holds. Its answer is
// compared and shown escaped, never put on a command line.
func ListEdgeDir(ctx context.Context, c CheckRemote, dir string) (*EdgeDir, error) {
	script, err := edgeListScript(dir)
	if err != nil {
		return nil, err
	}
	out, err := c.Run(ctx, script, nil)
	if err != nil {
		return nil, err
	}
	return parseEdgeDir(out), nil
}

// EdgeDirTaken is SendEdge's error when the edge directory holds files
// Hearthgate didn't put there and the user hasn't said to replace them:
// nothing was written.
type EdgeDirTaken struct {
	Dir string
	// Names are the entries to show, cleaned and cut: those Hearthgate's
	// own install doesn't leave first, at most edgeNamesShown.
	Names []string
	// More is how many entries there are besides Names.
	More int
	// Owner is the ID of the other Hearthgate whose edge this is, or "".
	Owner string
}

func (e *EdgeDirTaken) Error() string {
	if e.Owner != "" {
		return "another Hearthgate installed the edge in " + edgeDirText(e.Dir) + " on the VPS, so nothing was changed there"
	}
	list := strings.Join(e.Names, ", ")
	if e.More > 0 {
		list += fmt.Sprintf(" (and %d more)", e.More)
	}
	return fmt.Sprintf("%s on the VPS already has files Hearthgate didn't put there: %s", edgeDirText(e.Dir), list)
}

// ErrEdgeOwnerID is SendEdge's error when the owner ID fails its grammar:
// nothing was asked of the edge.
var ErrEdgeOwnerID = errors.New("Hearthgate's SSH key has no usable fingerprint to mark the edge directory with")

// taken is the question about d, in dir.
func (d *EdgeDir) taken(dir string) *EdgeDirTaken {
	names := slices.Clone(d.Names)
	slices.SortStableFunc(names, func(a, b string) int {
		ao, bo := slices.Contains(edgeOwnNames, a), slices.Contains(edgeOwnNames, b)
		switch {
		case ao == bo:
			return 0
		case bo:
			return -1
		}
		return 1
	})
	if len(names) > edgeNamesShown {
		names = names[:edgeNamesShown]
	}
	for i, n := range names {
		names[i] = cutName(remote.Clean(n))
	}
	t := &EdgeDirTaken{Dir: dir, Names: names, More: d.Total - len(names)}
	if ValidEdgeOwnerID(d.Owner) {
		t.Owner = d.Owner
	}
	return t
}

// cutName cuts a name to edgeNameMaxRune runes, ending it with "…" when it
// was longer.
func cutName(s string) string {
	if utf8.RuneCountInString(s) <= edgeNameMaxRune {
		return s
	}
	r := []rune(s)
	return string(r[:edgeNameMaxRune-1]) + "…"
}

// edgeDirText is dir as the user knows it: relative paths are in the SSH
// user's home.
func edgeDirText(dir string) string {
	if strings.HasPrefix(dir, "/") {
		return dir
	}
	return "~/" + dir
}

// edgeOwnerLines are the lines of shell that write id into EdgeOwnerFile,
// in the edge directory, at the edge files' mode. id must pass
// ValidEdgeOwnerID; its grammar keeps it one word inside single quotes.
func edgeOwnerLines(id string) (string, error) {
	if !ValidEdgeOwnerID(id) {
		return "", ErrEdgeOwnerID
	}
	f := EdgeOwnerFile
	return fmt.Sprintf("rm -f %s\nprintf '%%s\\n' '%s' > %s\nchmod %#o %s\n", f, id, f, render.EdgeFileMode, f), nil
}

// edgeOwnerScript writes the owner file alone, for a send that has no file
// to send but finds the owner file missing or naming another ID. dir must
// pass edgeSendDir.
func edgeOwnerScript(dir, id string) (string, error) {
	qdir, err := edgeSendDir(dir)
	if err != nil {
		return "", err
	}
	lines, err := edgeOwnerLines(id)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("set -eu\numask 077\n[ ! -L %[1]s ]\ncd %[1]s\n%[2]s", qdir, lines), nil
}
