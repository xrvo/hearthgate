package project

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

// ErrLocked means another Hearthgate command held the project lock for the
// whole wait.
var ErrLocked = errors.New("another Hearthgate command is changing the project: wait for it to finish, then run this again")

const lockName = ".lock"

// lockWait is how long Lock waits for another holder; the holders (Init,
// Apply, SettleConfig) work for a moment, not for minutes.
var lockWait = 30 * time.Second

const lockPoll = 20 * time.Millisecond

// Lock takes the project lock, an advisory flock on generated/.lock, and
// returns the function that releases it. The lock is between processes (ctl
// and the web UI) and between callers in one process: it is not reentrant, so
// a caller that holds it must not call Init, Apply or SettleConfig, which
// take it themselves. It waits up to 30 seconds, until ctx is done, and then
// fails with ErrLocked. Where there are no flocks (not Unix) it never waits.
//
// The lock file is opened through an os.Root, so a link planted at
// generated/.lock cannot point it out of generated/.
func (p *Project) Lock(ctx context.Context) (unlock func(), err error) {
	root, err := p.openGenerated(true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(lockName, os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if uid, gid, ok := DirOwner(p.Dir); ok && uid != 0 && os.Geteuid() == 0 {
		root.Lchown(lockName, uid, gid)
	}
	timeout := time.NewTimer(lockWait)
	defer timeout.Stop()
	tick := time.NewTicker(lockPoll)
	defer tick.Stop()
	for {
		got, err := tryFlock(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		if got {
			var once sync.Once
			return func() { once.Do(func() { unflock(f); f.Close() }) }, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-timeout.C:
			f.Close()
			return nil, ErrLocked
		case <-tick.C:
		}
	}
}
