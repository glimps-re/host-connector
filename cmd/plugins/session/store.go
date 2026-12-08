//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
)

const (
	// storeDir holds, next to the work directories of the instances, one folder
	// of session spools per instance. The leading dot keeps it out of the purge
	// of the orphan work directories.
	storeDir  = ".gmhost-sessions"
	storeLock = ".lock"
	// metaExt is the extension of the meta of a spool: "<r>.jsonl" has
	// "<r>.meta.json".
	metaExt = ".meta.json"
	// recoveryDelay is the time between two recoveries of the sessions kept on
	// disk; it doubles, up to maxRecoveryDelay, while their reports cannot be
	// written.
	recoveryDelay    = 5 * time.Minute
	maxRecoveryDelay = time.Hour
)

// sessionMeta is what a spool alone does not tell: the session, its end (zero
// while it is open), the report files already written, and whether it was
// parked (its report failed while the connector ran).
type sessionMeta struct {
	ID      string    `json:"id"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end,omitzero"`
	Written []string  `json:"written,omitempty"`
	Parked  bool      `json:"parked,omitempty"`
}

func metaPath(spoolPath string) string {
	return strings.TrimSuffix(spoolPath, datamodel.SessionSpoolExt) + metaExt
}

// writeMeta replaces the meta of a spool atomically.
func writeMeta(spoolPath string, m sessionMeta) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(spoolPath), ".meta-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), metaPath(spoolPath))
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// instanceStore is the folder of the spools of the instance of workDir.
func instanceStore(workDir string) string {
	return filepath.Join(filepath.Dir(workDir), storeDir, filepath.Base(workDir))
}

// openStore creates the store of the instance and locks it for the life of the
// plugin: a store whose lock is free belongs to a stopped instance.
func openStore(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("session store: %w", err)
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := checkStoreDir(d); err != nil {
			return nil, err
		}
	}
	path := filepath.Join(dir, storeLock)
	lock, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("session store: %w", err)
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("session store %q is held by another process: %w", dir, err), lock.Close())
	}
	// Another instance may have claimed the folder before the lock was taken.
	held, err := lock.Stat()
	if err == nil {
		var cur os.FileInfo
		if cur, err = os.Lstat(path); err == nil && !os.SameFile(held, cur) {
			err = errors.New("the lock file was replaced")
		}
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("session store %q was taken by another instance, try again: %w", dir, err), lock.Close())
	}
	return lock, nil
}

// checkStoreDir accepts a real folder, not a link, of this user with mode 0700.
func checkStoreDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("session store: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("session store %q must be a folder of this user with mode 0700, not a link", dir)
	}
	return nil
}

func (p *SessionPlugin) closeStore() {
	if p.storeLock == nil {
		return
	}
	if err := p.storeLock.Close(); err != nil {
		p.logger.Warn("cannot release the session store", slog.String("error", err.Error()))
	}
	p.storeLock = nil
}

// recoverSessions is one round of the recovery: it claims the stores of the
// stopped instances, then gives every session of its own store that is not in
// memory to the monitor, which writes its report. It returns how many it gave.
func (p *SessionPlugin) recoverSessions(ctx context.Context, gen uint64) int {
	own := p.spoolDir()
	if own == "" {
		return 0
	}
	p.claimStores(own)
	// Listed before the sessions in memory are: a spool created meanwhile is
	// not listed.
	entries, err := os.ReadDir(own)
	if err != nil {
		p.logger.Warn("cannot list the session store", slog.String("path", own), slog.String("error", err.Error()))
		return 0
	}
	held := p.heldSpools()
	var (
		found   []*closingSession
		crashed int
		lost    lostSessions
	)
	listed := make(map[string]bool, len(entries))
	for _, e := range entries {
		listed[e.Name()] = true
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			return 0
		}
		if name, ok := strings.CutSuffix(e.Name(), datamodel.SessionSpoolExt); ok {
			// Without its meta a spool is empty: the run ended between its creation
			// and the writing of its meta. The spools of the sessions in memory are
			// held, so one being created is never taken for it.
			if path := filepath.Join(own, e.Name()); !listed[name+metaExt] && !held[path] {
				p.logger.Debug("an empty spool without meta is removed", slog.String("path", path))
				if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
					p.logger.Warn("cannot remove a spool without meta", slog.String("path", path), slog.String("error", err.Error()))
				}
			}
			continue
		}
		if !strings.HasSuffix(e.Name(), metaExt) {
			continue
		}
		spoolPath := filepath.Join(own, strings.TrimSuffix(e.Name(), metaExt)+datamodel.SessionSpoolExt)
		if held[spoolPath] {
			continue
		}
		cs, crash, err := p.loadSession(spoolPath)
		switch {
		case err != nil:
			msg := fmt.Sprintf("the report of the session kept in %q is lost: %v", spoolPath, err)
			p.logger.Error(msg)
			p.consoleLogger.Error(msg)
			lost.add(filepath.Base(spoolPath))
			if err = (&spool{path: spoolPath}).remove(); err != nil {
				p.logger.Warn("cannot remove a session kept on disk", slog.String("path", spoolPath), slog.String("error", err.Error()))
			}
		case cs != nil:
			found = append(found, cs)
			if crash {
				crashed++
			}
		}
	}
	p.notifyLost(ctx, lost)
	if crashed > 0 {
		msg := fmt.Sprintf("%d session report(s) of a crashed run recovered: they may miss their last reports", crashed)
		p.logger.Warn(msg)
		p.consoleLogger.Warn(msg)
	}
	p.closeMu.Lock()
	if gen != p.gen || p.stopping {
		p.closeMu.Unlock()
		return 0
	}
	p.closing = append(p.closing, found...)
	// The parked sessions all wait in closing now: they are counted afresh.
	parked := 0
	for _, cs := range p.closing {
		if cs.session.isParked() {
			parked++
		}
	}
	p.closeMu.Unlock()
	p.parkedLeft.Store(int64(parked))
	if parked == 0 {
		p.resolveEvent(ctx, &p.parked, pendingEvent, parkedWritten)
	}
	return len(found)
}

// heldSpools is the spools of the sessions in memory: open, or waiting for
// their report. Lock order: mutex, then closeMu.
func (p *SessionPlugin) heldSpools() map[string]bool {
	held := make(map[string]bool)
	add := func(s *Session) {
		s.mutex.RLock()
		defer s.mutex.RUnlock()
		if s.spool != nil {
			held[s.spool.path] = true
		}
	}
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	for _, s := range p.sessions {
		add(s)
	}
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	for _, cs := range p.closing {
		add(cs.session)
	}
	return held
}

// loadSession rebuilds a session kept on disk, its spool cut after its last
// whole line. crashed tells that its run ended without recording its end: the
// last change of the spool stands for it. An empty spool is removed, with a nil
// session; so is a meta without its spool.
func (p *SessionPlugin) loadSession(spoolPath string) (cs *closingSession, crashed bool, err error) {
	data, err := os.ReadFile(filepath.Clean(metaPath(spoolPath)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var m sessionMeta
	if err = json.Unmarshal(data, &m); err != nil {
		return nil, false, fmt.Errorf("meta: %w", err)
	}
	f, err := os.OpenFile(filepath.Clean(spoolPath), os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, (&spool{path: spoolPath}).remove()
	}
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if e := f.Close(); e != nil && err == nil {
			err = e
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	size, err := lastLineEnd(f, fi.Size())
	if err == nil && size != fi.Size() {
		err = f.Truncate(size)
	}
	if err != nil {
		return nil, false, err
	}
	sp := &spool{path: spoolPath, durable: size, logger: p.logger}
	if size == 0 {
		return nil, false, sp.remove()
	}
	end := m.End
	if end.IsZero() {
		crashed, end = true, fi.ModTime()
	}
	s := &Session{
		ID:        m.ID,
		Dirs:      p.reportDirs(m.ID),
		StartTime: m.Start,
		EndTime:   end,
		InFlight:  make(map[string]*inflightEntry),
		pending:   make(map[string]pendingReport),
		spool:     sp,
		limits:    spoolLimits{dir: p.spoolDir(), maxSize: p.maxSpool, budget: &p.errBudget, logger: p.logger},
		parked:    m.Parked,
		closed:    true,
		clock:     p.nowTime,
	}
	cs = newClosing(s)
	cs.recovered = true
	for _, target := range m.Written {
		cs.written[target] = struct{}{}
	}
	return cs, crashed, nil
}

// lastLineEnd is the size of f up to its last newline, read back from its end:
// only the tail of a spool is read.
func lastLineEnd(f *os.File, size int64) (int64, error) {
	buf := make([]byte, 64<<10)
	for end := size; end > 0; {
		start := max(end-int64(len(buf)), 0)
		n, err := f.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return start + int64(i) + 1, nil
		}
		end = start
	}
	return 0, nil
}

// claimStores moves into own the sessions kept by the stopped instances: the
// other folders of the store whose lock is free.
func (p *SessionPlugin) claimStores(own string) {
	root := filepath.Dir(own)
	entries, err := os.ReadDir(root)
	if err != nil {
		p.logger.Warn("cannot list the session store", slog.String("path", root), slog.String("error", err.Error()))
		return
	}
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		if dir == own {
			continue
		}
		if err := p.claimStore(dir, own); err != nil {
			p.logger.Warn("the sessions of a stopped instance are not taken", slog.String("path", dir), slog.String("error", err.Error()))
		}
	}
}

// claimStore moves the sessions of dir into own, then removes dir, unless an
// instance holds its lock. A session another instance took first is skipped.
func (p *SessionPlugin) claimStore(dir, own string) error {
	if err := checkStoreDir(dir); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Clean(filepath.Join(dir, storeLock)), os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		// Being created, or removed by another instance.
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		if e := lock.Close(); e != nil {
			p.logger.Warn("cannot close the lock of a session store", slog.String("path", dir), slog.String("error", e.Error()))
		}
	}()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		meta := e.Name()
		if !strings.HasSuffix(meta, metaExt) {
			continue
		}
		err = os.Rename(filepath.Join(dir, meta), filepath.Join(own, meta))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(meta, metaExt) + datamodel.SessionSpoolExt
		if err = os.Rename(filepath.Join(dir, name), filepath.Join(own, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	p.logger.Info("the sessions of a stopped instance are taken", slog.String("path", dir))
	return os.RemoveAll(dir)
}
