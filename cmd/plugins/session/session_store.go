//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/glimps-re/host-connector/pkg/datamodel"
)

// sessionStatus is what the plugin must act on after a write to a session.
type sessionStatus struct {
	// forced is why the session must close at once, and spoolErr the error of
	// its spool when that is the reason.
	forced   forceReason
	spoolErr error
	// spilled is true once, the first time reports in error went to the spool
	// because the memory budget was spent.
	spilled bool
	// encodeErr is the failure to encode a report: the report is kept in memory
	// as it came, and the spool is not at fault.
	encodeErr error
	// works tells that the spool took a write to disk since its last failure.
	works bool
}

// addFileError enters a minimal report for a file that ended in error, unless
// the session already holds one for it. probe asks to check the disk (see
// statusLocked).
func (s *Session) addFileError(filePath, sha256, msg string, probe bool) (bool, sessionStatus) {
	line, rep, encErr := encodeLine(datamodel.Report{Filename: filePath, SHA256: sha256, Error: msg})
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed {
		return false, sessionStatus{}
	}
	if _, ok := s.pending[filePath]; !ok {
		s.keepError(rep, line, encErr)
		s.LastActivity = s.nowTime()
	}
	return true, s.statusLocked(probe)
}

// addReport keeps one report per file that failed: a later report of the same
// file replaces it, and a repeated failure is no activity. Reports are kept
// as bound by the scanner. A session that must close (spool full or broken)
// still takes what comes until it is closed: nothing is dropped. A report in
// error that goes to the spool for lack of memory adds a line each time, and
// counts as activity: max_duration bounds it.
func (s *Session) addReport(rep datamodel.Report, probe bool) (bool, sessionStatus) {
	line, rep, encErr := encodeLine(rep)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed {
		return false, sessionStatus{}
	}
	_, replaced := s.pending[rep.Filename]
	if replaced {
		s.dropPending(rep.Filename)
	}
	if rep.Error != "" {
		s.keepError(rep, line, encErr)
	} else {
		s.store(rep, line, encErr)
	}
	if !replaced || rep.Error == "" {
		s.LastActivity = s.nowTime()
	}
	return true, s.statusLocked(probe)
}

// keepError holds a report in error in memory while the budget of the plugin
// allows it; past it the report goes to the spool, where a later success of the
// same file will add a second line.
func (s *Session) keepError(rep datamodel.Report, line []byte, encErr error) {
	if encErr != nil {
		s.holdUnencoded(rep, encErr)
		return
	}
	size := int64(len(line)) + pendingOverhead
	if s.limits.budget.reserve(size) {
		s.pending[rep.Filename] = pendingReport{report: rep, size: size}
		return
	}
	s.spilled = true
	s.append(rep, line)
}

// store writes a report to the spool.
func (s *Session) store(rep datamodel.Report, line []byte, encErr error) {
	if encErr != nil {
		s.holdUnencoded(rep, encErr)
		return
	}
	s.append(rep, line)
}

// holdUnencoded keeps a report that cannot be encoded in memory, as it came.
func (s *Session) holdUnencoded(rep datamodel.Report, err error) {
	s.encodeErr = err
	s.pending[rep.Filename] = pendingReport{report: rep}
}

// append adds a line to the spool. When that fails the report is held in
// memory instead, past the budget, and the session is to be closed.
func (s *Session) append(rep datamodel.Report, line []byte) {
	err := s.spoolErr
	if err == nil {
		err = s.write(line)
	}
	if err != nil {
		s.fail(err)
		size := int64(len(line)) + pendingOverhead
		s.limits.budget.force(size)
		s.pending[rep.Filename] = pendingReport{report: rep, size: size}
		return
	}
	s.healthy = len(s.spool.buf) == 0
	if s.limits.maxSize > 0 && s.spool.size() >= s.limits.maxSize && s.forced == "" {
		s.forced = forceSpoolSize
	}
}

func (s *Session) write(line []byte) error {
	if s.spool == nil {
		sp, err := createSpool(s.limits.dir, s.limits.logger)
		if err != nil {
			return err
		}
		if err = writeMeta(sp.path, sessionMeta{ID: s.ID, Start: s.StartTime}); err != nil {
			return errors.Join(err, sp.remove())
		}
		s.spool = sp
	}
	return s.spool.append(line)
}

// saveMetaLocked writes the meta of the session next to its spool, with the
// report files already written; s.mutex is held.
func (s *Session) saveMetaLocked(written map[string]struct{}) error {
	if s.spool == nil {
		return nil
	}
	return writeMeta(s.spool.path, sessionMeta{ID: s.ID, Start: s.StartTime, End: s.EndTime, Written: slices.Sorted(maps.Keys(written)), Parked: s.parked})
}

func (s *Session) isParked() bool {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return s.parked
}

// keep writes to the spool file what the session holds in memory (the lines
// not flushed yet, then the reports in error by file name) and its end to its
// meta, so that its report is written later; nothing is removed. The fields of
// the spool are left as they are: a monitor may still read them. parked marks
// the session as parked; a session parked before stays so.
func (s *Session) keep(written map[string]struct{}, parked bool) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.released {
		return nil
	}
	s.parked = s.parked || parked
	if s.spool == nil {
		sp, err := createSpool(s.limits.dir, s.limits.logger)
		if err != nil {
			return err
		}
		s.spool = sp
	}
	data := slices.Clone(s.spool.buf)
	for _, file := range slices.Sorted(maps.Keys(s.pending)) {
		line, _, err := encodeLine(s.pending[file].report)
		if err != nil {
			return err
		}
		data = append(data, line...)
	}
	f, err := os.OpenFile(filepath.Clean(s.spool.path), os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	// A failed write may have left part of a line past the durable bytes.
	if err = f.Truncate(s.spool.durable); err == nil {
		_, err = f.WriteAt(data, s.spool.durable)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if s.EndTime.IsZero() {
		s.EndTime = s.nowTime()
	}
	return s.saveMetaLocked(written)
}

func (s *Session) fail(err error) {
	s.spoolErr = err
	s.healthy = false
	s.forced = forceSpoolError
}

// statusLocked is what the plugin must act on after a write; s.mutex is held.
// With probe set (a spool write failed earlier, the console event is raised)
// the buffered lines are written to disk now, so that the first session that
// really reaches the disk resolves the event, and one that does not fails at
// once: a write that only reached the buffer proves nothing.
func (s *Session) statusLocked(probe bool) sessionStatus {
	if probe && s.spoolErr == nil && s.spool != nil && !s.healthy && len(s.spool.buf) > 0 {
		if err := s.spool.flush(); err != nil {
			s.fail(err)
		} else {
			s.healthy = true
		}
	}
	st := sessionStatus{
		forced:    s.forced,
		spoolErr:  s.spoolErr,
		spilled:   s.spilled && !s.spillNoted,
		encodeErr: s.encodeErr,
		works:     s.healthy,
	}
	s.spillNoted = s.spillNoted || s.spilled
	s.encodeErr = nil
	return st
}

// dropPending forgets a report in error, giving back its share of the budget.
func (s *Session) dropPending(file string) {
	if held, ok := s.pending[file]; ok {
		s.limits.budget.give(held.size)
		delete(s.pending, file)
	}
}

// countLocked is the number of reports of the session; s.mutex is held.
func (s *Session) countLocked() int {
	n := len(s.pending)
	if s.spool != nil {
		n += s.spool.count
	}
	return n
}

// view is what holds the reports of a closed session. The map is not changed
// once the session is closed, so it is read without a lock.
func (s *Session) view() (*spool, map[string]pendingReport) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return s.spool, s.pending
}

// reports yields every report of the session: the spool first, then the reports
// in error held in memory, by file name. The session must be closed. It can be
// iterated again, which reads the spool again.
func (s *Session) reports(ctx context.Context) iter.Seq2[datamodel.Report, error] {
	sp, held := s.view()
	return func(yield func(datamodel.Report, error) bool) {
		if sp != nil {
			for rep, err := range sp.reports(ctx) {
				if !yield(rep, err) || err != nil {
					return
				}
			}
		}
		for _, file := range slices.Sorted(maps.Keys(held)) {
			if err := ctx.Err(); err != nil {
				yield(datamodel.Report{}, err)
				return
			}
			if !yield(held[file].report, nil) {
				return
			}
		}
	}
}

// copyRaw writes the reports of the session as they are stored, one JSON line
// each: the spool streamed, then the reports held in memory.
func (s *Session) copyRaw(ctx context.Context, w io.Writer) error {
	sp, held := s.view()
	if sp != nil {
		r, err := sp.open()
		if err != nil {
			return err
		}
		n, err := io.Copy(w, &ctxReader{ctx: ctx, r: r})
		err = errors.Join(err, r.Close())
		if err == nil && n != sp.size() {
			err = fmt.Errorf("spool: copied %d bytes, expected %d: the file was truncated", n, sp.size())
		}
		if err != nil {
			return err
		}
	}
	for _, file := range slices.Sorted(maps.Keys(held)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, _, err := encodeLine(held[file].report)
		if err != nil {
			return err
		}
		if _, err = w.Write(line); err != nil {
			return err
		}
	}
	return nil
}

// release frees what the session holds once its report is written or lost: the
// memory budget and the spool file. It is safe to call more than once.
func (s *Session) release() error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !s.forgetLocked() || s.spool == nil {
		return nil
	}
	return s.spool.remove()
}

// forget frees the memory of a session kept on disk: its spool stays.
func (s *Session) forget() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.forgetLocked()
}

// forgetLocked gives back the memory budget of the session, once: it tells
// whether this call did; s.mutex is held.
func (s *Session) forgetLocked() bool {
	if s.released {
		return false
	}
	s.released = true
	for file := range s.pending {
		s.limits.budget.give(s.pending[file].size)
	}
	s.pending = nil
	return true
}
