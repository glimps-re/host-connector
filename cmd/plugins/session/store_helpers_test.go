//go:build linux

package main

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins/mock"
)

// testSession is a closed session holding the given reports in its spool.
func testSession(t testing.TB, id string, start time.Time, paths []string, reports ...datamodel.Report) *Session {
	t.Helper()
	s := &Session{
		ID: id, StartTime: start, Dirs: dirsAt(paths),
		InFlight: map[string]*inflightEntry{},
		pending:  map[string]pendingReport{},
		limits:   spoolLimits{dir: t.TempDir(), budget: &errorBudget{}, logger: slog.New(slog.DiscardHandler)},
	}
	for _, r := range reports {
		if !okAdd(s, r) {
			t.Fatal("report refused")
		}
	}
	s.closeSession()
	return s
}

// sessionReports reads back every report of a session.
func sessionReports(t testing.TB, s *Session) []datamodel.Report {
	t.Helper()
	var out []datamodel.Report
	for r, err := range s.reports(t.Context()) {
		if err != nil {
			t.Fatalf("reading the session reports: %v", err)
		}
		out = append(out, r)
	}
	return out
}

// newMockHCC is a connector context that has a work directory, which the
// session plugin requires.
func newMockHCC(t testing.TB) *mock.MockHCContext {
	t.Helper()
	hcc := mock.NewMockHCContext()
	hcc.WorkDir = t.TempDir()
	return hcc
}

func okAdd(s *Session, r datamodel.Report) bool {
	ok, _ := s.addReport(r, false)
	return ok
}

func addedError(s *Session, file, sha, msg string) bool {
	ok, _ := s.addFileError(file, sha, msg, false)
	return ok
}

// dirsAt gives each path as a report folder: the last folder is the one of the
// session, below its parent as the export.
func dirsAt(paths []string) []reportDir {
	dirs := make([]reportDir, 0, len(paths))
	for _, p := range paths {
		dirs = append(dirs, reportDir{export: filepath.Dir(p), rel: filepath.Base(p)})
	}
	return dirs
}

// targetAt is the report target of path.
func targetAt(path string) reportTarget {
	dirs := dirsAt([]string{filepath.Dir(path)})
	return reportTarget{dir: dirs[0], name: filepath.Base(path)}
}
