//go:build linux

package handler

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// workDirPrefix starts the name of the private folder the connector creates
// under work_dir (scanner.newWorkDir), removed at the stop.
const workDirPrefix = "gmhost-"

// checkStateLocation applies the location rules of monitoring.state_db: an
// absolute, clean path outside the monitored paths, the move destination, the
// quarantine, the report file, the quarantine registry and the private
// folders of the connector. A missing parent folder is created (0o750); a missing grandparent is refused,
// no tree is made through folders nobody checked. The rights of every folder
// on the way and of the file itself are checked by monitorstate.Open:
// whoever can write the database can make a file look analyzed.
func checkStateLocation(conf *config.Config) error {
	path := conf.Monitoring.StateDB
	if path == "" {
		return nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("monitoring.state_db %q must be an absolute and clean path", path)
	}
	type forbidden struct {
		what, path string
		clash      func(a, b string) bool
	}
	var places []forbidden
	for _, watched := range conf.Paths {
		places = append(places, forbidden{"the monitored path", watched, overlaps})
	}
	places = append(places,
		forbidden{"move.destination", conf.Move.Destination, overlaps},
		forbidden{"print.location", conf.Print.Location, sharesFiles},
		forbidden{"quarantine.registry", conf.Quarantine.Registry, sharesFiles},
	)
	if conf.Actions.Quarantine {
		dir := conf.Quarantine.Location
		if dir == "" {
			dir = config.DefaultQuarantineLocation
		}
		places = append(places, forbidden{"the quarantine directory", dir, overlaps})
	}
	for _, f := range places {
		if f.path != "" && f.clash(path, f.path) {
			return stateOverlapError(path, f.what, f.path)
		}
	}
	workDir := conf.WorkDir
	if workDir == "" {
		workDir = os.TempDir()
	}
	if pathutil.Same(path, workDir) || inPrivateWorkDir(workDir, path) {
		return stateOverlapError(path, "the private folder of the connector under work_dir", workDir)
	}
	return ensureStateParent(path)
}

// sharesFiles reports whether two database or log files may write the same
// file: one is, is under or contains the other, or, in the same folder, the
// name of one starts the name of the other (SQLite adds -wal, -shm, .corrupt).
func sharesFiles(a, b string) bool {
	if overlaps(a, b) {
		return true
	}
	if filepath.Dir(a) != filepath.Dir(b) {
		return false
	}
	na, nb := filepath.Base(a), filepath.Base(b)
	return strings.HasPrefix(na, nb) || strings.HasPrefix(nb, na)
}

// inPrivateWorkDir reports whether path lies in a gmhost-* folder of workDir,
// links resolved: the connector removes those folders.
func inPrivateWorkDir(workDir, path string) bool {
	for _, base := range pathutil.Forms(workDir) {
		for _, p := range pathutil.Forms(path) {
			rel, err := filepath.Rel(base, p)
			if err != nil || !pathutil.Under(base, p) || rel == "." {
				continue
			}
			first, _, _ := strings.Cut(rel, string(filepath.Separator))
			if strings.HasPrefix(first, workDirPrefix) {
				return true
			}
		}
	}
	return false
}

func ensureStateParent(path string) error {
	parent := filepath.Dir(path)
	_, err := os.Lstat(parent)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("monitoring.state_db %q: cannot check its folder: %w", path, err)
	}
	if err := os.Mkdir(parent, 0o750); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("monitoring.state_db %q: folder %q does not exist: create it, private to the connector user", path, filepath.Dir(parent))
		}
		return fmt.Errorf("monitoring.state_db %q: cannot create its folder: %w", path, err)
	}
	logger.Info("folder of the monitor state database created", slog.String("folder", parent))
	return nil
}

func stateOverlapError(path, what, other string) error {
	return fmt.Errorf("monitoring.state_db %q is, is under, or contains %s %q: whoever can write the database can make a file look analyzed; move it to a private folder on a local disk", path, what, other)
}

// openState opens, keeps or replaces h.state for conf and binds it with the
// fingerprint of conf and plugins. The store is kept while its path and cap
// do not change; a store replaced (new path or cap, state_db cleared, or
// corrupt while it ran) is closed here, which the caller runs after
// Connector.Shutdown. A nil binding means memory mode. Errors refuse the
// configuration.
func (h *Handler) openState(ctx context.Context, conf *config.Config, plugins []scanner.PluginConfig) (*monitorstate.Binding, error) {
	path, maxBytes := conf.Monitoring.StateDB, stateMaxBytes(conf)
	failed := h.state.store != nil && h.state.store.Stats().Failed
	if h.state.store != nil && (failed || h.state.path != path || h.state.max != maxBytes) {
		// Close renames a failed store to .corrupt: Open makes a new one.
		h.closeState()
	}
	if path == "" {
		h.resolveStateError(ctx, "the monitor state database is not used")
		return nil, nil
	}
	fp := stateFingerprint(conf, plugins, config.Version)
	b, recovered, err := h.bindState(ctx, path, maxBytes, fp)
	if err != nil && h.state.store != nil && h.state.store.Stats().Failed {
		// Found corrupt by Bind itself: one new database.
		h.closeState()
		failed = true
		var again bool
		b, again, err = h.bindState(ctx, path, maxBytes, fp)
		recovered = recovered || again
	}
	if err != nil {
		h.closeState()
		return nil, fmt.Errorf("monitoring.state_db: %w", err)
	}
	if failed {
		logger.Info("monitor state database recreated", slog.String("file", path))
	}
	if !recovered {
		// Also after a corruption found while the previous configuration ran:
		// the SDK drops a resolution of an error never raised.
		h.resolveStateError(ctx, "the monitor state database is in service")
	}
	return b, nil
}

// bindState opens h.state at path when it is not open, then binds it.
// recovered reports that Open set aside a corrupt file, which it notified.
func (h *Handler) bindState(ctx context.Context, path string, maxBytes int64, fp [32]byte) (b *monitorstate.Binding, recovered bool, err error) {
	if h.state.store == nil {
		s, oerr := monitorstate.Open(ctx, monitorstate.Options{Path: path, MaxBytes: maxBytes})
		if oerr != nil {
			return nil, false, oerr
		}
		h.state = openStore{store: s, path: path, max: maxBytes}
		if renamed := s.Recovered(); renamed != "" {
			h.notifyStateRecovered(ctx, path, renamed)
			recovered = true
		}
	}
	b, err = h.state.store.Bind(ctx, fp)
	return b, recovered, err
}

func (h *Handler) notifyStateRecovered(ctx context.Context, path, renamed string) {
	msg := fmt.Sprintf("the monitor state database %s was corrupt: it was renamed to %s and replaced by an empty one; the files left in the monitored paths will be analyzed again", path, renamed)
	logger.Error(msg)
	if e := eventHandler.NotifyError(ctx, HostMonitorStateError, errors.New(msg)); e != nil {
		logger.Warn("could not push console error", slog.String("error", e.Error()))
	}
}

func (h *Handler) resolveStateError(ctx context.Context, msg string) {
	if e := eventHandler.NotifyResolution(ctx, msg, HostMonitorStateError); e != nil {
		logger.Warn("could not push resolution event to connector manager", slog.String("error", e.Error()))
	}
}
