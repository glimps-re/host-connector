package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
	"log/slog"
	"math"
	"os"
	"reflect"

	"github.com/alecthomas/units"
	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// stateStore is what the Handler uses of *monitorstate.Store.
type stateStore interface {
	Bind(ctx context.Context, fingerprint [32]byte) (*monitorstate.Binding, error)
	Stats() monitorstate.Stats
	Recovered() string
	Close() error
}

// openStore is the monitor state database in use: kept from one
// configuration to the next while its path and cap do not change; a nil
// store means memory mode.
type openStore struct {
	store stateStore
	path  string
	max   int64
}

// stateCapFactor sizes the cap of the monitor state database from
// monitoring.max_tracked_memory.
const stateCapFactor = 16

// stateFingerprint hashes the configuration managed by the console, with its
// secret fields cleared, the plugins loaded and version: any change of them
// clears the store. The deployment settings outside sdk.HostConfig (console
// client, shutdown timeout, configuration file) are left out: they differ
// between the start from the local file and the configuration pushed by the
// console, and do not change what an analysis decides.
func stateFingerprint(conf *config.Config, plugins []scanner.PluginConfig, version string) (fp [32]byte) {
	// A deep copy: clearing a secret must not touch conf.
	var hc sdk.HostConfig
	raw, err := json.Marshal(conf.HostConfig)
	if err == nil {
		err = json.Unmarshal(raw, &hc)
	}
	if err == nil {
		clearSecrets(reflect.ValueOf(&hc).Elem())
		hc.GMalwareAPIToken = ""
		raw, err = json.Marshal(hc)
	}
	if err != nil {
		// Cannot happen with the plain data of the configuration; a random
		// fingerprint clears the store, which only costs analyses.
		logger.Warn("cannot compute the fingerprint of the configuration: the monitor state database is cleared", slog.String("error", err.Error()))
		if _, rerr := rand.Read(fp[:]); rerr != nil {
			logger.Warn("cannot draw a random fingerprint", slog.String("error", rerr.Error()))
		}
		return fp
	}
	h := sha256.New()
	h.Write(raw)
	h.Write([]byte{0})
	writePlugins(h, plugins)
	h.Write([]byte{0})
	h.Write([]byte(version))
	copy(fp[:], h.Sum(nil))
	return fp
}

// pluginPrint is what the fingerprint keeps of a plugin: its rules,
// and the size and modification time of its binary, so a plugin replaced at
// the same path clears the store. Secrets in Config enter the one-way hash.
type pluginPrint struct {
	Name    string         `json:"name"`
	File    string         `json:"file"`
	Config  map[string]any `json:"config"`
	Size    int64          `json:"size"`
	ModTime int64          `json:"mtime"`
	StatErr string         `json:"stat_error,omitempty"`
}

func writePlugins(w hash.Hash, plugins []scanner.PluginConfig) {
	prints := make([]pluginPrint, 0, len(plugins))
	for _, pc := range plugins {
		pp := pluginPrint{Name: pc.Name, File: pc.File, Config: pc.Config}
		if info, err := os.Stat(pc.File); err != nil {
			pp.StatErr = err.Error()
		} else {
			pp.Size, pp.ModTime = info.Size(), info.ModTime().UnixNano()
		}
		prints = append(prints, pp)
	}
	// json sorts map keys; %#v, which sorts them too, covers the values JSON
	// refuses (a YAML .nan).
	if err := json.NewEncoder(w).Encode(prints); err != nil {
		w.Write(fmt.Appendf(nil, "%#v", prints))
	}
}

// clearSecrets sets to their zero value the fields tagged password:"true",
// in v and in the structs, pointers, slices and arrays it holds (the
// configuration has no secret in a map or an interface).
func clearSecrets(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			clearSecrets(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if !v.Type().Field(i).IsExported() {
				continue
			}
			f := v.Field(i)
			if v.Type().Field(i).Tag.Get("password") == "true" {
				f.SetZero()
				continue
			}
			clearSecrets(f)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			clearSecrets(v.Index(i))
		}
	default:
	}
}

// stateMaxBytes is the cap of the monitor state database: stateCapFactor times
// monitoring.max_tracked_memory, validated by prepare.
func stateMaxBytes(conf *config.Config) int64 {
	tracked := int64(defaultMaxTracked)
	if conf.Monitoring.MaxTrackedMemory != "" {
		if v, err := units.ParseStrictBytes(conf.Monitoring.MaxTrackedMemory); err == nil && v > 0 {
			tracked = v
		}
	}
	if tracked > math.MaxInt64/stateCapFactor {
		return math.MaxInt64
	}
	return max(tracked*stateCapFactor, monitorstate.MinMaxBytes)
}

// closeState closes the monitor state database, if open. It runs after
// Connector.Shutdown: the outcomes drained by the shutdown are written first.
func (h *Handler) closeState() {
	if h.state.store == nil {
		return
	}
	if err := h.state.store.Close(); err != nil {
		logger.Warn("could not close the monitor state database", slog.String("file", h.state.path), slog.String("error", err.Error()))
	}
	h.state = openStore{}
}
