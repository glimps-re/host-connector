package cli

import (
	"errors"
	"log/slog"
	"sync"

	"github.com/glimps-re/connector-integration/sdk"
)

const keyRefusedLog = "the console refuses the API key (revoked or invalid), polling it again with backoff"

// pauser is what keyRefusal drives; *handler.Handler satisfies it (nil-safe).
type pauser interface {
	Pause()
	Resume()
}

// keyRefusal carries the console's verdict on the API key, reported by the SDK
// through ConnectorManagerClientConfig.OnKeyRefused, to the handler. The SDK may
// report it before the handler exists (a 401 between Register and initHandler):
// the verdict is kept and applied by attach, otherwise a refusal reported too
// early would never be reported again and the analysis would run unpaused.
type keyRefusal struct {
	mu      sync.Mutex
	refused bool
	target  pauser
}

// set is the OnKeyRefused callback: it records the verdict and drives the
// target if attached. It logs keyRefusedLog at WARN when the key becomes
// refused. Safe for concurrent use.
func (k *keyRefusal) set(refused bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.refused == refused {
		return
	}
	k.refused = refused
	if refused {
		logger.Warn(keyRefusedLog)
	}
	k.drive()
}

// attach makes p follow the verdict from now on and applies the current one
// (Pause if refused). Called once, before the handler starts.
func (k *keyRefusal) attach(p pauser) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.target = p
	if k.refused {
		k.drive()
	}
}

// drive must be called with k.mu held: Pause and Resume stay ordered with the
// verdicts only if no two calls overlap.
func (k *keyRefusal) drive() {
	if k.target == nil {
		return
	}
	if k.refused {
		k.target.Pause()
		return
	}
	k.target.Resume()
}

// logRegisterRefusal logs at ERROR why Register failed when the console
// refused the key; the SDK no longer logs these refusals itself. Any other error
// logs nothing.
func logRegisterRefusal(err error) {
	switch {
	case errors.Is(err, sdk.ErrRevokedAPIKey):
		logger.Error("The API key has been revoked.")
	case errors.Is(err, sdk.ErrInvalidAPIKey):
		logger.Error("The API key is invalid. The connector may have been started with the wrong API key or has been deleted from the manager.")
	case errors.Is(err, sdk.ErrUnauthorizedConnector):
		logger.Error("Could not connect to connector manager, unauthorized", slog.String("error", err.Error()))
	}
}
