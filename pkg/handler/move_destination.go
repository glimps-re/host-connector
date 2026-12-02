package handler

import (
	"fmt"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/pkg/config"
)

// checkMoveDestination refuses a move.destination the connector cannot write
// safely: one that is itself a link, or below a folder another account can
// redirect (pathutil.CheckTrustedAncestors). The destination itself may stay
// writable by its consumers: every write below it refuses links.
func checkMoveDestination(conf *config.Config) error {
	dest := conf.Move.Destination
	if !conf.Actions.Move || dest == "" {
		return nil
	}
	if err := pathutil.CheckTrustedAncestors(dest); err != nil {
		return fmt.Errorf("move.destination %q: %w", dest, err)
	}
	return nil
}
