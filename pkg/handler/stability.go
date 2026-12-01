package handler

import (
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

// ctimeSkewMargin is added to modification_delay before a change time is
// trusted to prove a file stable: the clock that stamps the change time (the
// CephFS metadata server, a NFS server) may run ahead of this host's clock.
const ctimeSkewMargin = time.Minute

// stabilityDeadline returns when a file observed at now with identity id may
// be submitted: now when delay is zero or negative, or when its change time is
// known and at least delay + ctimeSkewMargin old; now + delay otherwise (no
// change time, or one in the future or too recent).
func stabilityDeadline(id scanner.FileIdentity, now time.Time, delay time.Duration) time.Time {
	if delay <= 0 {
		return now
	}
	if !id.ChangeTime.IsZero() {
		age := now.Sub(id.ChangeTime)
		if age >= ctimeSkewMargin && age-ctimeSkewMargin >= delay {
			return now
		}
	}
	return now.Add(delay)
}
