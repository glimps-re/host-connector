package extractrule

import (
	"context"
	"errors"
	"io"
)

// HostSource reads R while Ctx is live, and keeps in Err the first failure of
// the host, to tell it apart from damage found by a decoder. It is not safe
// for concurrent use: Err is written by the reads without a lock.
type HostSource struct {
	Ctx context.Context
	R   io.ReaderAt
	Err error
}

// ReadAt reads R as io.ReaderAt does, once Ctx is checked; a failure other
// than io.EOF is kept in Err.
func (s *HostSource) ReadAt(p []byte, off int64) (int, error) {
	if err := s.Ctx.Err(); err != nil {
		s.fail(err)
		return 0, err
	}
	n, err := s.R.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		s.fail(err)
	}
	return n, err
}

func (s *HostSource) fail(err error) {
	if s.Err == nil {
		s.Err = err
	}
}
