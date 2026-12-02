//go:build linux

package bpf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/cilium/ebpf/perf"
)

// Record separates transport loss notifications from samples.
type Record struct {
	CPU         int
	RawSample   []byte
	LostSamples uint64
}

func readPerfRecord(ctx context.Context, reader *perf.Reader) (Record, error) {
	for {
		if err := ctx.Err(); err != nil {
			return Record{}, err
		}
		deadline := time.Now().Add(100 * time.Millisecond)
		if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
			deadline = end
		}
		reader.SetDeadline(deadline)
		record, err := reader.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if errors.Is(err, perf.ErrFlushed) {
			return Record{}, io.EOF
		}
		if err != nil {
			return Record{}, err
		}
		return Record{
			CPU: record.CPU, RawSample: bytes.Clone(record.RawSample), LostSamples: record.LostSamples,
		}, nil
	}
}
