//go:build linux

// Package nfs interprets NFS observations independently of their transport.
package nfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"metroplex.local/metroplex/internal/bpf"
)

// RPCStats keeps transport, decode and kernel counters separate.
type RPCStats struct {
	Events                    uint64
	LostSamples               uint64
	DecodeErrors              uint64
	NonNFS                    uint64
	Truncated                 uint64
	DiscardedAfterOutputError uint64
	DrainIncomplete           bool
	Kernel                    bpf.NFSRPCStats
}

// CollectRPC collects until cancellation, then detaches and drains for at most two seconds.
// Expiration of the requested collection deadline is a normal completion.
func CollectRPC(
	ctx context.Context,
	opts bpf.NFSRPCOptions,
	emit func(bpf.NFSRPCEvent) error,
) (result RPCStats, resultErr error) {
	if ctx == nil || emit == nil {
		return result, fmt.Errorf("rpc collector requires context and event callback")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	session, err := bpf.OpenNFSRPC(opts)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, session.Close()) }()
	var outputErr error
	consume := func(record bpf.Record) error {
		if record.LostSamples != 0 {
			result.LostSamples += record.LostSamples
			return nil
		}
		event, err := bpf.DecodeNFSRPCEvent(record.RawSample)
		if err != nil {
			result.DecodeErrors++
			return nil
		}
		if event.ProgramTruncated || event.ProcedureTruncated {
			result.Truncated++
		}
		isNFS := !event.ProgramTruncated && event.Program == "nfs"
		isSupportedVersion := event.Version == 3 || event.Version == 4
		if !isNFS || !isSupportedVersion {
			result.NonNFS++
			return nil
		}
		if outputErr != nil {
			result.DiscardedAfterOutputError++
			return nil
		}
		if err := emit(event); err != nil {
			outputErr = fmt.Errorf("emit rpc event: %w", err)
			return outputErr
		}
		result.Events++
		return nil
	}
	for {
		record, err := session.Read(ctx)
		if err != nil {
			resultErr = err
			if ctx.Err() == context.DeadlineExceeded && errors.Is(err, context.DeadlineExceeded) {
				resultErr = nil
			}
			break
		}
		if err := consume(record); err != nil {
			resultErr = err
			break
		}
	}
	if err := session.Stop(); err != nil {
		return result, errors.Join(resultErr, err)
	}
	if err := session.Flush(); err != nil {
		return result, errors.Join(resultErr, fmt.Errorf("flush rpc: %w", err))
	}
	drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		record, err := session.Read(drainCtx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			result.DrainIncomplete = true
			resultErr = errors.Join(resultErr, fmt.Errorf("drain rpc: %w", err))
			break
		}
		resultErr = errors.Join(resultErr, consume(record))
	}
	kernelStats, err := session.Stats()
	result.Kernel = kernelStats
	return result, errors.Join(resultErr, err)
}
