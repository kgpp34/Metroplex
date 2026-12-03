//go:build linux

package agent

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"metroplex.local/metroplex/internal/bpf"
	profiledata "metroplex.local/metroplex/internal/profile"
)

// CaptureProfile runs a bounded CPU or off-CPU eBPF profile for a single host
// PID, resolves kernel and optional user symbols, and builds folded stacks.
func CaptureProfile(
	ctx context.Context,
	objectDir, procRoot, traceRoot string,
	pid int,
	mode string,
	duration time.Duration,
	frequency int,
	user, nfsOnly bool,
) (result profiledata.Result, resultErr error) {
	scope := "process_all"
	if nfsOnly {
		scope = "observed_nfs_function_windows; asynchronous completion outside the window is excluded"
	}
	result = profiledata.Result{
		PID:        pid,
		Mode:       mode,
		Scope:      scope,
		UserStacks: user,
		Samples:    []profiledata.FrameSample{},
		Quality:    []uint64{},
	}

	session, err := bpf.OpenProfile(bpf.ProfileOptions{
		ObjectPath:  filepath.Join(objectDir, "profile.bpf.o"),
		TraceFSRoot: traceRoot,
		Mode:        mode,
		PID:         pid,
		Frequency:   frequency,
		UserStacks:  user,
		NFSOnly:     nfsOnly,
	})
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, session.Close()) }()

	started := time.Now()
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		result.Incomplete = true
		resultErr = ctx.Err()
	case <-timer.C:
	}

	result.KretprobeMisses, result.KretprobeMissesAvailable = session.KretprobeMisses()
	if nfsOnly && (!result.KretprobeMissesAvailable || result.KretprobeMisses > 0) {
		result.Incomplete = true
	}
	if err := session.Stop(); err != nil {
		return result, errors.Join(resultErr, err)
	}

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	samples, pending, err := session.Snapshot(readCtx)
	if err != nil {
		return result, errors.Join(resultErr, err)
	}
	result.DurationSeconds = time.Since(started).Seconds()
	for _, s := range samples {
		result.Samples = append(result.Samples, profiledata.FrameSample{
			Kind:        s.Kind,
			Kernel:      s.Kernel,
			User:        s.User,
			Value:       s.Value,
			KernelError: s.KernelError,
			UserError:   s.UserError,
		})
	}

	result.Quality, err = session.Stats()
	if err != nil {
		return result, errors.Join(resultErr, err)
	}
	if len(pending) > 0 && pending[0] > 0 {
		result.Incomplete = true
	}
	result.Quality = append(result.Quality, pending...)
	result.QualityNames = []string{
		"kernel_stack_errors",
		"user_stack_errors",
		"sample_insert_errors",
		"missing_wakeup",
		"blocked_insert_errors",
		"delete_errors",
		"abandoned_threads",
		"scope_insert_errors",
		"pending_at_stop",
		"pending_snapshot_incomplete",
	}
	for _, value := range result.Quality {
		if value > 0 {
			result.Incomplete = true
			break
		}
	}

	resolver, symErr := profiledata.NewResolver(filepath.Join(procRoot, "kallsyms"), procRoot, pid)
	if symErr != nil {
		result.SymbolError = symErr.Error()
	}
	profiledata.Build(&result, resolver)
	return result, resultErr
}
