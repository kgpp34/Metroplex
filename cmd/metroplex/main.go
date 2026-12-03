//go:build linux

// Command metroplex runs the Metroplex NFS observability agent and on-demand
// diagnostic utilities (mount, rpc, profile, discover, doctor).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

var (
	version = "dev"
	commit  = "unknown"
)

const usage = "usage: metroplex <agent|mount|rpc|profile|discover|doctor|version> [options]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	args := os.Args[1:]
	code := 2
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
	} else {
		switch args[0] {
		case "rpc":
			code = runRPC(ctx, args[1:], os.Stdout, os.Stderr)
		case "agent":
			code = runAgent(ctx, args[1:], os.Stderr)
		case "mount":
			code = runMount(ctx, args[1:], os.Stdout, os.Stderr)
		case "profile":
			code = runProfile(ctx, args[1:], os.Stdout, os.Stderr)
		case "discover":
			code = runDiscover(ctx, args[1:], os.Stdout, os.Stderr)
		case "doctor":
			code = runDoctor(ctx, args[1:], os.Stdout, os.Stderr)
		case "version", "--version":
			fmt.Fprintf(os.Stdout, "metroplex %s (%s)\n", version, commit)
			code = 0
		case "help", "--help", "-h":
			fmt.Fprintln(os.Stdout, usage)
			code = 0
		default:
			fmt.Fprintln(os.Stderr, usage)
		}
	}
	stop()
	os.Exit(code)
}
