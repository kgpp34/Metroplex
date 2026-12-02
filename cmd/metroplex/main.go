//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	args := os.Args[1:]
	code := 2
	if len(args) == 0 || args[0] != "rpc" {
		fmt.Fprintln(os.Stderr, "usage: metroplex rpc --object <elf> --format <tracefs-format> [--duration 10s]")
	} else {
		code = runRPC(ctx, args[1:], os.Stdout, os.Stderr)
	}
	stop()
	os.Exit(code)
}
