//go:build linux

package main

import (
	"bytes"
	"context"
	"testing"
)

func TestRunRPCArgumentErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		code int
	}{
		{name: "help", args: []string{"--help"}, code: 0},
		{name: "missing paths", args: []string{}, code: 2},
		{name: "short duration", args: []string{"--duration", "0s"}, code: 2},
		{name: "unknown option", args: []string{"--unknown"}, code: 2},
		{name: "invalid pages", args: []string{"--object", "x", "--format", "x", "--buffer-pages", "3"}, code: 2},
		{name: "missing format file", args: []string{"--object", "x", "--format", "/nonexistent/metroplex-format"}, code: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			got := runRPC(context.Background(), tc.args, &stdout, &stderr)
			if got != tc.code || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", got, stdout.String(), stderr.String())
			}
		})
	}
}
