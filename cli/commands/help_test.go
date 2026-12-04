package commands

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPage(t *testing.T) {
	tests := []struct {
		name        string
		pager       string
		interactive bool
		cancel      bool
		want        string
	}{
		{name: "no terminal writes directly", pager: "cat", want: "manual"},
		{name: "no pager uses less or writes directly", interactive: true, want: "manual"},
		{name: "pager output is passed through", pager: "cat", interactive: true, want: "manual"},
		{name: "pager that cannot start falls back", pager: "/nonexistent/pager", interactive: true, want: "manual"},
		{name: "pager exiting non-zero does not dump", pager: "false", interactive: true, want: ""},
		{name: "interrupted pager does not dump", pager: "cat", interactive: true, cancel: true, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PAGER", tt.pager)

			ctx, cancel := context.WithCancel(t.Context())
			if tt.cancel {
				cancel()
			} else {
				defer cancel()
			}

			var out strings.Builder
			require.NoError(t, page(ctx, &out, "manual", tt.interactive))
			require.Equal(t, tt.want, out.String())
		})
	}
}

func TestPageLessDefault(t *testing.T) {
	pager := filepath.Join(t.TempDir(), "pager")
	require.NoError(t, os.WriteFile(pager, []byte("#!/bin/sh\nprintf %s \"$LESS\"\n"), 0o700))
	t.Setenv("PAGER", pager)

	tests := []struct {
		name string
		less *string
		want string
	}{
		{name: "unset LESS gets the default", want: "FRX"},
		{name: "the user's LESS is kept", less: new("S"), want: "S"},
		{name: "an empty LESS is kept", less: new(""), want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("LESS", "")
			if tt.less == nil {
				require.NoError(t, os.Unsetenv("LESS"))
			} else {
				t.Setenv("LESS", *tt.less)
			}

			var out strings.Builder
			require.NoError(t, page(t.Context(), &out, "log", true))
			require.Equal(t, tt.want, out.String())
		})
	}
}

func TestInterrupted(t *testing.T) {
	ctx := t.Context()

	require.False(t, interrupted(ctx, runShell(t, ctx, "exit 3")))
	require.True(t, interrupted(ctx, runShell(t, ctx, "kill -INT $$")))

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	require.True(t, interrupted(canceled, runShell(t, canceled, "exit 0")))
}

func runShell(t *testing.T, ctx context.Context, script string) error {
	t.Helper()
	return exec.CommandContext(ctx, "sh", "-c", script).Run()
}
