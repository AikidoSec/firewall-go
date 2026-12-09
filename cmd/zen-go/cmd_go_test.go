package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildGoArgs(t *testing.T) {
	t.Run("injects toolexec after subcommand", func(t *testing.T) {
		got, err := buildGoArgs("/abs/zen-go", []string{"build", "./..."})
		assert.NoError(t, err)
		assert.Equal(t, []string{"build", "-toolexec=/abs/zen-go toolexec", "./..."}, got)
	})

	t.Run("subcommand only", func(t *testing.T) {
		got, err := buildGoArgs("/abs/zen-go", []string{"build"})
		assert.NoError(t, err)
		assert.Equal(t, []string{"build", "-toolexec=/abs/zen-go toolexec"}, got)
	})

	t.Run("preserves trailing flags", func(t *testing.T) {
		got, err := buildGoArgs("/abs/zen-go", []string{"test", "-race", "-tags=integration", "./..."})
		assert.NoError(t, err)
		assert.Equal(t, []string{"test", "-toolexec=/abs/zen-go toolexec", "-race", "-tags=integration", "./..."}, got)
	})

	t.Run("quotes path containing spaces", func(t *testing.T) {
		got, err := buildGoArgs("/abs/My Tools/zen-go", []string{"build", "./..."})
		assert.NoError(t, err)
		assert.Equal(t, []string{"build", "-toolexec='/abs/My Tools/zen-go' toolexec", "./..."}, got)
	})

	t.Run("errors when path contains both quote styles", func(t *testing.T) {
		_, err := buildGoArgs(`/abs/it's "weird"/zen-go`, []string{"build", "./..."})
		assert.ErrorContains(t, err, "cannot be passed to -toolexec")
	})

	t.Run("passes through non-compiling subcommands untouched", func(t *testing.T) {
		args := []string{"help", "build"}
		got, err := buildGoArgs("/abs/zen-go", args)
		assert.NoError(t, err)
		assert.Equal(t, args, got)

		args = []string{"mod", "tidy"}
		got, err = buildGoArgs("/abs/zen-go", args)
		assert.NoError(t, err)
		assert.Equal(t, args, got)
	})
}

func TestGoCommandNoArgs(t *testing.T) {
	err := goCommand(nil, nil, nil)
	assert.ErrorContains(t, err, "no go command specified")
}

func TestGoCommand_ForwardsArgsToGo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mock go requires a POSIX shell")
	}
	binDir := t.TempDir()
	// Print one argument per line so splitting the -toolexec value fails the test.
	// #nosec G306 -- the mock go binary needs to be executable
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "go"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700))
	t.Setenv("PATH", binDir)

	self, err := os.Executable()
	require.NoError(t, err)
	quotedSelf, err := quoteToolexecArg(self)
	require.NoError(t, err)

	tests := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "build gets toolexec and keeps user flags",
			args: []string{"build", "-trimpath", "./..."},
			want: []string{"build", "-toolexec=" + quotedSelf + " toolexec", "-trimpath", "./..."},
		},
		{
			name: "version passes through unchanged",
			args: []string{"version"},
			want: []string{"version"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := goCommand(&stdout, &stderr, tt.args)
			require.NoError(t, err, "go stderr: %s", stderr.String())
			assert.Equal(t, tt.want, strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n"))
		})
	}
}
