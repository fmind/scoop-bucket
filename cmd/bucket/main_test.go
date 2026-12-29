package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIUsageAndValidate(t *testing.T) {
	t.Parallel()

	t.Run("no args exits 2", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), nil, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if !strings.Contains(errBuf.String(), "usage: bucket") {
			t.Fatalf("unexpected stderr: %q", errBuf.String())
		}
	})

	t.Run("help exits 0", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"--help"}, &out, &errBuf); code != 0 {
			t.Fatalf("code = %d, want 0", code)
		}
		if !strings.Contains(out.String(), "validate") {
			t.Fatalf("unexpected stdout: %q", out.String())
		}
	})

	t.Run("unknown command exits 2", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"bogus"}, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})

	t.Run("validate live repo exits 0", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{"validate", "--root", filepath.Join("..", "..")}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %q", code, errBuf.String())
		}
	})

	t.Run("validate missing root exits 1", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{"validate", "--root", filepath.Join(t.TempDir(), "missing")}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
	})

	t.Run("verify requires tool flag", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"verify"}, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})

	t.Run("commit requires flags", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"commit", "--tool", "fmind"}, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})

	t.Run("subcommand help, bad flag, and positional arg", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"validate", "--help"}, &out, &errBuf); code != 0 {
			t.Fatalf("validate --help code = %d, want 0", code)
		}
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"validate", "--bogus"}, &out, &errBuf); code != 2 {
			t.Fatalf("validate --bogus code = %d, want 2", code)
		}
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"validate", "extra"}, &out, &errBuf); code != 2 {
			t.Fatalf("validate extra code = %d, want 2", code)
		}
	})
}

func TestCLINonMainRefusal(t *testing.T) {
	t.Setenv("GITHUB_REF", "refs/heads/feature")
	var out, errBuf bytes.Buffer
	code := run(t.Context(), []string{"verify", "--root", filepath.Join("..", ".."), "--tool", "fmind"}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "refs/heads/main") {
		t.Fatalf("code = %d, stderr = %q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run(t.Context(), []string{
		"commit",
		"--root", filepath.Join("..", ".."),
		"--repo", "fmind/scoop-bucket",
		"--tool", "fmind",
		"--tag", "v8.0.0",
		"--version", "8.0.0",
		"--hash-amd64", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"--hash-arm64", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "refs/heads/main") {
		t.Fatalf("code = %d, stderr = %q", code, errBuf.String())
	}
}
