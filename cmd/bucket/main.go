// Command bucket validates and updates Scoop manifests from catalog.json.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/fmind/scoop-bucket/internal/bucket"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "verify":
		return runVerify(ctx, args[1:], stdout, stderr)
	case "commit":
		return runCommit(ctx, args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "Repository root directory.")
	if code, done := parseFlags(fs, args, "usage: bucket validate [flags]", stdout, stderr); done {
		return code
	}
	if err := bucket.ValidateRepo(*root); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "Repository root directory.")
	tool := fs.String("tool", "", "Tool name from catalog.json.")
	tag := fs.String("tag", "", "Expected release tag (defaults to latest published stable release).")
	ghOutput := fs.String("github-output", os.Getenv("GITHUB_OUTPUT"), "Path to GITHUB_OUTPUT file.")
	if code, done := parseFlags(fs, args, "usage: bucket verify [flags]", stdout, stderr); done {
		return code
	}
	if *tool == "" {
		_, _ = fmt.Fprintln(stderr, "error: --tool is required")
		return 2
	}
	res, err := bucket.Verify(ctx, bucket.VerifyOptions{
		Root:         *root,
		Tool:         *tool,
		Tag:          *tag,
		Ref:          os.Getenv("GITHUB_REF"),
		GitHubOutput: *ghOutput,
		Stdout:       stdout,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *ghOutput == "" && !res.Skip {
		_, _ = fmt.Fprintf(stdout, "%s %s\n", *tool, res.Tag)
	}
	return 0
}

func runCommit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("commit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "Repository root directory.")
	repo := fs.String("repo", os.Getenv("GITHUB_REPOSITORY"), "Target GitHub repository (owner/repo).")
	tool := fs.String("tool", "", "Tool name from catalog.json.")
	tag := fs.String("tag", "", "Verified release tag (vX.Y.Z).")
	version := fs.String("version", "", "Verified semantic version (X.Y.Z).")
	hashAMD64 := fs.String("hash-amd64", "", "Verified SHA-256 digest of windows_amd64.zip.")
	hashARM64 := fs.String("hash-arm64", "", "Verified SHA-256 digest of windows_arm64.zip.")
	if code, done := parseFlags(fs, args, "usage: bucket commit [flags]", stdout, stderr); done {
		return code
	}
	if *repo == "" || *tool == "" || *tag == "" || *version == "" || *hashAMD64 == "" || *hashARM64 == "" {
		_, _ = fmt.Fprintln(stderr, "error: --repo, --tool, --tag, --version, --hash-amd64, and --hash-arm64 are required")
		return 2
	}
	if _, err := bucket.Commit(ctx, bucket.CommitOptions{
		Root:      *root,
		Repo:      *repo,
		Tool:      *tool,
		Tag:       *tag,
		Version:   *version,
		HashAMD64: *hashAMD64,
		HashARM64: *hashARM64,
		Ref:       os.Getenv("GITHUB_REF"),
		Stdout:    stdout,
	}); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func parseFlags(fs *flag.FlagSet, args []string, usage string, stdout, stderr io.Writer) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(stdout, usage)
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return 0, true
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n\n%s\n", err, usage)
		fs.SetOutput(stderr)
		fs.PrintDefaults()
		return 2, true
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected arguments: %v\n", fs.Args())
		return 2, true
	}
	return 0, false
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: bucket <command> [flags]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "commands:")
	_, _ = fmt.Fprintln(w, "  validate  Validate catalog.json, bucket/ manifests, update.yml options, and README.md")
	_, _ = fmt.Fprintln(w, "  verify    Verify latest published release archives and SLSA attestations")
	_, _ = fmt.Fprintln(w, "  commit    Build, validate, and commit a verified manifest via GitHub Contents API")
}
