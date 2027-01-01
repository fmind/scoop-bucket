package bucket

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"
)

// CommitOptions configures Commit.
type CommitOptions struct {
	Root      string
	Repo      string
	Tool      string
	Tag       string
	Version   string
	HashAMD64 string
	HashARM64 string
	Ref       string
	Runner    Runner
	Sleep     func(context.Context, time.Duration) error
	Stdout    io.Writer
}

// Commit builds, strictly validates, and commits a Scoop manifest via the GitHub Contents API with downgrade and hash-immutability guards.
func Commit(ctx context.Context, opts CommitOptions) (string, error) {
	if opts.Ref != RequiredRef {
		return "", fmt.Errorf("refusing to commit manifest outside %s (got %q)", RequiredRef, opts.Ref)
	}
	if !IsValidRepo(opts.Repo) {
		return "", fmt.Errorf("invalid repository %q", opts.Repo)
	}
	newVer, stripped, err := ParseStableTag(opts.Tag)
	if err != nil {
		return "", err
	}
	if stripped != opts.Version {
		return "", fmt.Errorf("tag %q does not match version %q", opts.Tag, opts.Version)
	}
	spec, err := loadToolFromRoot(opts.Root, opts.Tool)
	if err != nil {
		return "", err
	}
	manifestBytes, err := RenderManifest(opts.Tool, spec, opts.Version, opts.HashAMD64, opts.HashARM64)
	if err != nil {
		return "", err
	}
	if _, err := ValidateManifestBytes(opts.Tool, spec, manifestBytes); err != nil {
		return "", fmt.Errorf("validate rendered manifest: %w", err)
	}

	target := "bucket/" + opts.Tool + ".json"
	localSHA := GitBlobSHA1(manifestBytes)
	encoded := base64.StdEncoding.EncodeToString(manifestBytes)
	gh := newGHClient(opts.Runner)
	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = sleepContext
	}

	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		commitSHA, retryable, aerr := attemptCommit(ctx, gh, commitAttemptParams{
			repo:      opts.Repo,
			target:    target,
			tool:      opts.Tool,
			spec:      spec,
			tag:       opts.Tag,
			newVer:    newVer,
			hashAMD64: opts.HashAMD64,
			hashARM64: opts.HashARM64,
			localSHA:  localSHA,
			encoded:   encoded,
			stdout:    opts.Stdout,
		})
		if aerr == nil {
			return commitSHA, nil
		}
		lastErr = aerr
		if !retryable || attempt == 3 {
			return "", lastErr
		}
		if serr := sleepFn(ctx, time.Duration(attempt*2)*time.Second); serr != nil {
			return "", serr
		}
	}
	return "", lastErr
}

type commitAttemptParams struct {
	repo      string
	target    string
	tool      string
	spec      ToolSpec
	tag       string
	newVer    SemVer
	hashAMD64 string
	hashARM64 string
	localSHA  string
	encoded   string
	stdout    io.Writer
}

func attemptCommit(ctx context.Context, gh ghClient, p commitAttemptParams) (commitSHA string, retryable bool, err error) {
	if retry, cerr := verifyLiveCatalog(ctx, gh, p.repo, p.tool, p.spec); cerr != nil {
		return "", retry, cerr
	}
	cur, found, getRetry, gerr := gh.getContent(ctx, p.repo, p.target, "main")
	if gerr != nil {
		return "", getRetry, gerr
	}
	req := ghPutContentRequest{
		Branch:  "main",
		Message: fmt.Sprintf("chore(%s): update to %s", p.tool, p.tag),
		Content: p.encoded,
	}
	if found {
		if cur.SHA == p.localSHA {
			if p.stdout != nil {
				_, _ = fmt.Fprintf(p.stdout, "%s already at %s\n", p.target, p.tag)
			}
			return "", false, nil
		}
		if verr := checkExistingManifest(p.target, cur.Content, p.newVer, p.hashAMD64, p.hashARM64); verr != nil {
			return "", false, verr
		}
		req.SHA = cur.SHA
	}
	sha, putRetry, perr := gh.putContent(ctx, p.repo, p.target, req)
	if perr != nil {
		return "", putRetry, perr
	}
	if p.stdout != nil {
		_, _ = fmt.Fprintln(p.stdout, sha)
	}
	return sha, false, nil
}

func verifyLiveCatalog(ctx context.Context, gh ghClient, repo, tool string, expected ToolSpec) (retryable bool, err error) {
	cur, found, getRetry, gerr := gh.getContent(ctx, repo, "catalog.json", "main")
	if gerr != nil {
		return getRetry, gerr
	}
	if !found {
		return false, errors.New("catalog.json missing on main")
	}
	raw, err := base64.StdEncoding.DecodeString(cur.Content)
	if err != nil {
		return false, fmt.Errorf("decode catalog.json on main: %w", err)
	}
	liveCat, err := parseCatalogBytes(raw)
	if err != nil {
		return false, fmt.Errorf("parse catalog.json on main: %w", err)
	}
	liveSpec, ok := liveCat[tool]
	if !ok {
		return false, fmt.Errorf("tool %q is no longer authorized in catalog.json on main", tool)
	}
	if liveSpec != expected {
		return false, fmt.Errorf("tool %q spec drifted from catalog.json on main", tool)
	}
	return false, nil
}

func checkExistingManifest(target, encodedContent string, newVer SemVer, hashAMD64, hashARM64 string) error {
	oldBytes, err := base64.StdEncoding.DecodeString(encodedContent)
	if err != nil {
		return fmt.Errorf("decode existing %s content: %w", target, err)
	}
	oldManifest, err := ParseManifestStrict(oldBytes)
	if err != nil {
		return fmt.Errorf("parse existing %s: %w", target, err)
	}
	oldVer, err := ParseSemVer(oldManifest.Version)
	if err != nil {
		return fmt.Errorf("parse existing version in %s: %w", target, err)
	}
	if cmpRes := newVer.Compare(oldVer); cmpRes < 0 {
		return fmt.Errorf("refusing to downgrade %s from %s to %d.%d.%d", target, oldManifest.Version, newVer.Major, newVer.Minor, newVer.Patch)
	} else if cmpRes == 0 {
		old64 := oldManifest.Architecture.Bit64.Hash
		oldArm := oldManifest.Architecture.Arm64.Hash
		if !IsValidSHA256(old64) || !IsValidSHA256(oldArm) {
			return errors.New("existing manifest contains invalid architecture hashes")
		}
		if old64 != hashAMD64 || oldArm != hashARM64 {
			return fmt.Errorf("refusing to replace hashes for existing version %s", oldManifest.Version)
		}
	}
	return nil
}
