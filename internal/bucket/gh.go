package bucket

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path"
	"regexp"
	"strings"
)

const slsaProvenancePredicateType = "https://slsa.dev/provenance/v1"

var retryableHTTPRE = regexp.MustCompile(`HTTP (409|5[0-9]{2})`)

// Runner executes the gh CLI with structured arguments.
type Runner interface {
	RunGH(ctx context.Context, stdin []byte, args ...string) (stdout, stderr []byte, err error)
}

// ExecRunner executes gh via os/exec.
type ExecRunner struct{}

// RunGH executes the gh CLI with args, passing optional stdin and capturing stdout and stderr.
func (ExecRunner) RunGH(ctx context.Context, stdin []byte, args ...string) (stdout, stderr []byte, err error) {
	cmd := exec.CommandContext(ctx, "gh", args...) //nolint:gosec // Fixed gh binary invoked only with structured, validated arguments.
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	err = cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

type ghClient struct {
	runner Runner
}

func newGHClient(r Runner) ghClient {
	if r == nil {
		r = ExecRunner{}
	}
	return ghClient{runner: r}
}

type ghRelease struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

func (c ghClient) latestPublishedRelease(ctx context.Context, upstream string) (string, error) {
	endpoint := fmt.Sprintf("repos/%s/releases?per_page=100", upstream)
	stdout, stderr, err := c.runner.RunGH(ctx, nil, "api", "--paginate", "--slurp", "--", endpoint)
	if err != nil {
		return "", fmt.Errorf("list releases for %s: %w: %s", upstream, err, strings.TrimSpace(string(stderr)))
	}
	var pages [][]ghRelease
	if err := json.Unmarshal(stdout, &pages); err != nil {
		return "", fmt.Errorf("decode releases for %s: %w", upstream, err)
	}
	var bestTag string
	var bestVer SemVer
	found := false
	for _, page := range pages {
		for _, rel := range page {
			if rel.Draft || rel.Prerelease {
				continue
			}
			sv, _, perr := ParseStableTag(rel.TagName)
			if perr != nil {
				continue
			}
			if !found || sv.Compare(bestVer) > 0 {
				bestVer = sv
				bestTag = rel.TagName
				found = true
			}
		}
	}
	if !found {
		return "", fmt.Errorf("no published stable release found for %s", upstream)
	}
	return bestTag, nil
}

type ghAttestationResult struct {
	VerificationResult struct {
		Statement struct {
			Subject []struct {
				Name   string `json:"name"`
				Digest struct {
					SHA256 string `json:"sha256"`
				} `json:"digest"`
			} `json:"subject"`
		} `json:"statement"`
	} `json:"verificationResult"`
}

func (c ghClient) verifyAttestation(ctx context.Context, archivePath, archiveName, digest, upstream, tag string) error {
	signerWorkflow := upstream + "/.github/workflows/cd.yml"
	stdout, stderr, err := c.runner.RunGH(
		ctx,
		nil,
		"attestation", "verify",
		"--repo", upstream,
		"--deny-self-hosted-runners",
		"--signer-workflow", signerWorkflow,
		"--source-ref", "refs/tags/"+tag,
		"--predicate-type", slsaProvenancePredicateType,
		"--format", "json",
		"--", archivePath,
	)
	if err != nil {
		return fmt.Errorf("verify attestation for %s: %w: %s", archiveName, err, strings.TrimSpace(string(stderr)))
	}
	var results []ghAttestationResult
	if err := json.Unmarshal(stdout, &results); err != nil {
		return fmt.Errorf("decode attestation result for %s: %w", archiveName, err)
	}
	for _, res := range results {
		for _, subj := range res.VerificationResult.Statement.Subject {
			if path.Base(subj.Name) == archiveName && strings.EqualFold(subj.Digest.SHA256, digest) {
				return nil
			}
		}
	}
	return fmt.Errorf("attestation subjects for %s do not bind expected archive name and digest", archiveName)
}

type ghContentResponse struct {
	SHA     string `json:"sha"`
	Content string `json:"content"`
}

func (c ghClient) getContent(ctx context.Context, repo, target, ref string) (resp ghContentResponse, found, retryable bool, err error) {
	endpoint := fmt.Sprintf("repos/%s/contents/%s?ref=%s", repo, target, url.QueryEscape(ref))
	stdout, stderr, rerr := c.runner.RunGH(ctx, nil, "api", "--", endpoint)
	if rerr != nil {
		msg := strings.TrimSpace(string(stderr))
		if strings.Contains(msg, "HTTP 404") {
			return ghContentResponse{}, false, false, nil
		}
		return ghContentResponse{}, false, retryableHTTPRE.MatchString(msg), fmt.Errorf("fetch %s: %w: %s", target, rerr, msg)
	}
	if uerr := json.Unmarshal(stdout, &resp); uerr != nil {
		return ghContentResponse{}, false, false, fmt.Errorf("decode contents response for %s: %w", target, uerr)
	}
	if resp.SHA == "" || resp.Content == "" {
		return ghContentResponse{}, false, false, fmt.Errorf("incomplete contents response for %s", target)
	}
	return resp, true, false, nil
}

type ghPutContentRequest struct {
	Branch  string `json:"branch"`
	Message string `json:"message"`
	Content string `json:"content"`
	SHA     string `json:"sha,omitempty"`
}

type ghPutContentResponse struct {
	Commit struct {
		SHA string `json:"sha"`
	} `json:"commit"`
}

func (c ghClient) putContent(ctx context.Context, repo, target string, req ghPutContentRequest) (commitSHA string, retryable bool, err error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return "", false, fmt.Errorf("marshal contents payload: %w", err)
	}
	endpoint := fmt.Sprintf("repos/%s/contents/%s", repo, target)
	stdout, stderr, rerr := c.runner.RunGH(ctx, payload, "api", "--method", "PUT", "--input", "-", "--", endpoint)
	if rerr != nil {
		msg := strings.TrimSpace(string(stderr))
		return "", retryableHTTPRE.MatchString(msg), fmt.Errorf("commit %s: %w: %s", target, rerr, msg)
	}
	var resp ghPutContentResponse
	if uerr := json.Unmarshal(stdout, &resp); uerr != nil {
		return "", false, fmt.Errorf("decode commit response for %s: %w", target, uerr)
	}
	if resp.Commit.SHA == "" {
		return "", false, errors.New("missing commit sha in GitHub Contents API response")
	}
	return resp.Commit.SHA, false, nil
}
