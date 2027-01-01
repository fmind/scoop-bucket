package bucket_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/pe"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fmind/scoop-bucket/internal/bucket"
)

const (
	testHashAMD64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testHashARM64 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testHashOther = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

type fakeCall struct {
	stdin []byte
	args  []string
}

type fakeRunner struct {
	handler func(call fakeCall) (stdout, stderr []byte, err error)
	calls   []fakeCall
}

func (f *fakeRunner) RunGH(_ context.Context, stdin []byte, args ...string) (stdout, stderr []byte, err error) {
	call := fakeCall{
		stdin: slices.Clone(stdin),
		args:  slices.Clone(args),
	}
	f.calls = append(f.calls, call)
	return f.handler(call)
}

func noSleep(_ context.Context, _ time.Duration) error { return nil }

type zipEntrySpec struct {
	name string
	mode os.FileMode
	body []byte
}

func makeMinimalPE(machine uint16, pad byte) []byte {
	// Minimal valid PE32+ executable accepted by stdlib debug/pe.NewFile:
	// 96-byte DOS header (e_lfanew=0x60) + "PE\0\0" (4) + COFF FileHeader (20) + OptionalHeader64 (240) + 1 byte marker.
	const optHeader64Size = 0xf0
	buf := make([]byte, 0x60+4+20+optHeader64Size+1)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x60)
	copy(buf[0x60:0x64], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[0x64:0x66], machine)
	binary.LittleEndian.PutUint16(buf[0x74:0x76], optHeader64Size)
	binary.LittleEndian.PutUint16(buf[0x76:0x78], pe.IMAGE_FILE_EXECUTABLE_IMAGE)
	binary.LittleEndian.PutUint16(buf[0x78:0x7a], 0x20b) // PE32+ magic
	binary.LittleEndian.PutUint32(buf[0x78+108:0x78+112], 16)
	buf[len(buf)-1] = pad
	return buf
}

func makeZipBytes(t *testing.T, entries []zipEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		hdr := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		hdr.SetMode(entry.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create zip header %s: %v", entry.name, err)
		}
		if _, err := w.Write(entry.body); err != nil {
			t.Fatalf("write zip entry %s: %v", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeAttestationJSON(subjects map[string]string) []byte {
	parts := make([]string, 0, len(subjects))
	for name, digest := range subjects {
		parts = append(parts, fmt.Sprintf(`{"name":%q,"digest":{"sha256":%q}}`, name, digest))
	}
	return fmt.Appendf(nil, `[{"verificationResult":{"statement":{"subject":[%s]}}}]`, strings.Join(parts, ","))
}

func wrapBase64(raw []byte) string {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	for i := 0; i < len(enc); i += 60 {
		end := min(i+60, len(enc))
		b.WriteString(enc[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}

func writeValidFixtureRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "catalog.json"), `{
  "alpha": {
    "repo": "fmind/alpha",
    "homepage": "https://example.com/alpha",
    "description": "Alpha CLI tool",
    "license": "MIT"
  },
  "beta": {
    "repo": "fmind/beta",
    "homepage": "https://example.com/beta",
    "description": "Beta CLI tool",
    "license": "MIT"
  }
}
`)
	alphaSpec := bucket.ToolSpec{
		Repo:        "fmind/alpha",
		Homepage:    "https://example.com/alpha",
		Description: "Alpha CLI tool",
		License:     "MIT",
	}
	betaSpec := bucket.ToolSpec{
		Repo:        "fmind/beta",
		Homepage:    "https://example.com/beta",
		Description: "Beta CLI tool",
		License:     "MIT",
	}
	alphaJSON, err := bucket.RenderManifest("alpha", alphaSpec, "1.2.3", testHashAMD64, testHashARM64)
	if err != nil {
		t.Fatalf("render alpha: %v", err)
	}
	betaJSON, err := bucket.RenderManifest("beta", betaSpec, "2.0.0", testHashARM64, testHashOther)
	if err != nil {
		t.Fatalf("render beta: %v", err)
	}
	mustWrite(t, filepath.Join(dir, "bucket", "alpha.json"), string(alphaJSON))
	mustWrite(t, filepath.Join(dir, "bucket", "beta.json"), string(betaJSON))
	mustWrite(t, filepath.Join(dir, ".github", "workflows", "update.yml"), `name: Update manifest
on:
  workflow_dispatch:
    inputs:
      tool:
        required: true
        type: choice
        options:
          - alpha
          - beta
`)
	mustWrite(t, filepath.Join(dir, "README.md"), `# Fixture Bucket

## Available tools

| Manifest | Repository                                    | Description    |
| :------- | :-------------------------------------------- | :------------- |
| `+"`alpha`"+`  | [fmind/alpha](https://github.com/fmind/alpha) | Alpha CLI tool |
| `+"`beta`"+`   | [fmind/beta](https://github.com/fmind/beta)   | Beta CLI tool  |
`)
	return dir
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func TestValidateLiveRepo(t *testing.T) {
	t.Parallel()
	if err := bucket.ValidateRepo(filepath.Join("..", "..")); err != nil {
		t.Fatalf("ValidateRepo(live) failed: %v", err)
	}
}

func TestValidateRepoCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		mutate  func(t *testing.T, dir string)
		wantErr string
	}{
		{
			name:   "valid fixture",
			mutate: func(*testing.T, string) {},
		},
		{
			name: "deleted manifest",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.Remove(filepath.Join(dir, "bucket", "beta.json")); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "do not match catalog",
		},
		{
			name: "hidden dotfile manifest",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "bucket", ".evil.json"), `{}`)
			},
			wantErr: "do not match catalog",
		},
		{
			name: "symlink inside bucket",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "beta.json")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("alpha.json", p); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "regular non-symlink file",
		},
		{
			name: "scoop pre_install hook rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), `"license": "MIT",`, `"license": "MIT", "pre_install": ["calc.exe"],`, 1)
				mustWrite(t, p, patched)
			},
			wantErr: "decode manifest",
		},
		{
			name: "two-space indent rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.ReplaceAll(string(raw), "    ", "  ")
				mustWrite(t, p, patched)
			},
			wantErr: "formatting drifted",
		},
		{
			name: "mismatched homepage rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), "https://example.com/alpha", "https://evil.example/", 1)
				mustWrite(t, p, patched)
			},
			wantErr: "homepage",
		},
		{
			name: "identical arch hashes rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), testHashARM64, testHashAMD64, 1)
				mustWrite(t, p, patched)
			},
			wantErr: "hashes must differ",
		},
		{
			name: "workflow options drift rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, ".github", "workflows", "update.yml"), `name: Update manifest
on:
  workflow_dispatch:
    inputs:
      tool:
        required: true
        type: choice
        options:
          - alpha
`)
			},
			wantErr: "inputs.tool.options",
		},
		{
			name: "invalid http homepage in catalog",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "catalog.json"), `{
  "alpha": {
    "repo": "fmind/alpha",
    "homepage": "http://example.com/alpha",
    "description": "Alpha",
    "license": "MIT"
  }
}
`)
			},
			wantErr: "https URL",
		},
		{
			name: "wrong schema rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), bucket.SchemaURL, "https://example.com/other.json", 1)
				mustWrite(t, p, patched)
			},
			wantErr: "unexpected $schema",
		},
		{
			name: "wrong license rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), `"MIT"`, `"Apache-2.0"`, 1)
				mustWrite(t, p, patched)
			},
			wantErr: "license",
		},
		{
			name: "wrong description rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), "Alpha CLI tool", "Other tool", 1)
				mustWrite(t, p, patched)
			},
			wantErr: "description",
		},
		{
			name: "wrong url rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), "fmind/alpha", "evil/alpha", 1)
				mustWrite(t, p, patched)
			},
			wantErr: "url",
		},
		{
			name: "wrong bin rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), "alpha.exe", "evil.exe", 1)
				mustWrite(t, p, patched)
			},
			wantErr: "bin",
		},
		{
			name: "invalid sha256 rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "bucket", "alpha.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), testHashAMD64, "not-a-hash", 1)
				mustWrite(t, p, patched)
			},
			wantErr: "invalid sha256",
		},
		{
			name: "empty catalog rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "catalog.json"), `{}`)
			},
			wantErr: "at least one tool",
		},
		{
			name: "invalid tool name in catalog",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "catalog.json"), `{
  "Bad_Tool": {
    "repo": "fmind/alpha",
    "homepage": "https://example.com/alpha",
    "description": "Alpha",
    "license": "MIT"
  }
}
`)
			},
			wantErr: "invalid tool name",
		},
		{
			name: "invalid repo slug in catalog",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "catalog.json"), `{
  "alpha": {
    "repo": "fmind/..",
    "homepage": "https://example.com/alpha",
    "description": "Alpha",
    "license": "MIT"
  }
}
`)
			},
			wantErr: "invalid repo",
		},
		{
			name: "missing README table",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "README.md"), "# Fixture Bucket\n")
			},
			wantErr: "missing Available tools table",
		},
		{
			name: "README description drift",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "README.md"), `# Fixture Bucket

## Available tools

| Manifest | Repository | Description |
| :------- | :--------- | :---------- |
| `+"`alpha`"+` | [fmind/alpha](https://github.com/fmind/alpha) | Stale description |
| `+"`beta`"+` | [fmind/beta](https://github.com/fmind/beta) | Beta CLI tool |
`)
			},
			wantErr: "Available tools table does not match catalog.json",
		},
		{
			name: "README unsorted rows",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "README.md"), `# Fixture Bucket

## Available tools

| Manifest | Repository | Description |
| :------- | :--------- | :---------- |
| `+"`beta`"+` | [fmind/beta](https://github.com/fmind/beta) | Beta CLI tool |
| `+"`alpha`"+` | [fmind/alpha](https://github.com/fmind/alpha) | Alpha CLI tool |
`)
			},
			wantErr: "Available tools table does not match catalog.json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeValidFixtureRepo(t)
			tc.mutate(t, dir)
			err := bucket.ValidateRepo(dir)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateRepo unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateRepo error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseSemVerAndBlobSHA1(t *testing.T) {
	t.Parallel()

	v9, err := bucket.ParseSemVer("9.0.0")
	if err != nil {
		t.Fatalf("ParseSemVer(9.0.0): %v", err)
	}
	v10, err := bucket.ParseSemVer("10.0.0")
	if err != nil {
		t.Fatalf("ParseSemVer(10.0.0): %v", err)
	}
	if v10.Compare(v9) <= 0 {
		t.Fatalf("expected 10.0.0 > 9.0.0")
	}
	for _, bad := range []string{
		"", "1.2", "01.2.3", "1.2.3-rc.1", "v1.2.3",
		"1.-2.3", "+1.2.3", "+01.2.3", "1.-0.3", "-00.0.0",
	} {
		if _, err := bucket.ParseSemVer(bad); err == nil {
			t.Errorf("ParseSemVer(%q) succeeded, want error", bad)
		}
	}

	// Known Git blob SHA-1 for "hello\n" is ce013625030ba8dba906f756967f9e9ca394464a.
	if got, want := bucket.GitBlobSHA1([]byte("hello\n")), "ce013625030ba8dba906f756967f9e9ca394464a"; got != want {
		t.Fatalf("GitBlobSHA1(hello\\n) = %q, want %q", got, want)
	}

	if _, _, err := bucket.ParseStableTag("1.2.3"); err == nil {
		t.Error("ParseStableTag(1.2.3) succeeded, want error")
	}
	if bucket.IsValidRepo("fmind/..") || bucket.IsValidRepo("bad") || !bucket.IsValidRepo("fmind/cli") {
		t.Error("IsValidRepo validation mismatch")
	}

	spec := bucket.ToolSpec{Repo: "fmind/alpha", Homepage: "https://example.com", Description: "desc", License: "MIT"}
	if _, err := bucket.RenderManifest("alpha", spec, "bad", testHashAMD64, testHashARM64); err == nil {
		t.Error("RenderManifest(bad version) succeeded, want error")
	}
	if _, err := bucket.RenderManifest("alpha", spec, "1.0.0", "bad", testHashARM64); err == nil {
		t.Error("RenderManifest(bad hash) succeeded, want error")
	}
	if _, err := bucket.RenderManifest("alpha", spec, "1.0.0", testHashAMD64, testHashAMD64); err == nil {
		t.Error("RenderManifest(duplicate hash) succeeded, want error")
	}
}

func TestVerifySuccessAndSkip(t *testing.T) {
	t.Parallel()

	dir := writeValidFixtureRepo(t)
	amd64Zip := makeZipBytes(t, []zipEntrySpec{
		{name: "alpha.exe", mode: 0o755, body: makeMinimalPE(pe.IMAGE_FILE_MACHINE_AMD64, 1)},
		{name: "LICENSE", mode: 0o644, body: []byte("MIT")},
	})
	arm64Zip := makeZipBytes(t, []zipEntrySpec{
		{name: "alpha.exe", mode: 0o755, body: makeMinimalPE(pe.IMAGE_FILE_MACHINE_ARM64, 2)},
	})
	attestJSON := makeAttestationJSON(map[string]string{
		"alpha_10.0.0_windows_amd64.zip": sha256Hex(amd64Zip),
		"alpha_10.0.0_windows_arm64.zip": sha256Hex(arm64Zip),
	})

	attempts := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fmind/alpha/releases/download/v10.0.0/alpha_10.0.0_windows_amd64.zip":
			attempts++
			if attempts == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write(amd64Zip)
		case "/fmind/alpha/releases/download/v10.0.0/alpha_10.0.0_windows_arm64.zip":
			_, _ = w.Write(arm64Zip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	releasesJSON := `[
		[
			{"tag_name": "v11.0.0", "draft": true, "prerelease": false},
			{"tag_name": "v+12.0.0", "draft": false, "prerelease": false},
			{"tag_name": "v10.1.0-rc.1", "draft": false, "prerelease": true},
			{"tag_name": "v10.1.0", "draft": false, "prerelease": true},
			{"tag_name": "v9.9.9", "draft": false, "prerelease": false}
		],
		[
			{"tag_name": "v10.0.0", "draft": false, "prerelease": false}
		]
	]`

	var apiCalls [][]string
	var attestCalls [][]string
	var attestedBasenames []string
	runner := &fakeRunner{
		handler: func(call fakeCall) ([]byte, []byte, error) {
			if len(call.args) >= 1 && call.args[0] == "api" {
				apiCalls = append(apiCalls, call.args)
				return []byte(releasesJSON), nil, nil
			}
			if len(call.args) >= 2 && call.args[0] == "attestation" && call.args[1] == "verify" {
				attestCalls = append(attestCalls, call.args)
				archivePath := call.args[len(call.args)-1]
				if _, statErr := os.Stat(archivePath); statErr != nil {
					t.Errorf("attestation archive path %q does not exist: %v", archivePath, statErr)
				}
				attestedBasenames = append(attestedBasenames, filepath.Base(archivePath))
				return attestJSON, nil, nil
			}
			return nil, []byte("unexpected call"), errors.New("unexpected call")
		},
	}

	outFile := filepath.Join(t.TempDir(), "gh_out")
	res, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
		Root:           dir,
		Tool:           "alpha",
		Tag:            "v10.0.0",
		Ref:            bucket.RequiredRef,
		GitHubOutput:   outFile,
		ReleaseBaseURL: srv.URL,
		HTTPClient:     srv.Client(),
		Runner:         runner,
		Sleep:          noSleep,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if res.Skip || res.Tag != "v10.0.0" || res.Version != "10.0.0" {
		t.Fatalf("unexpected VerifyResult: %+v", res)
	}
	if res.HashAMD64 != sha256Hex(amd64Zip) || res.HashARM64 != sha256Hex(arm64Zip) {
		t.Fatalf("hash mismatch: got (%s, %s)", res.HashAMD64, res.HashARM64)
	}
	wantAPI := []string{"api", "--paginate", "--slurp", "--", "repos/fmind/alpha/releases?per_page=100"}
	if len(apiCalls) != 1 || !slices.Equal(apiCalls[0], wantAPI) {
		t.Fatalf("gh api args = %v, want %v", apiCalls, wantAPI)
	}
	wantArchives := []string{"alpha_10.0.0_windows_amd64.zip", "alpha_10.0.0_windows_arm64.zip"}
	if !slices.Equal(attestedBasenames, wantArchives) {
		t.Fatalf("attested archives = %v, want %v", attestedBasenames, wantArchives)
	}
	wantAttestPrefix := []string{
		"attestation", "verify",
		"--repo", "fmind/alpha",
		"--deny-self-hosted-runners",
		"--signer-workflow", "fmind/alpha/.github/workflows/cd.yml",
		"--source-ref", "refs/tags/v10.0.0",
		"--predicate-type", "https://slsa.dev/provenance/v1",
		"--format", "json",
		"--",
	}
	for _, args := range attestCalls {
		if len(args) != len(wantAttestPrefix)+1 || !slices.Equal(args[:len(wantAttestPrefix)], wantAttestPrefix) {
			t.Errorf("attestation args = %v, want prefix %v + archive path", args, wantAttestPrefix)
		}
	}
	outBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read github output: %v", err)
	}
	if !strings.Contains(string(outBytes), "skip=false\ntag=v10.0.0\nversion=10.0.0\n") {
		t.Fatalf("unexpected GITHUB_OUTPUT:\n%s", string(outBytes))
	}

	// Older non-latest tag skips cleanly.
	skipOut := filepath.Join(t.TempDir(), "skip_out")
	var stdout bytes.Buffer
	skipRes, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
		Root:         dir,
		Tool:         "alpha",
		Tag:          "v9.9.9",
		Ref:          bucket.RequiredRef,
		GitHubOutput: skipOut,
		Runner:       runner,
		Stdout:       &stdout,
	})
	if err != nil {
		t.Fatalf("Verify skip failed: %v", err)
	}
	if !skipRes.Skip {
		t.Fatalf("expected Skip=true, got %+v", skipRes)
	}
	skipBytes, err := os.ReadFile(skipOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(skipBytes)) != "skip=true" {
		t.Fatalf("unexpected skip output: %q", string(skipBytes))
	}

	// Requested tag newer than latest published release fails closed.
	if _, newerErr := bucket.Verify(t.Context(), bucket.VerifyOptions{
		Root:   dir,
		Tool:   "alpha",
		Tag:    "v10.0.1",
		Ref:    bucket.RequiredRef,
		Runner: runner,
	}); newerErr == nil || !strings.Contains(newerErr.Error(), "newer than latest") {
		t.Fatalf("expected newer-tag refusal, got %v", newerErr)
	}
}

func TestVerifySecurityRefusals(t *testing.T) {
	t.Parallel()

	dir := writeValidFixtureRepo(t)
	releasesJSON := `[[{"tag_name":"v1.0.0","draft":false,"prerelease":false}]]`
	amd64PE := makeMinimalPE(pe.IMAGE_FILE_MACHINE_AMD64, 1)
	arm64PE := makeMinimalPE(pe.IMAGE_FILE_MACHINE_ARM64, 2)

	matchingRunner := func(amd64Zip, arm64Zip []byte) *fakeRunner {
		attestJSON := makeAttestationJSON(map[string]string{
			"alpha_1.0.0_windows_amd64.zip": sha256Hex(amd64Zip),
			"alpha_1.0.0_windows_arm64.zip": sha256Hex(arm64Zip),
		})
		return &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if call.args[0] == "api" {
					return []byte(releasesJSON), nil, nil
				}
				return attestJSON, nil, nil
			},
		}
	}

	serveZips := func(t *testing.T, amd64Zip, arm64Zip []byte) *httptest.Server {
		t.Helper()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "_amd64.zip") {
				_, _ = w.Write(amd64Zip)
				return
			}
			_, _ = w.Write(arm64Zip)
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("refuses non-main ref", func(t *testing.T) {
		t.Parallel()
		_, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
			Root: dir,
			Tool: "alpha",
			Ref:  "refs/heads/dependabot/github_actions/actions-1",
		})
		if err == nil || !strings.Contains(err.Error(), "refs/heads/main") {
			t.Fatalf("expected non-main refusal, got %v", err)
		}
	})

	t.Run("refuses swapped amd64 and arm64 archives via subject binding", func(t *testing.T) {
		t.Parallel()
		amd64Zip := makeZipBytes(t, []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: amd64PE}})
		arm64Zip := makeZipBytes(t, []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: arm64PE}})
		// Serve arm64 under amd64 URL and vice versa while attestation binds original names.
		srv := serveZips(t, arm64Zip, amd64Zip)
		runner := matchingRunner(amd64Zip, arm64Zip)

		_, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
			Root:           dir,
			Tool:           "alpha",
			Ref:            bucket.RequiredRef,
			ReleaseBaseURL: srv.URL,
			HTTPClient:     srv.Client(),
			Runner:         runner,
			Sleep:          noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "do not bind expected archive name") {
			t.Fatalf("expected subject-binding refusal, got %v", err)
		}
	})

	t.Run("refuses wrong PE machine architecture", func(t *testing.T) {
		t.Parallel()
		wrongArchZip := makeZipBytes(t, []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: arm64PE}})
		arm64Zip := makeZipBytes(t, []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: makeMinimalPE(pe.IMAGE_FILE_MACHINE_ARM64, 9)}})
		srv := serveZips(t, wrongArchZip, arm64Zip)
		runner := matchingRunner(wrongArchZip, arm64Zip)

		_, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
			Root:           dir,
			Tool:           "alpha",
			Ref:            bucket.RequiredRef,
			ReleaseBaseURL: srv.URL,
			HTTPClient:     srv.Client(),
			Runner:         runner,
			Sleep:          noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "PE machine") {
			t.Fatalf("expected PE machine refusal, got %v", err)
		}
	})

	zipCases := []struct {
		name    string
		entries []zipEntrySpec
		wantErr string
	}{
		{
			name:    "missing binary",
			entries: []zipEntrySpec{{name: "README.md", mode: 0o644, body: []byte("hi")}},
			wantErr: "missing alpha.exe",
		},
		{
			name:    "zero-byte binary",
			entries: []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: nil}},
			wantErr: "empty binary",
		},
		{
			name: "path traversal",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "../evil.ps1", mode: 0o644, body: []byte("bad")},
			},
			wantErr: "traversal",
		},
		{
			name: "windows drive path",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "C:/Windows/evil.exe", mode: 0o755, body: amd64PE},
			},
			wantErr: "disallowed zip path",
		},
		{
			name: "ntfs alternate data stream",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "alpha.exe:evil", mode: 0o644, body: []byte("ads")},
			},
			wantErr: "disallowed zip path",
		},
		{
			name: "case-colliding duplicate entries",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "ALPHA.EXE", mode: 0o755, body: amd64PE},
			},
			wantErr: "case-colliding",
		},
		{
			name: "symlink member",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "link", mode: os.ModeSymlink | 0o777, body: []byte("/etc/passwd")},
			},
			wantErr: "symlink",
		},
		{
			name: "non-regular fifo with trailing slash",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "pipe/", mode: os.ModeNamedPipe | 0o644, body: nil},
			},
			wantErr: "non-regular member",
		},
		{
			name: "control byte in member name",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "bad\x00name", mode: 0o644, body: []byte("x")},
			},
			wantErr: "disallowed zip path",
		},
		{
			name: "windows trailing dot path collision",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "alpha.exe.", mode: 0o755, body: amd64PE},
			},
			wantErr: "Windows-ambiguous",
		},
		{
			name: "windows trailing space path collision",
			entries: []zipEntrySpec{
				{name: "alpha.exe", mode: 0o755, body: amd64PE},
				{name: "dir /note.txt", mode: 0o644, body: []byte("x")},
			},
			wantErr: "Windows-ambiguous",
		},
		{
			name: "DLL instead of standalone executable",
			entries: []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: func() []byte {
				b := slices.Clone(amd64PE)
				binary.LittleEndian.PutUint16(b[0x76:0x78], pe.IMAGE_FILE_EXECUTABLE_IMAGE|pe.IMAGE_FILE_DLL)
				return b
			}()}},
			wantErr: "not a standalone executable",
		},
		{
			name: "PE32 instead of PE32+",
			entries: []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: func() []byte {
				const optHeader32Size = 0xe0
				b := make([]byte, 0x60+4+20+optHeader32Size+1)
				b[0], b[1] = 'M', 'Z'
				binary.LittleEndian.PutUint32(b[0x3c:0x40], 0x60)
				copy(b[0x60:0x64], []byte{'P', 'E', 0, 0})
				binary.LittleEndian.PutUint16(b[0x64:0x66], pe.IMAGE_FILE_MACHINE_AMD64)
				binary.LittleEndian.PutUint16(b[0x74:0x76], optHeader32Size)
				binary.LittleEndian.PutUint16(b[0x76:0x78], pe.IMAGE_FILE_EXECUTABLE_IMAGE)
				binary.LittleEndian.PutUint16(b[0x78:0x7a], 0x10b) // PE32 magic
				binary.LittleEndian.PutUint32(b[0x78+92:0x78+96], 16)
				return b
			}()}},
			wantErr: "not PE32+",
		},
	}

	for _, tc := range zipCases {
		t.Run("refuses zip "+tc.name, func(t *testing.T) {
			t.Parallel()
			badZip := makeZipBytes(t, tc.entries)
			arm64Zip := makeZipBytes(t, []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: arm64PE}})
			srv := serveZips(t, badZip, arm64Zip)
			runner := matchingRunner(badZip, arm64Zip)

			_, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
				Root:           dir,
				Tool:           "alpha",
				Ref:            bucket.RequiredRef,
				ReleaseBaseURL: srv.URL,
				HTTPClient:     srv.Client(),
				Runner:         runner,
				Sleep:          noSleep,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	t.Run("refuses non-https download URL", func(t *testing.T) {
		t.Parallel()
		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(plainSrv.Close)

		_, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
			Root:           dir,
			Tool:           "alpha",
			Ref:            bucket.RequiredRef,
			ReleaseBaseURL: plainSrv.URL,
			HTTPClient:     plainSrv.Client(),
			Runner:         matchingRunner(nil, nil),
			Sleep:          noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "non-https") {
			t.Fatalf("expected non-https refusal, got %v", err)
		}
	})

	t.Run("fails when no published release exists", func(t *testing.T) {
		t.Parallel()
		emptyRunner := &fakeRunner{
			handler: func(_ fakeCall) ([]byte, []byte, error) {
				return []byte(`[[{"tag_name":"v1.0.0","draft":true,"prerelease":false}]]`), nil, nil
			},
		}
		_, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
			Root:   dir,
			Tool:   "alpha",
			Ref:    bucket.RequiredRef,
			Runner: emptyRunner,
		})
		if err == nil || !strings.Contains(err.Error(), "no published stable release") {
			t.Fatalf("expected no published release error, got %v", err)
		}
	})

	t.Run("fails when attestation verification fails", func(t *testing.T) {
		t.Parallel()
		validZip := makeZipBytes(t, []zipEntrySpec{{name: "alpha.exe", mode: 0o755, body: amd64PE}})
		srv := serveZips(t, validZip, validZip)
		failAttest := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if call.args[0] == "api" {
					return []byte(releasesJSON), nil, nil
				}
				return nil, []byte("attestation mismatch"), errors.New("exit 1")
			},
		}
		_, err := bucket.Verify(t.Context(), bucket.VerifyOptions{
			Root:           dir,
			Tool:           "alpha",
			Ref:            bucket.RequiredRef,
			ReleaseBaseURL: srv.URL,
			HTTPClient:     srv.Client(),
			Runner:         failAttest,
			Sleep:          noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "verify attestation") {
			t.Fatalf("expected attestation error, got %v", err)
		}
	})
}

func TestCommitLifecycleAndGuards(t *testing.T) {
	t.Parallel()

	dir := writeValidFixtureRepo(t)
	catalogBytes, err := os.ReadFile(filepath.Join(dir, "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	catalogResp := fmt.Appendf(nil, `{"sha":"catsha","content":%q}`, wrapBase64(catalogBytes))
	isCatalogGet := func(call fakeCall) bool {
		return slices.ContainsFunc(call.args, func(arg string) bool {
			return strings.Contains(arg, "contents/catalog.json")
		})
	}
	alphaSpec := bucket.ToolSpec{
		Repo:        "fmind/alpha",
		Homepage:    "https://example.com/alpha",
		Description: "Alpha CLI tool",
		License:     "MIT",
	}
	v1Bytes, err := bucket.RenderManifest("alpha", alphaSpec, "1.2.3", testHashAMD64, testHashARM64)
	if err != nil {
		t.Fatal(err)
	}
	v1B64Wrapped := wrapBase64(v1Bytes)
	v1SHA := bucket.GitBlobSHA1(v1Bytes)

	v2Bytes, err := bucket.RenderManifest("alpha", alphaSpec, "2.0.0", testHashARM64, testHashOther)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("no-op when already at target SHA", func(t *testing.T) {
		t.Parallel()
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return catalogResp, nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					t.Fatal("unexpected PUT on no-op")
				}
				return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, v1SHA, v1B64Wrapped), nil, nil
			},
		}
		var stdout bytes.Buffer
		sha, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v1.2.3",
			Version:   "1.2.3",
			HashAMD64: testHashAMD64,
			HashARM64: testHashARM64,
			Ref:       bucket.RequiredRef,
			Runner:    runner,
			Sleep:     noSleep,
			Stdout:    &stdout,
		})
		if cerr != nil {
			t.Fatalf("Commit no-op failed: %v", cerr)
		}
		if sha != "" || !strings.Contains(stdout.String(), "already at v1.2.3") {
			t.Fatalf("unexpected no-op result: sha=%q stdout=%q", sha, stdout.String())
		}
	})

	t.Run("refuses downgrade", func(t *testing.T) {
		t.Parallel()
		v10Bytes, err := bucket.RenderManifest("alpha", alphaSpec, "10.0.0", testHashAMD64, testHashARM64)
		if err != nil {
			t.Fatal(err)
		}
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return catalogResp, nil, nil
				}
				return fmt.Appendf(nil, `{"sha":"deadbeef","content":%q}`, wrapBase64(v10Bytes)), nil, nil
			},
		}
		_, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v9.0.0",
			Version:   "9.0.0",
			HashAMD64: testHashARM64,
			HashARM64: testHashOther,
			Ref:       bucket.RequiredRef,
			Runner:    runner,
			Sleep:     noSleep,
		})
		if cerr == nil || !strings.Contains(cerr.Error(), "refusing to downgrade") {
			t.Fatalf("expected downgrade refusal, got %v", cerr)
		}
	})

	t.Run("refuses same-version hash replacement", func(t *testing.T) {
		t.Parallel()
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return catalogResp, nil, nil
				}
				return fmt.Appendf(nil, `{"sha":"differentblobsha","content":%q}`, v1B64Wrapped), nil, nil
			},
		}
		_, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v1.2.3",
			Version:   "1.2.3",
			HashAMD64: testHashOther,
			HashARM64: testHashARM64,
			Ref:       bucket.RequiredRef,
			Runner:    runner,
			Sleep:     noSleep,
		})
		if cerr == nil || !strings.Contains(cerr.Error(), "replace hashes") {
			t.Fatalf("expected hash replacement refusal, got %v", cerr)
		}
	})

	t.Run("refuses commit when live catalog removed or drifted or missing", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			handler func(call fakeCall) ([]byte, []byte, error)
			wantErr string
		}{
			{
				name: "missing catalog",
				handler: func(_ fakeCall) ([]byte, []byte, error) {
					return nil, []byte("gh: Not Found (HTTP 404)"), errors.New("exit 1")
				},
				wantErr: "catalog.json missing on main",
			},
			{
				name: "removed tool",
				handler: func(_ fakeCall) ([]byte, []byte, error) {
					removed := []byte(`{"beta":{"repo":"fmind/beta","homepage":"https://example.com/beta","description":"Beta CLI tool","license":"MIT"}}`)
					return fmt.Appendf(nil, `{"sha":"catsha","content":%q}`, wrapBase64(removed)), nil, nil
				},
				wantErr: "no longer authorized in catalog.json on main",
			},
			{
				name: "drifted spec",
				handler: func(_ fakeCall) ([]byte, []byte, error) {
					drifted := []byte(`{"alpha":{"repo":"fmind/alpha","homepage":"https://example.com/alpha","description":"Changed description","license":"MIT"}}`)
					return fmt.Appendf(nil, `{"sha":"catsha","content":%q}`, wrapBase64(drifted)), nil, nil
				},
				wantErr: "spec drifted from catalog.json on main",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				runner := &fakeRunner{
					handler: func(call fakeCall) ([]byte, []byte, error) {
						if slices.Contains(call.args, "PUT") {
							t.Fatal("unexpected PUT when live catalog check fails")
						}
						return tc.handler(call)
					},
				}
				_, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
					Root:      dir,
					Repo:      "fmind/scoop-bucket",
					Tool:      "alpha",
					Tag:       "v2.0.0",
					Version:   "2.0.0",
					HashAMD64: testHashARM64,
					HashARM64: testHashOther,
					Ref:       bucket.RequiredRef,
					Runner:    runner,
					Sleep:     noSleep,
				})
				if cerr == nil || !strings.Contains(cerr.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want substring %q", cerr, tc.wantErr)
				}
			})
		}
	})

	t.Run("creates new file on 404 with canonical manifest content", func(t *testing.T) {
		t.Parallel()
		var putBody map[string]string
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return catalogResp, nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					if uerr := json.Unmarshal(call.stdin, &putBody); uerr != nil {
						t.Fatalf("decode put body: %v", uerr)
					}
					return []byte(`{"commit":{"sha":"abc123"}}`), nil, nil
				}
				return nil, []byte("gh: Not Found (HTTP 404)"), errors.New("exit 1")
			},
		}
		sha, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v1.2.3",
			Version:   "1.2.3",
			HashAMD64: testHashAMD64,
			HashARM64: testHashARM64,
			Ref:       bucket.RequiredRef,
			Runner:    runner,
			Sleep:     noSleep,
			Stdout:    io.Discard,
		})
		if cerr != nil {
			t.Fatalf("Commit 404 create failed: %v", cerr)
		}
		if sha != "abc123" {
			t.Fatalf("got commit sha %q, want abc123", sha)
		}
		if _, hasSHA := putBody["sha"]; hasSHA {
			t.Fatalf("expected no sha field on create, got %v", putBody)
		}
		if putBody["branch"] != "main" || putBody["message"] != "chore(alpha): update to v1.2.3" {
			t.Fatalf("unexpected put body: %v", putBody)
		}
		decoded, derr := base64.StdEncoding.DecodeString(putBody["content"])
		if derr != nil {
			t.Fatalf("decode put content: %v", derr)
		}
		if !bytes.Equal(decoded, v1Bytes) {
			t.Fatalf("put content mismatch:\ngot:\n%s\nwant:\n%s", decoded, v1Bytes)
		}
	})

	t.Run("retries HTTP 409 by re-fetching latest blob SHA and sending canonical content", func(t *testing.T) {
		t.Parallel()
		getCount := 0
		var putSHAs []string
		var lastPutContent []byte
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return catalogResp, nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					var body map[string]string
					if uerr := json.Unmarshal(call.stdin, &body); uerr != nil {
						t.Fatalf("decode put body: %v", uerr)
					}
					putSHAs = append(putSHAs, body["sha"])
					decoded, derr := base64.StdEncoding.DecodeString(body["content"])
					if derr != nil {
						t.Fatalf("decode put content: %v", derr)
					}
					lastPutContent = decoded
					if len(putSHAs) == 1 {
						return nil, []byte("gh: conflict (HTTP 409)"), errors.New("exit 1")
					}
					return []byte(`{"commit":{"sha":"def456"}}`), nil, nil
				}
				getCount++
				if getCount == 1 {
					return fmt.Appendf(nil, `{"sha":"sha-attempt-1","content":%q}`, v1B64Wrapped), nil, nil
				}
				return fmt.Appendf(nil, `{"sha":"sha-attempt-2","content":%q}`, v1B64Wrapped), nil, nil
			},
		}
		sha, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v2.0.0",
			Version:   "2.0.0",
			HashAMD64: testHashARM64,
			HashARM64: testHashOther,
			Ref:       bucket.RequiredRef,
			Runner:    runner,
			Sleep:     noSleep,
		})
		if cerr != nil || sha != "def456" {
			t.Fatalf("expected retry success: sha=%q err=%v", sha, cerr)
		}
		if getCount != 2 {
			t.Fatalf("expected 2 GET calls across retry, got %d", getCount)
		}
		if wantSHAs := []string{"sha-attempt-1", "sha-attempt-2"}; !slices.Equal(putSHAs, wantSHAs) {
			t.Fatalf("PUT shas = %v, want %v", putSHAs, wantSHAs)
		}
		if !bytes.Equal(lastPutContent, v2Bytes) {
			t.Fatalf("PUT content mismatch:\ngot:\n%s\nwant:\n%s", lastPutContent, v2Bytes)
		}
	})

	t.Run("fails closed on non-retryable HTTP 422", func(t *testing.T) {
		t.Parallel()
		putTries := 0
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return catalogResp, nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					putTries++
					return nil, []byte("gh: Unprocessable Entity (HTTP 422)"), errors.New("exit 1")
				}
				return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, v1SHA, v1B64Wrapped), nil, nil
			},
		}
		_, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v2.0.0",
			Version:   "2.0.0",
			HashAMD64: testHashARM64,
			HashARM64: testHashOther,
			Ref:       bucket.RequiredRef,
			Runner:    runner,
			Sleep:     noSleep,
		})
		if cerr == nil || putTries != 1 {
			t.Fatalf("expected single failed attempt on HTTP 422: tries=%d err=%v", putTries, cerr)
		}
	})

	t.Run("refuses non-main ref and tag mismatch", func(t *testing.T) {
		t.Parallel()
		if _, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v2.0.0",
			Version:   "2.0.0",
			HashAMD64: testHashAMD64,
			HashARM64: testHashARM64,
			Ref:       "refs/heads/feature",
		}); cerr == nil || !strings.Contains(cerr.Error(), "refs/heads/main") {
			t.Fatalf("expected non-main error, got %v", cerr)
		}
		if _, cerr := bucket.Commit(t.Context(), bucket.CommitOptions{
			Root:      dir,
			Repo:      "fmind/scoop-bucket",
			Tool:      "alpha",
			Tag:       "v2.0.0",
			Version:   "1.2.3",
			HashAMD64: testHashAMD64,
			HashARM64: testHashARM64,
			Ref:       bucket.RequiredRef,
		}); cerr == nil || !strings.Contains(cerr.Error(), "does not match version") {
			t.Fatalf("expected version mismatch error, got %v", cerr)
		}
	})
}
