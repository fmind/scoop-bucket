package bucket

import (
	"bytes"
	"cmp"
	"crypto/sha1" //nolint:gosec // Git blob object IDs are defined by Git's SHA-1 object format.
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// SchemaURL is the canonical Scoop manifest JSON Schema URL.
	SchemaURL = "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json"
	// RequiredRef is the only Git ref allowed to run manifest updates.
	RequiredRef = "refs/heads/main"
	// DefaultReleaseBaseURL is the base URL for GitHub Release asset downloads.
	DefaultReleaseBaseURL = "https://github.com"

	maxMetadataBytes = 1 << 20
	maxArchiveBytes  = 256 << 20
)

var (
	toolNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	repoRE     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*/[A-Za-z0-9._-]+$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ToolSpec defines one human-authorized tool entry in catalog.json.
type ToolSpec struct {
	Repo        string `json:"repo"`
	Homepage    string `json:"homepage"`
	Description string `json:"description"`
	License     string `json:"license"`
}

// Catalog maps each Scoop manifest name to its upstream metadata.
type Catalog map[string]ToolSpec

// ArchEntry describes one architecture download entry in a Scoop manifest.
type ArchEntry struct {
	URL  string   `json:"url"`
	Bin  []string `json:"bin"`
	Hash string   `json:"hash"`
}

// ArchMap holds the supported Windows architectures for a Scoop manifest.
type ArchMap struct {
	Bit64 ArchEntry `json:"64bit"`
	Arm64 ArchEntry `json:"arm64"`
}

// Manifest is the strictly declarative Scoop manifest structure.
type Manifest struct {
	Schema       string  `json:"$schema"`
	Version      string  `json:"version"`
	Architecture ArchMap `json:"architecture"`
	Homepage     string  `json:"homepage"`
	License      string  `json:"license"`
	Description  string  `json:"description"`
}

// SemVer holds a strict MAJOR.MINOR.PATCH version without prerelease suffixes.
type SemVer struct {
	Major int
	Minor int
	Patch int
}

// Compare compares two semantic versions numerically.
func (v SemVer) Compare(other SemVer) int {
	if c := cmp.Compare(v.Major, other.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Minor, other.Minor); c != 0 {
		return c
	}
	return cmp.Compare(v.Patch, other.Patch)
}

// ParseSemVer parses a strict X.Y.Z semantic version string.
func ParseSemVer(raw string) (SemVer, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("invalid semantic version %q", raw)
	}
	var nums [3]int
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return SemVer{}, fmt.Errorf("invalid semantic version %q", raw)
		}
		n, err := strconv.ParseUint(part, 10, strconv.IntSize-1)
		if err != nil {
			return SemVer{}, fmt.Errorf("invalid semantic version %q", raw)
		}
		nums[i] = int(n)
	}
	return SemVer{Major: nums[0], Minor: nums[1], Patch: nums[2]}, nil
}

// ParseStableTag parses a strict vX.Y.Z release tag and returns the SemVer and stripped version string.
func ParseStableTag(tag string) (SemVer, string, error) {
	verStr, ok := strings.CutPrefix(tag, "v")
	if !ok {
		return SemVer{}, "", fmt.Errorf("invalid stable tag %q: missing v prefix", tag)
	}
	sv, err := ParseSemVer(verStr)
	if err != nil {
		return SemVer{}, "", fmt.Errorf("invalid stable tag %q: %w", tag, err)
	}
	return sv, verStr, nil
}

// IsValidSHA256 reports whether s is a 64-character lowercase hexadecimal SHA-256 digest.
func IsValidSHA256(s string) bool {
	return sha256RE.MatchString(s)
}

// IsValidRepo reports whether s is a valid GitHub owner/repo slug.
func IsValidRepo(s string) bool {
	if !repoRE.MatchString(s) {
		return false
	}
	_, slug, _ := strings.Cut(s, "/")
	return slug != "." && slug != ".."
}

// GitBlobSHA1 computes the canonical Git blob object SHA-1 digest for data.
func GitBlobSHA1(data []byte) string {
	h := sha1.New() //nolint:gosec // Git blob object IDs are defined by Git's SHA-1 object format.
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(data))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// LoadCatalog loads and validates catalog.json from rootFS.
func LoadCatalog(rootFS *os.Root) (Catalog, error) {
	data, err := readRegularFileBounded(rootFS, "catalog.json")
	if err != nil {
		return nil, fmt.Errorf("read catalog.json: %w", err)
	}
	return parseCatalogBytes(data)
}

func parseCatalogBytes(data []byte) (Catalog, error) {
	var cat Catalog
	if err := json.Unmarshal(data, &cat, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("decode catalog.json: %w", err)
	}
	if len(cat) == 0 {
		return nil, errors.New("catalog.json must declare at least one tool")
	}
	for tool, spec := range cat {
		if err := validateToolSpec(tool, spec); err != nil {
			return nil, fmt.Errorf("catalog.json %q: %w", tool, err)
		}
	}
	return cat, nil
}

// RenderManifest renders a canonical 4-space indented Scoop manifest with trailing newline.
func RenderManifest(tool string, spec ToolSpec, version, hashAMD64, hashARM64 string) ([]byte, error) {
	if err := validateToolSpec(tool, spec); err != nil {
		return nil, err
	}
	if _, err := ParseSemVer(version); err != nil {
		return nil, err
	}
	if !IsValidSHA256(hashAMD64) || !IsValidSHA256(hashARM64) {
		return nil, errors.New("archive hashes must be 64 lowercase hex characters")
	}
	if hashAMD64 == hashARM64 {
		return nil, errors.New("64bit and arm64 archive hashes must differ")
	}
	binName := tool + ".exe"
	m := Manifest{
		Schema:  SchemaURL,
		Version: version,
		Architecture: ArchMap{
			Bit64: ArchEntry{
				URL:  archiveURL(DefaultReleaseBaseURL, spec.Repo, tool, version, "amd64"),
				Bin:  []string{binName},
				Hash: hashAMD64,
			},
			Arm64: ArchEntry{
				URL:  archiveURL(DefaultReleaseBaseURL, spec.Repo, tool, version, "arm64"),
				Bin:  []string{binName},
				Hash: hashARM64,
			},
		},
		Homepage:    spec.Homepage,
		License:     spec.License,
		Description: spec.Description,
	}
	raw, err := json.Marshal(m, jsontext.WithIndent("    "))
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	raw = append(raw, '\n')
	return raw, nil
}

// ParseManifestStrict decodes a Scoop manifest rejecting unknown fields and duplicate keys.
func ParseManifestStrict(data []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m, json.RejectUnknownMembers(true)); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest: %w", err)
	}
	return m, nil
}

// ValidateManifestBytes validates manifest JSON strictly against catalog metadata and canonical formatting.
func ValidateManifestBytes(tool string, spec ToolSpec, data []byte) (Manifest, error) {
	m, err := ParseManifestStrict(data)
	if err != nil {
		return Manifest{}, err
	}
	if err := validateManifestStruct(tool, spec, m); err != nil {
		return Manifest{}, err
	}
	canonical, err := RenderManifest(tool, spec, m.Version, m.Architecture.Bit64.Hash, m.Architecture.Arm64.Hash)
	if err != nil {
		return Manifest{}, err
	}
	if !bytes.Equal(canonical, data) {
		return Manifest{}, fmt.Errorf("%s manifest formatting drifted from canonical 4-space JSON", tool)
	}
	return m, nil
}

func validateManifestStruct(tool string, spec ToolSpec, m Manifest) error {
	if m.Schema != SchemaURL {
		return fmt.Errorf("unexpected $schema %q", m.Schema)
	}
	if _, err := ParseSemVer(m.Version); err != nil {
		return err
	}
	if m.Homepage != spec.Homepage {
		return fmt.Errorf("homepage %q does not match catalog %q", m.Homepage, spec.Homepage)
	}
	if m.License != spec.License {
		return fmt.Errorf("license %q does not match catalog %q", m.License, spec.License)
	}
	if m.Description != spec.Description {
		return fmt.Errorf("description %q does not match catalog %q", m.Description, spec.Description)
	}
	if err := validateArchEntry(tool, spec.Repo, m.Version, "amd64", m.Architecture.Bit64); err != nil {
		return fmt.Errorf("64bit: %w", err)
	}
	if err := validateArchEntry(tool, spec.Repo, m.Version, "arm64", m.Architecture.Arm64); err != nil {
		return fmt.Errorf("arm64: %w", err)
	}
	if m.Architecture.Bit64.Hash == m.Architecture.Arm64.Hash {
		return errors.New("64bit and arm64 archive hashes must differ")
	}
	return nil
}

func validateArchEntry(tool, repo, version, arch string, entry ArchEntry) error {
	wantURL := archiveURL(DefaultReleaseBaseURL, repo, tool, version, arch)
	if entry.URL != wantURL {
		return fmt.Errorf("url %q does not match %q", entry.URL, wantURL)
	}
	wantBin := []string{tool + ".exe"}
	if !slices.Equal(entry.Bin, wantBin) {
		return fmt.Errorf("bin %v does not match %v", entry.Bin, wantBin)
	}
	if !IsValidSHA256(entry.Hash) {
		return fmt.Errorf("invalid sha256 hash %q", entry.Hash)
	}
	return nil
}

func validateToolSpec(tool string, spec ToolSpec) error {
	if !toolNameRE.MatchString(tool) {
		return fmt.Errorf("invalid tool name %q", tool)
	}
	if !IsValidRepo(spec.Repo) {
		return fmt.Errorf("invalid repo %q", spec.Repo)
	}
	u, err := url.Parse(spec.Homepage)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("homepage must be an https URL, got %q", spec.Homepage)
	}
	if strings.TrimSpace(spec.Description) == "" {
		return errors.New("description must not be empty")
	}
	if strings.TrimSpace(spec.License) == "" {
		return errors.New("license must not be empty")
	}
	return nil
}

func archiveURL(baseURL, repo, tool, version, arch string) string {
	base := strings.TrimRight(baseURL, "/")
	return fmt.Sprintf("%s/%s/releases/download/v%s/%s_%s_windows_%s.zip", base, repo, version, tool, version, arch)
}

func readRegularFileBounded(rootFS *os.Root, rel string) ([]byte, error) {
	info, err := rootFS.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", rel)
	}
	f, err := rootFS.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxMetadataBytes {
		return nil, fmt.Errorf("%s exceeds %d byte limit", rel, maxMetadataBytes)
	}
	return data, nil
}
