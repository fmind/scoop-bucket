package bucket

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxZipEntries           = 256
	maxZipUncompressedBytes = 512 << 20
)

var (
	errRedirectPolicy = errors.New("redirect policy violation")
	errBlockedIP      = errors.New("blocked non-public IP")

	blockedIPPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/32"),
		netip.MustParsePrefix("2001:2::/48"),
		netip.MustParsePrefix("2001:10::/28"),
		netip.MustParsePrefix("2001:20::/28"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fec0::/10"),
	}
)

// VerifyOptions configures Verify.
type VerifyOptions struct {
	Root           string
	Tool           string
	Tag            string
	Ref            string
	GitHubOutput   string
	ReleaseBaseURL string
	HTTPClient     *http.Client
	Runner         Runner
	Sleep          func(context.Context, time.Duration) error
	Stdout         io.Writer
}

// VerifyResult contains the verified release tag, version, and SHA-256 digests.
type VerifyResult struct {
	Skip      bool
	Tag       string
	Version   string
	HashAMD64 string
	HashARM64 string
}

// Verify resolves the latest published stable release, downloads Windows archives, verifies SLSA provenance and zip contents, and computes SHA-256 digests.
func Verify(ctx context.Context, opts VerifyOptions) (VerifyResult, error) {
	if opts.Ref != RequiredRef {
		return VerifyResult{}, fmt.Errorf("refusing to run verify outside %s (got %q)", RequiredRef, opts.Ref)
	}
	spec, err := loadToolFromRoot(opts.Root, opts.Tool)
	if err != nil {
		return VerifyResult{}, err
	}
	gh := newGHClient(opts.Runner)
	latest, err := gh.latestPublishedRelease(ctx, spec.Repo)
	if err != nil {
		return VerifyResult{}, err
	}
	tag, skip, err := resolveRequestedTag(opts.Tag, latest, opts.Stdout)
	if err != nil {
		return VerifyResult{}, err
	}
	if skip {
		res := VerifyResult{Skip: true}
		if werr := writeGitHubOutputs(opts.GitHubOutput, res); werr != nil {
			return VerifyResult{}, werr
		}
		return res, nil
	}
	_, version, err := ParseStableTag(tag)
	if err != nil {
		return VerifyResult{}, err
	}

	tmpDir, err := os.MkdirTemp("", "scoop-verify-*")
	if err != nil {
		return VerifyResult{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	tmpRoot, err := os.OpenRoot(tmpDir)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("open temp root: %w", err)
	}
	defer func() { _ = tmpRoot.Close() }()

	client := opts.HTTPClient
	if client == nil {
		client = newSecureHTTPClient()
		defer client.CloseIdleConnections()
	}
	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = sleepContext
	}
	baseURL := opts.ReleaseBaseURL
	if baseURL == "" {
		baseURL = DefaultReleaseBaseURL
	}

	hashes := make(map[string]string, 2)
	for _, arch := range []string{"amd64", "arm64"} {
		assetURL := archiveURL(baseURL, spec.Repo, opts.Tool, version, arch)
		archiveName := fmt.Sprintf("%s_%s_windows_%s.zip", opts.Tool, version, arch)
		archivePath := filepath.Join(tmpDir, archiveName)
		if derr := downloadWithRetries(ctx, client, sleepFn, assetURL, tmpRoot, archiveName); derr != nil {
			return VerifyResult{}, derr
		}
		digest, herr := sha256File(tmpRoot, archiveName)
		if herr != nil {
			return VerifyResult{}, herr
		}
		if aerr := gh.verifyAttestation(ctx, archivePath, archiveName, digest, spec.Repo, tag); aerr != nil {
			return VerifyResult{}, aerr
		}
		if zerr := verifyZipArchive(tmpRoot, archiveName, opts.Tool+".exe", arch); zerr != nil {
			return VerifyResult{}, zerr
		}
		hashes[arch] = digest
	}
	if hashes["amd64"] == hashes["arm64"] {
		return VerifyResult{}, errors.New("refusing identical hashes for amd64 and arm64 archives")
	}

	res := VerifyResult{
		Skip:      false,
		Tag:       tag,
		Version:   version,
		HashAMD64: hashes["amd64"],
		HashARM64: hashes["arm64"],
	}
	if werr := writeGitHubOutputs(opts.GitHubOutput, res); werr != nil {
		return VerifyResult{}, werr
	}
	return res, nil
}

func loadToolFromRoot(root, tool string) (ToolSpec, error) {
	if root == "" {
		root = "."
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return ToolSpec{}, fmt.Errorf("open repo root %q: %w", root, err)
	}
	defer func() { _ = rootFS.Close() }()
	cat, err := LoadCatalog(rootFS)
	if err != nil {
		return ToolSpec{}, err
	}
	spec, ok := cat[tool]
	if !ok {
		return ToolSpec{}, fmt.Errorf("unsupported tool %q", tool)
	}
	return spec, nil
}

func resolveRequestedTag(requested, latest string, stdout io.Writer) (tag string, skip bool, err error) {
	if requested == "" {
		return latest, false, nil
	}
	reqVer, _, perr := ParseStableTag(requested)
	if perr != nil {
		return "", false, perr
	}
	latestVer, _, lerr := ParseStableTag(latest)
	if lerr != nil {
		return "", false, lerr
	}
	cmpRes := reqVer.Compare(latestVer)
	if cmpRes < 0 {
		if stdout != nil {
			_, _ = fmt.Fprintf(stdout, "skipping non-latest tag %s (latest is %s)\n", requested, latest)
		}
		return "", true, nil
	}
	if cmpRes > 0 {
		return "", false, fmt.Errorf("requested tag %s is newer than latest published release %s", requested, latest)
	}
	return requested, false, nil
}

func newSecureHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           pinnedPublicDialContext(dialer),
		ForceAttemptHTTP2:     true,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Timeout:       120 * time.Second,
		Transport:     transport,
		CheckRedirect: checkGitHubRedirect,
	}
}

func checkGitHubRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("%w: too many redirects", errRedirectPolicy)
	}
	if err := validateGitHubAssetURL(req.URL); err != nil {
		return fmt.Errorf("%w: %w", errRedirectPolicy, err)
	}
	return nil
}

func validateGitHubAssetURL(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("refusing non-https redirect to %q", u.String())
	}
	if u.User != nil {
		return fmt.Errorf("refusing URL with userinfo %q", u.Host)
	}
	port := u.Port()
	if port != "" && port != "443" {
		return fmt.Errorf("refusing non-443 port %q", port)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com") {
		return fmt.Errorf("refusing redirect to unapproved host %q", host)
	}
	return nil
}

func pinnedPublicDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		var firstErr error
		for _, rawIP := range ips {
			if !isPublicIP(rawIP) {
				return nil, fmt.Errorf("%w: %s resolved to %s", errBlockedIP, host, rawIP)
			}
		}
		for _, rawIP := range ips {
			ip := rawIP.Unmap()
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			if firstErr == nil {
				firstErr = derr
			}
		}
		return nil, firstErr
	}
}

func isPublicIP(raw netip.Addr) bool {
	if !raw.IsValid() || raw.Zone() != "" {
		return false
	}
	ip := raw.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, pfx := range blockedIPPrefixes {
		if pfx.Contains(ip) {
			return false
		}
	}
	return true
}

func downloadWithRetries(ctx context.Context, client *http.Client, sleepFn func(context.Context, time.Duration) error, assetURL string, tmpRoot *os.Root, archiveName string) error {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		retryable, err := downloadOnce(ctx, client, assetURL, tmpRoot, archiveName)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable || attempt == 3 {
			return lastErr
		}
		if serr := sleepFn(ctx, time.Duration(attempt*2)*time.Second); serr != nil {
			return serr
		}
	}
	return lastErr
}

func downloadOnce(ctx context.Context, client *http.Client, assetURL string, tmpRoot *os.Root, archiveName string) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, http.NoBody)
	if err != nil {
		return false, fmt.Errorf("build request for %s: %w", assetURL, err)
	}
	if req.URL.Scheme != "https" {
		return false, fmt.Errorf("refusing non-https download URL %q", assetURL)
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectPolicy) || errors.Is(err, errBlockedIP) || ctx.Err() != nil {
			return false, fmt.Errorf("download %s: %w", assetURL, err)
		}
		return true, fmt.Errorf("download %s: %w", assetURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("download %s: HTTP %d", assetURL, resp.StatusCode)
	}
	out, err := tmpRoot.Create(archiveName)
	if err != nil {
		return false, fmt.Errorf("create %s: %w", archiveName, err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(resp.Body, maxArchiveBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return ctx.Err() == nil, fmt.Errorf("read %s: %w", assetURL, copyErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close %s: %w", archiveName, closeErr)
	}
	if n > maxArchiveBytes {
		return false, fmt.Errorf("archive %s exceeds %d byte limit", assetURL, maxArchiveBytes)
	}
	return false, nil
}

func verifyZipArchive(tmpRoot *os.Root, archiveName, requiredBin, arch string) error {
	f, err := tmpRoot.Open(archiveName)
	if err != nil {
		return fmt.Errorf("open zip %s: %w", archiveName, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat zip %s: %w", archiveName, err)
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return fmt.Errorf("parse zip %s: %w", archiveName, err)
	}
	if len(zr.File) > maxZipEntries {
		return fmt.Errorf("zip %s exceeds %d entry limit", archiveName, maxZipEntries)
	}

	seenFolded := make(map[string]struct{}, len(zr.File))
	var totalUncompressed uint64
	var binEntry *zip.File

	for _, entry := range zr.File {
		clean, err := validateZipMember(entry, archiveName)
		if err != nil {
			return err
		}
		folded := strings.ToLower(clean)
		if _, dup := seenFolded[folded]; dup {
			return fmt.Errorf("duplicate or case-colliding zip member %q in %s", entry.Name, archiveName)
		}
		seenFolded[folded] = struct{}{}

		if entry.UncompressedSize64 > maxZipUncompressedBytes-totalUncompressed {
			return fmt.Errorf("zip %s exceeds %d byte uncompressed limit", archiveName, maxZipUncompressedBytes)
		}
		totalUncompressed += entry.UncompressedSize64

		if entry.FileInfo().IsDir() {
			continue
		}
		if clean == requiredBin {
			binEntry = entry
		}
	}
	if binEntry == nil {
		return fmt.Errorf("missing %s in %s", requiredBin, archiveName)
	}
	if binEntry.UncompressedSize64 == 0 {
		return fmt.Errorf("empty binary %s in %s", requiredBin, archiveName)
	}
	return verifyPEMachine(tmpRoot, binEntry, archiveName, arch)
}

func validateZipMember(entry *zip.File, archiveName string) (string, error) {
	modeType := entry.Mode() & os.ModeType
	if modeType&os.ModeSymlink != 0 {
		return "", fmt.Errorf("disallowed symlink member %q in %s", entry.Name, archiveName)
	}
	if modeType != 0 && modeType != os.ModeDir {
		return "", fmt.Errorf("disallowed non-regular member %q in %s", entry.Name, archiveName)
	}
	if entry.Name == "" || strings.ContainsAny(entry.Name, "\\:") || strings.HasPrefix(entry.Name, "/") || hasControlByte(entry.Name) {
		return "", fmt.Errorf("disallowed zip path %q in %s", entry.Name, archiveName)
	}
	clean := path.Clean(entry.Name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || hasBadZipSegment(entry.Name) {
		return "", fmt.Errorf("disallowed traversal or Windows-ambiguous zip path %q in %s", entry.Name, archiveName)
	}
	return clean, nil
}

func verifyPEMachine(tmpRoot *os.Root, entry *zip.File, archiveName, arch string) error {
	var wantMachine uint16
	switch arch {
	case "amd64":
		wantMachine = pe.IMAGE_FILE_MACHINE_AMD64
	case "arm64":
		wantMachine = pe.IMAGE_FILE_MACHINE_ARM64
	default:
		return fmt.Errorf("unsupported target architecture %q", arch)
	}
	rc, err := entry.Open()
	if err != nil {
		return fmt.Errorf("open %s in %s: %w", entry.Name, archiveName, err)
	}
	defer func() { _ = rc.Close() }()

	const tmpBinName = ".inspect.exe"
	tmpBin, err := tmpRoot.Create(tmpBinName)
	if err != nil {
		return fmt.Errorf("create temp PE file: %w", err)
	}
	defer func() {
		_ = tmpBin.Close()
		_ = tmpRoot.Remove(tmpBinName)
	}()
	n, err := io.Copy(tmpBin, io.LimitReader(rc, maxZipUncompressedBytes+1))
	if err != nil {
		return fmt.Errorf("extract %s from %s: %w", entry.Name, archiveName, err)
	}
	if n > maxZipUncompressedBytes {
		return fmt.Errorf("binary %s in %s exceeds %d byte limit", entry.Name, archiveName, maxZipUncompressedBytes)
	}
	peFile, err := pe.NewFile(tmpBin)
	if err != nil {
		return fmt.Errorf("invalid PE binary %s in %s: %w", entry.Name, archiveName, err)
	}
	defer func() { _ = peFile.Close() }()
	if peFile.Machine != wantMachine {
		return fmt.Errorf("PE machine 0x%x for %s in %s does not match %s (want 0x%x)", peFile.Machine, entry.Name, archiveName, arch, wantMachine)
	}
	if peFile.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 || peFile.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return fmt.Errorf("PE binary %s in %s is not a standalone executable (characteristics 0x%x)", entry.Name, archiveName, peFile.Characteristics)
	}
	if _, ok := peFile.OptionalHeader.(*pe.OptionalHeader64); !ok {
		return fmt.Errorf("PE binary %s in %s is not PE32+ (64-bit)", entry.Name, archiveName)
	}
	return nil
}

func hasControlByte(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasBadZipSegment(name string) bool {
	for part := range strings.SplitSeq(name, "/") {
		if part == "" {
			continue
		}
		if part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return true
		}
	}
	return false
}

func sha256File(tmpRoot *os.Root, archiveName string) (string, error) {
	f, err := tmpRoot.Open(archiveName)
	if err != nil {
		return "", fmt.Errorf("open %s for hashing: %w", archiveName, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", archiveName, err)
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if !IsValidSHA256(digest) {
		return "", fmt.Errorf("unexpected digest %q for %s", digest, archiveName)
	}
	return digest, nil
}

func writeGitHubOutputs(outputPath string, res VerifyResult) error {
	if outputPath == "" {
		return nil
	}
	outRoot, err := os.OpenRoot(filepath.Dir(outputPath))
	if err != nil {
		return fmt.Errorf("open github output dir for %q: %w", outputPath, err)
	}
	defer func() { _ = outRoot.Close() }()
	f, err := outRoot.OpenFile(filepath.Base(outputPath), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open github output %q: %w", outputPath, err)
	}
	var writeErr error
	if res.Skip {
		_, writeErr = fmt.Fprintln(f, "skip=true")
	} else {
		_, writeErr = fmt.Fprintf(
			f,
			"skip=false\ntag=%s\nversion=%s\nhash_amd64=%s\nhash_arm64=%s\n",
			res.Tag, res.Version, res.HashAMD64, res.HashARM64,
		)
	}
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write github output %q: %w", outputPath, writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close github output %q: %w", outputPath, closeErr)
	}
	return nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
