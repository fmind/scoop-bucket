package bucket

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// ValidateRepo validates catalog.json, all bucket/ manifests, update.yml tool options, and README.md.
func ValidateRepo(root string) error {
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("open repo root %q: %w", root, err)
	}
	defer func() { _ = rootFS.Close() }()

	cat, err := LoadCatalog(rootFS)
	if err != nil {
		return err
	}
	if err := validateBucketDir(rootFS, cat); err != nil {
		return err
	}
	if err := validateWorkflowOptions(rootFS, cat); err != nil {
		return err
	}
	return validateREADME(rootFS, cat)
}

func validateBucketDir(rootFS *os.Root, cat Catalog) error {
	info, err := rootFS.Lstat("bucket")
	if err != nil {
		return fmt.Errorf("stat bucket: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("bucket must be a regular directory")
	}
	dir, err := rootFS.Open("bucket")
	if err != nil {
		return fmt.Errorf("open bucket: %w", err)
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return fmt.Errorf("read bucket directory: %w", err)
	}

	gotFiles := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		rel := "bucket/" + name
		einfo, lerr := rootFS.Lstat(rel)
		if lerr != nil {
			return fmt.Errorf("stat %s: %w", rel, lerr)
		}
		if !einfo.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular non-symlink file", rel)
		}
		gotFiles = append(gotFiles, name)
	}
	slices.Sort(gotFiles)

	wantFiles := make([]string, 0, len(cat))
	for tool := range cat {
		wantFiles = append(wantFiles, tool+".json")
	}
	slices.Sort(wantFiles)

	if !slices.Equal(gotFiles, wantFiles) {
		return fmt.Errorf("bucket entries %v do not match catalog %v", gotFiles, wantFiles)
	}

	for _, tool := range slices.Sorted(maps.Keys(cat)) {
		rel := "bucket/" + tool + ".json"
		data, rerr := readRegularFileBounded(rootFS, rel)
		if rerr != nil {
			return fmt.Errorf("read %s: %w", rel, rerr)
		}
		if _, verr := ValidateManifestBytes(tool, cat[tool], data); verr != nil {
			return fmt.Errorf("%s: %w", rel, verr)
		}
	}
	return nil
}

func validateWorkflowOptions(rootFS *os.Root, cat Catalog) error {
	const wfPath = ".github/workflows/update.yml"
	data, err := readRegularFileBounded(rootFS, wfPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", wfPath, err)
	}
	opts, err := parseUpdateWorkflowToolOptions(string(data))
	if err != nil {
		return fmt.Errorf("%s: %w", wfPath, err)
	}
	want := slices.Sorted(maps.Keys(cat))
	if !slices.Equal(opts, want) {
		return fmt.Errorf("%s inputs.tool.options %v do not match catalog tools %v", wfPath, opts, want)
	}
	return nil
}

type readmeRow struct {
	tool        string
	repo        string
	description string
}

func validateREADME(rootFS *os.Root, cat Catalog) error {
	const readmePath = "README.md"
	data, err := readRegularFileBounded(rootFS, readmePath)
	if err != nil {
		return fmt.Errorf("read %s: %w", readmePath, err)
	}
	rows, err := parseAvailableToolsTable(string(data), "Manifest")
	if err != nil {
		return fmt.Errorf("%s: %w", readmePath, err)
	}
	tools := slices.Sorted(maps.Keys(cat))
	want := make([]readmeRow, 0, len(tools))
	for _, tool := range tools {
		spec := cat[tool]
		want = append(want, readmeRow{
			tool:        tool,
			repo:        spec.Repo,
			description: spec.Description,
		})
	}
	if !slices.Equal(rows, want) {
		return fmt.Errorf("%s Available tools table does not match catalog.json (got %d rows, want %d sorted catalog rows)", readmePath, len(rows), len(want))
	}
	return nil
}

func parseAvailableToolsTable(content, firstCol string) ([]readmeRow, error) {
	inSection := false
	headerSeen := false
	sepSeen := false
	var rows []readmeRow
	for raw := range strings.SplitSeq(content, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if !inSection {
			if line == "## Available tools" {
				inSection = true
			}
			continue
		}
		if strings.HasPrefix(line, "## ") {
			break
		}
		if !strings.HasPrefix(line, "|") {
			if sepSeen {
				break
			}
			continue
		}
		cells, ok := splitMarkdownTableRow(line)
		if !ok || len(cells) != 3 {
			return nil, fmt.Errorf("invalid Available tools table row %q", line)
		}
		if !headerSeen {
			if cells[0] != firstCol || cells[1] != "Repository" || cells[2] != "Description" {
				return nil, fmt.Errorf("unexpected Available tools table header %v", cells)
			}
			headerSeen = true
			continue
		}
		if !sepSeen {
			sepSeen = true
			continue
		}
		row, err := parseREADMEToolRow(cells)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	if !inSection || !sepSeen || len(rows) == 0 {
		return nil, errors.New("missing Available tools table")
	}
	return rows, nil
}

func splitMarkdownTableRow(line string) ([]string, bool) {
	if !strings.HasPrefix(line, "|") || !strings.HasSuffix(line, "|") || len(line) < 2 {
		return nil, false
	}
	parts := strings.Split(line[1:len(line)-1], "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts, true
}

func parseREADMEToolRow(cells []string) (readmeRow, error) {
	tool := strings.TrimPrefix(cells[0], "`")
	tool, ok := strings.CutSuffix(tool, "`")
	if !ok || tool == "" || !strings.HasPrefix(cells[0], "`") {
		return readmeRow{}, fmt.Errorf("expected backtick-wrapped tool name, got %q", cells[0])
	}
	repo, ok := parseGitHubRepoLink(cells[1])
	if !ok {
		return readmeRow{}, fmt.Errorf("expected GitHub repo link for %q, got %q", tool, cells[1])
	}
	return readmeRow{
		tool:        tool,
		repo:        repo,
		description: cells[2],
	}, nil
}

func parseGitHubRepoLink(cell string) (string, bool) {
	inner, ok := strings.CutPrefix(cell, "[")
	if !ok {
		return "", false
	}
	label, rest, ok := strings.Cut(inner, "](")
	if !ok {
		return "", false
	}
	linkURL, ok := strings.CutSuffix(rest, ")")
	if !ok || label == "" {
		return "", false
	}
	if linkURL != "https://github.com/"+label {
		return "", false
	}
	return label, true
}

type yamlFrame struct {
	key    string
	indent int
}

func parseUpdateWorkflowToolOptions(content string) ([]string, error) {
	var stack []yamlFrame
	optionsIndent := -1
	var opts []string

	for raw := range strings.SplitSeq(content, "\n") {
		indent, trimmed, skip := trimYAMLLine(raw)
		if skip {
			continue
		}
		if optionsIndent >= 0 {
			if indent < optionsIndent || (indent == optionsIndent && !strings.HasPrefix(trimmed, "-")) {
				break
			}
			item, ok := parseYAMLSequenceItem(trimmed)
			if !ok {
				return nil, fmt.Errorf("unexpected line in inputs.tool.options: %q", trimmed)
			}
			opts = append(opts, item)
			continue
		}
		stack = popYAMLFrames(stack, indent)
		key, val, ok := splitYAMLMappingLine(trimmed)
		if !ok || strings.HasPrefix(trimmed, "-") {
			continue
		}
		stack = append(stack, yamlFrame{key: key, indent: indent})
		if matchYAMLPath(stack, "on", "workflow_dispatch", "inputs", "tool", "options") {
			if val != "" {
				return parseYAMLFlowList(val)
			}
			optionsIndent = indent
		}
	}
	if len(opts) == 0 {
		return nil, errors.New("missing workflow_dispatch inputs.tool.options")
	}
	return opts, nil
}

func trimYAMLLine(raw string) (indent int, trimmed string, skip bool) {
	line := strings.TrimRight(raw, "\r")
	trimmed = strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return 0, "", true
	}
	return len(line) - len(strings.TrimLeft(line, " ")), trimmed, false
}

func popYAMLFrames(stack []yamlFrame, indent int) []yamlFrame {
	for len(stack) > 0 && indent <= stack[len(stack)-1].indent {
		stack = stack[:len(stack)-1]
	}
	return stack
}

func matchYAMLPath(stack []yamlFrame, want ...string) bool {
	if len(stack) != len(want) {
		return false
	}
	for i, k := range want {
		if stack[i].key != k {
			return false
		}
	}
	return true
}

func splitYAMLMappingLine(trimmed string) (key, val string, ok bool) {
	rawKey, rest, found := strings.Cut(trimmed, ":")
	if !found {
		return "", "", false
	}
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", "", false
	}
	key = unquoteYAMLScalar(strings.TrimSpace(rawKey))
	val = stripYAMLComment(strings.TrimSpace(rest))
	return key, val, key != ""
}

func parseYAMLSequenceItem(trimmed string) (string, bool) {
	if !strings.HasPrefix(trimmed, "-") {
		return "", false
	}
	rest := trimmed[1:]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	item := unquoteYAMLScalar(stripYAMLComment(strings.TrimSpace(rest)))
	return item, item != ""
}

func parseYAMLFlowList(val string) ([]string, error) {
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil, fmt.Errorf("expected YAML flow sequence for options, got %q", val)
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return nil, errors.New("empty workflow_dispatch inputs.tool.options")
	}
	var opts []string
	for part := range strings.SplitSeq(inner, ",") {
		item := unquoteYAMLScalar(strings.TrimSpace(part))
		if item == "" {
			return nil, fmt.Errorf("empty item in flow sequence %q", val)
		}
		opts = append(opts, item)
	}
	return opts, nil
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := range len(s) {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func unquoteYAMLScalar(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
