package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/encoding/charmap"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform"
)

// The harness pins its default dynamic language and per-case timeout.
const (
	// Default language for dependency matching, evaluation and reports.
	suiteDefaultLanguage = "en"
	suiteGermanLanguage  = "de"
	suiteFrenchLanguage  = "fr"
	suiteItalianLanguage = "it"
	suiteCanadianFrench  = "fr-CA"
	// Per-case wall-clock default, also emitted by the preparation launcher.
	suiteDefaultTimeout        = 20 * time.Second
	suiteLanguageInputBytes    = 32 << 20
	suiteLanguageResourceBytes = 64 << 20
	suiteLanguageProgramBytes  = 1 << 20
	suiteLanguageOutputBytes   = 64 << 20
	suiteLanguageNodes         = 2_000_000
	suiteStressResourceBytes   = 256 << 20
	suiteStressResources       = 16_384
	suiteStressOutputBytes     = 256 << 20
	suiteStressNodes           = 5_000_000
	suiteStressOperations      = 200_000_000
	suiteStressDepth           = 512
	suiteStressTimeout         = 30 * time.Second
	// Schema-aware self-checks validate the entire publisher catalog and its
	// referenced test sets in one case.
	suiteSchemaOperations      = 138_650_000
	suiteSchemaResources       = 6_842
	suiteSchemaNodes           = 1_243_100
	suiteSchemaBytes           = 64 << 20
	suiteSchemaXML11Operations = 145_000_000
	suiteSchemaXML11Timeout    = 150 * time.Second
	suiteSchemaTimeout         = 45 * time.Second
)

const suiteXSLTNamespace = "http://www.w3.org/2012/10/xslt-test-catalog"

const (
	suitePackageHighest = "highest"
	suitePackageLowest  = "lowest"
)

// Outcome spellings distinguish harness failures and resource exhaustion from
// normative error expectations; unsupported assertions cannot pass as errors.
const (
	suiteVersion10          = "1.0"
	suiteVersion11          = "1.1"
	suiteHarnessFailure     = "harness"
	suiteResourceLimit      = "resource-limit"
	suiteSecondary          = "secondary"
	suiteQT3                = "qt3"
	suiteXSLT               = "xslt30"
	suiteVersion20          = "2.0"
	suiteVersion30          = "3.0"
	suiteVersion31          = "3.1"
	suiteResultVariable     = "result"
	suiteTrue               = "true"
	suiteDirectoryFlag      = "-dir"
	suitePassed             = "passed"
	suiteFailed             = "failed"
	suiteSkipped            = "skipped"
	suiteTestSetTag         = "test-set"
	suiteNotApplicable      = "not-applicable"
	suiteMaxFileBytes       = 16 << 20
	suiteLanguage           = "language"
	suiteStress             = "stress"
	suiteFile               = "file"
	suiteRoleAttribute      = "role"
	suiteURIAttribute       = "uri"
	suiteNamespace          = "namespace"
	suitePackageTag         = "package"
	suiteSourceTag          = "source"
	suiteStylesheetTag      = "stylesheet"
	suiteSkipValidation     = "skip"
	suiteXPath10Feature     = "xpath-1.0-compatibility"
	suiteResourceTag        = "resource"
	suiteOutput             = "output"
	suiteParam              = "param"
	suiteYes                = "yes"
	suiteVersion            = "version"
	suiteDefaultCurrentTime = "2026-01-01T00:00:00Z"
)

type suitePin struct {
	Repository       string `json:"repository"`
	Revision         string `json:"revision"`
	Catalog          string `json:"catalog"`
	Namespace        string `json:"namespace"`
	License          string `json:"license"`
	LicenseReference string `json:"license_reference"`
	Use              string `json:"use"`
}

type suiteOptions struct {
	catalogRevision          string
	expectations             suiteExpectations
	currentTime              time.Time
	applicabilityCorrections suiteApplicabilityCorrections
	setMatch                 *regexp.Regexp
	caseMatch                *regexp.Regexp
	resourceSnapshots        map[string]suiteResourceSnapshot
	kind                     string
	directory                string
	version                  string
	report                   string
	limitsProfile            string
	language                 string
	packageVersionResolution string
	xsdVersion               string
	xmlVersion               string
	limit                    int
	timeout                  time.Duration
	schemaAware              bool
	streamingSourceDocuments bool
	streamingDiagnostics     bool
	streamingFallback        bool
	xpath10Compatibility     bool
	xsltAssertions           bool
	correctedExpectations    bool
}

type suiteOutcome struct {
	Streaming                 *suiteStreamingDiagnostic `json:"streaming_diagnostic,omitempty"`
	Set                       string                    `json:"set"`
	Name                      string                    `json:"name"`
	File                      string                    `json:"file"`
	Status                    string                    `json:"status"`
	Kind                      string                    `json:"kind,omitempty"`
	Reason                    string                    `json:"reason,omitempty"`
	ErrorCode                 string                    `json:"error_code,omitempty"`
	TargetExpressionErrorCode string                    `json:"target_expression_error_code,omitempty"`
	FailureCause              string                    `json:"failure_cause,omitempty"`
	FailureSignature          string                    `json:"failure_signature,omitempty"`
	ExecutionVersion          string                    `json:"execution_version,omitempty"`
	ExpectedErrorCode         string                    `json:"expected_error_code,omitempty"`
	ApplicabilityIssues       []suiteApplicabilityIssue `json:"applicability_issues,omitempty"`
	TimedOut                  bool                      `json:"timed_out,omitempty"`
	WrongError                bool                      `json:"wrong_error,omitempty"`
	CorrectedExpectation      bool                      `json:"corrected_expectation,omitempty"`
	CorrectedSource           bool                      `json:"corrected_source,omitempty"`
	CorrectedApplicability    bool                      `json:"corrected_applicability,omitempty"`
	StreamedSourceDocument    bool                      `json:"streamed_source_document,omitempty"`
	StreamedPrincipal         bool                      `json:"streamed_principal_source,omitempty"`
}

func (options suiteOptions) languageName() string {
	if options.language == "" {
		return suiteDefaultLanguage
	}

	return options.language
}

func (options suiteOptions) packageResolution() string {
	if options.packageVersionResolution == suitePackageLowest {
		return suitePackageLowest
	}

	return suitePackageHighest
}

type suiteReport struct {
	Suite                 string         `json:"suite"`
	Pin                   suitePin       `json:"pin"`
	Language              string         `json:"language"`
	Go                    string         `json:"go"`
	Platform              string         `json:"platform"`
	LibraryRevision       string         `json:"library_revision"`
	LibraryModified       bool           `json:"library_modified"`
	SourceSHA256          string         `json:"source_sha256"`
	ExecutableSHA256      string         `json:"executable_sha256"`
	Settings              map[string]any `json:"settings"`
	Totals                map[string]int `json:"totals"`
	StreamingDispositions map[string]int `json:"streaming_dispositions,omitempty"`
	Cases                 []suiteOutcome `json:"cases"`
}

// The catalog decoder never resolves external entities or executes catalog code.
type suiteNode struct {
	XMLName    xml.Name
	Attributes []xml.Attr   `xml:",any,attr"`
	Text       string       `xml:",chardata"`
	Children   []*suiteNode `xml:",any"`
	namespaces map[string]string
	baseURI    string
}

func (n *suiteNode) attr(name string) string {
	if n != nil {
		for _, attribute := range n.Attributes {
			if attribute.Name.Space == "" && attribute.Name.Local == name {
				return attribute.Value
			}
		}
	}

	return ""
}

func (n *suiteNode) child(name string) *suiteNode {
	if n != nil {
		for _, child := range n.Children {
			if child.XMLName.Local == name {
				return child
			}
		}
	}

	return nil
}

func (n *suiteNode) children(name string) []*suiteNode {
	var result []*suiteNode

	if n != nil {
		for _, child := range n.Children {
			if child.XMLName.Local == name {
				result = append(result, child)
			}
		}
	}

	return result
}

func runSuites(ctx context.Context, root string, args []string, out, stderr io.Writer) error {
	options, err := parseSuiteOptions(args, stderr)
	if err != nil {
		return err
	}

	raw, err := os.ReadFile(filepath.Join(root, "build", "w3c-suites.json")) // #nosec G304 -- Fixed repository-relative configuration, not a catalog-derived path.
	if err != nil {
		return err
	}

	var pins map[string]suitePin
	if err := json.Unmarshal(raw, &pins); err != nil {
		return err
	}

	pin, ok := pins[options.kind]
	if !ok {
		return errors.New("suite must be qt3 or xslt30")
	}

	if err := verifySuiteCheckout(ctx, options.directory, pin); err != nil {
		return err
	}

	revision, err := suiteGit(ctx, root, "rev-parse", "HEAD")
	if err != nil {
		return err
	}

	sourceDigest, err := suiteSourceDigest(ctx, root)
	if err != nil {
		return err
	}

	options.applicabilityCorrections, err = loadSuiteApplicabilityCorrections(root, options.kind, pin)
	if err != nil {
		return err
	}

	if options.correctedExpectations {
		options.expectations, err = loadSuiteExpectations(root, options, pin)
		if err != nil {
			return err
		}
	}

	report, err := executeSuite(ctx, options, pin)
	if err != nil {
		return err
	}

	report.LibraryRevision = strings.TrimSpace(revision)

	report.SourceSHA256, err = suiteSourceDigest(ctx, root)
	if err != nil {
		return err
	}

	if report.SourceSHA256 != sourceDigest {
		return errors.New("library sources changed during the suite run; rerun with stable sources")
	}

	if err := verifySuiteCheckout(ctx, options.directory, pin); err != nil {
		return err
	}

	status, err := suiteGit(ctx, root, "status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		return err
	}

	report.LibraryModified = strings.TrimSpace(status) != ""

	report.ExecutableSHA256, err = suiteExecutableDigest()
	if err != nil {
		return err
	}

	if err := writeSuiteReport(options.report, out, report); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(stderr, "%s %s: passed=%d failed=%d skipped=%d not-applicable=%d\n", options.kind, options.version, report.Totals[suitePassed], report.Totals[suiteFailed], report.Totals[suiteSkipped], report.Totals[suiteNotApplicable]); err != nil {
		return err
	}

	if options.streamingDiagnostics {
		if _, err := fmt.Fprintf(stderr, "streaming diagnostics: unavailable=%d\n", report.Totals[suiteStreamingUnavailable]); err != nil {
			return err
		}
	}

	if report.Totals[suiteFailed] > 0 {
		return fmt.Errorf("%d applicable cases failed; see implementation/assertion/harness reasons in the report", report.Totals[suiteFailed])
	}

	if report.Totals[suitePassed] == 0 && report.Totals[suiteStreamingUnavailable] == 0 {
		return errors.New("no selected applicable case passed")
	}

	return nil
}

func suiteSourceDigest(ctx context.Context, root string) (string, error) {
	listing, err := suiteGit(ctx, root, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--deduplicate", "--",
		"*.go", "go.mod", "go.sum", ":(glob)**/testdata/**",
		"build/w3c-suites.json", suiteExpectationsPath, suiteApplicabilityCorrectionsPath, "build/interop-inputs.txt", "build/interop-transform-inputs.txt")
	if err != nil {
		return "", err
	}

	paths := strings.Split(strings.TrimSuffix(listing, "\x00"), "\x00")
	sort.Strings(paths)

	digest := sha256.New()

	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		if path == "" {
			continue
		}

		raw, _, err := readSuiteFile(root, root, path)
		if err != nil {
			// The index includes files deleted only from the worktree. Do
			// not ignore an existing symlink whose target cannot be read.
			if errors.Is(err, os.ErrNotExist) {
				if _, statErr := os.Lstat(filepath.Join(root, filepath.FromSlash(path))); errors.Is(statErr, os.ErrNotExist) {
					continue
				}
			}

			return "", err
		}

		_, _ = digest.Write([]byte(path + "\x00" + strconv.Itoa(len(raw)) + "\x00"))
		_, _ = digest.Write(raw)
	}

	return hex.EncodeToString(digest.Sum(nil)), nil
}

func suiteLimits(options suiteOptions) transform.Limits {
	limits := transform.DefaultLimits()
	if options.limitsProfile == suiteLanguage || options.limitsProfile == suiteStress {
		limits.MaxInputBytes, limits.MaxResourceBytes = suiteLanguageInputBytes, suiteLanguageResourceBytes
		limits.MaxProgramBytes, limits.MaxOutputBytes = suiteLanguageProgramBytes, suiteLanguageOutputBytes
		limits.MaxNodes = suiteLanguageNodes
	}

	if options.limitsProfile == suiteStress {
		limits.MaxResourceBytes, limits.MaxResources = suiteStressResourceBytes, suiteStressResources
		limits.MaxOutputBytes, limits.MaxNodes = suiteStressOutputBytes, suiteStressNodes
		limits.MaxOperations, limits.MaxDepth = suiteStressOperations, suiteStressDepth
		limits.Timeout = suiteStressTimeout
	}

	if options.kind == suiteXSLT && options.schemaAware {
		limits.MaxOperations = max(limits.MaxOperations, suiteSchemaOperations)
		if options.xmlVersion == suiteVersion11 {
			// catalog-005 validates every eligible stylesheet in one invocation.
			limits.MaxOperations = max(limits.MaxOperations, suiteSchemaXML11Operations)
		}

		limits.MaxResources = max(limits.MaxResources, suiteSchemaResources)
		limits.MaxNodes = max(limits.MaxNodes, suiteSchemaNodes)
		limits.MaxOutputBytes = max(limits.MaxOutputBytes, suiteSchemaBytes)
		limits.Timeout = max(limits.Timeout, options.timeout)
	}

	return limits
}

func suiteExecutableDigest() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}

	file, err := os.Open(path) // #nosec G304 -- The running executable's path comes from the runtime, not suite metadata.
	if err != nil {
		return "", err
	}

	digest := sha256.New()

	_, readErr := io.Copy(digest, file)
	if err := errors.Join(readErr, file.Close()); err != nil {
		return "", err
	}

	return hex.EncodeToString(digest.Sum(nil)), nil
}

func parseSuiteOptions(args []string, stderr io.Writer) (suiteOptions, error) {
	var options suiteOptions

	flags := flag.NewFlagSet("suites", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.kind, "suite", suiteQT3, "qt3 or xslt30")
	flags.StringVar(&options.directory, "dir", "", "unmodified checkout at the pinned revision")
	flags.StringVar(&options.version, suiteVersion, suiteVersion31, "XPath 2.0/3.0/3.1 or XSLT 1.0/2.0/3.0")
	flags.StringVar(&options.report, "report", "", "JSON report file; empty writes stdout")
	snapshotManifest := flags.String("resource-snapshots", "", "optional local manifest for declared remote resource snapshots")
	flags.StringVar(&options.limitsProfile, "limits", "default", "default, language, or stress; explicit finite development budgets")
	flags.StringVar(&options.language, "language", suiteDefaultLanguage, "catalog locale: en, de, fr, it, or fr-CA")
	flags.StringVar(&options.packageVersionResolution, "package-version-resolution", suitePackageHighest, "matching XSLT package version to select: highest or lowest")
	flags.StringVar(&options.xsdVersion, "xsd-version", suiteVersion10, "XML Schema edition for datatypes, regexes, and optional schema-aware processing: 1.0 or 1.1")
	flags.StringVar(&options.xmlVersion, suiteXMLVersionAttribute, suiteVersion10, "language input profile: 1.0 or 1.1")
	flags.BoolVar(&options.schemaAware, "schema-aware", false, "enable validation and typed processing with catalog-declared schemas")
	flags.BoolVar(&options.streamingDiagnostics, "streaming-diagnostics", false, "diagnose cases excluded by the XSLT 3.0 streaming profile")
	flags.BoolVar(&options.streamingSourceDocuments, "streaming-source-documents", false, "probe actual bounded execution for XSLT 3.0 source-document cases")
	flags.BoolVar(&options.xsltAssertions, "assertions", false, "enable XSLT assertion checking in direct and nested transforms")
	flags.BoolVar(&options.xpath10Compatibility, "xpath10-compatibility", false, "enable the XPath 1.0 compatibility property for modern QT3 expressions")
	flags.BoolVar(&options.correctedExpectations, "corrected-expectations", false, "apply the reviewed, revision-bound W3C catalog expectation corrections")
	setPattern := flags.String("sets", ".*", "test-set name pattern")
	casePattern := flags.String("match", ".*", "test-case name pattern")
	flags.IntVar(&options.limit, "limit", 0, "selected-case limit; remaining cases are explicitly skipped")
	flags.DurationVar(&options.timeout, "timeout", suiteDefaultTimeout, "per-case wall-clock budget")
	currentTime := flags.String("current-time", suiteDefaultCurrentTime, "fixed RFC3339 dynamic-context time shared by cases and assertions")

	if err := flags.Parse(args); err != nil {
		return options, err
	}

	if options.kind == suiteXSLT && options.schemaAware {
		explicit := false

		flags.Visit(func(setting *flag.Flag) {
			explicit = explicit || setting.Name == "timeout"
		})

		if !explicit {
			options.timeout = suiteSchemaTimeout
			if options.xmlVersion == suiteVersion11 {
				options.timeout = suiteSchemaXML11Timeout
			}
		}
	}

	if flags.NArg() != 0 || options.directory == "" || options.limit < 0 || options.timeout <= 0 {
		return options, errors.New("a suite directory, positive timeout and nonnegative limit are required; no positional arguments")
	}

	if options.streamingDiagnostics && (options.kind != suiteXSLT || options.version != suiteVersion30 || options.streamingSourceDocuments) {
		return options, errors.New("-streaming-diagnostics requires XSLT 3.0 and cannot be combined with -streaming-source-documents")
	}

	if err := validateSuiteProfile(options); err != nil {
		return options, err
	}

	var err error

	options.currentTime, err = time.Parse(time.RFC3339Nano, *currentTime)
	if err != nil {
		return options, fmt.Errorf("current-time must be RFC3339: %w", err)
	}

	options.currentTime = options.currentTime.UTC()

	if options.setMatch, err = regexp.Compile(*setPattern); err != nil {
		return options, err
	}

	if options.caseMatch, err = regexp.Compile(*casePattern); err != nil {
		return options, err
	}

	options.directory, err = filepath.EvalSymlinks(options.directory)
	if err != nil {
		return options, err
	}

	options.directory, err = filepath.Abs(options.directory)
	if err != nil {
		return options, err
	}

	if *snapshotManifest != "" {
		options.resourceSnapshots, err = loadSuiteResourceSnapshots(*snapshotManifest)
	}

	return options, err
}

func validateSuiteProfile(options suiteOptions) error {
	validVersion := options.version == suiteVersion20 || options.version == suiteVersion30 ||
		options.version == suiteVersion31 && options.kind == suiteQT3 || options.version == suiteVersion10 && options.kind == suiteXSLT
	if !validVersion {
		return errors.New("select XPath 2.0/3.0/3.1 or XSLT 1.0/2.0/3.0")
	}

	if options.streamingSourceDocuments && (options.kind != suiteXSLT || options.version != suiteVersion30) {
		return errors.New("-streaming-source-documents requires XSLT 3.0")
	}

	if options.limitsProfile != "default" && options.limitsProfile != suiteLanguage && options.limitsProfile != suiteStress {
		return errors.New("limits must be default, language, or stress")
	}

	switch options.language {
	case suiteDefaultLanguage, suiteGermanLanguage, suiteFrenchLanguage, suiteItalianLanguage, suiteCanadianFrench:
	default:
		return errors.New("language must be en, de, fr, it, or fr-CA")
	}

	if options.packageVersionResolution != suitePackageHighest && options.packageVersionResolution != suitePackageLowest {
		return errors.New("package-version-resolution must be highest or lowest")
	}

	if options.kind != suiteXSLT && options.packageVersionResolution == suitePackageLowest {
		return errors.New("lowest package-version-resolution applies only to XSLT")
	}

	if options.xsdVersion != suiteVersion10 && options.xsdVersion != suiteVersion11 {
		return errors.New("xsd-version must be 1.0 or 1.1")
	}

	if options.xmlVersion != suiteVersion10 && options.xmlVersion != suiteVersion11 {
		return errors.New("xml-version must be 1.0 or 1.1")
	}

	if options.kind != suiteQT3 && options.xpath10Compatibility {
		return errors.New("xpath10-compatibility applies only to QT3; XSLT uses stylesheet-local version modes")
	}

	if options.correctedExpectations && (!validSuiteExpectationVersion(options.kind, options.version) ||
		options.xpath10Compatibility) {
		return errors.New("corrected expectations require QT3 3.1 or XSLT 3.0 with XPath 1.0 compatibility disabled")
	}

	return nil
}

func suiteGit(ctx context.Context, directory string, args ...string) (string, error) {
	arguments := append([]string{"-C", directory}, args...)
	command := exec.CommandContext(ctx, "git", arguments...) // #nosec G204,G702 -- Callers supply fixed read-only Git subcommands; directory is a separate argv value, never shell text.

	data, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("suite Git metadata: %w", err)
	}

	return string(data), nil
}

func verifySuiteCheckout(ctx context.Context, directory string, pin suitePin) error {
	revision, err := suiteGit(ctx, directory, "rev-parse", "HEAD")
	if err != nil {
		return err
	}

	if strings.TrimSpace(revision) != pin.Revision {
		return fmt.Errorf("suite revision %s differs from pinned %s", strings.TrimSpace(revision), pin.Revision)
	}

	status, err := suiteGit(ctx, directory, "status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		return err
	}

	if strings.TrimSpace(status) != "" {
		return errors.New("suite checkout is modified; run against unmodified pinned test material")
	}

	return nil
}

func readSuiteFile(root, base, name string) ([]byte, string, error) {
	return readSuiteFileLimit(root, base, name, suiteMaxFileBytes)
}

func readSuiteReferencedFile(root, base string, node *suiteNode) ([]byte, string, error) {
	reference, err := url.Parse(node.attr(suiteFile))
	if err != nil || reference.IsAbs() || reference.Host != "" || reference.User != nil || reference.RawQuery != "" || reference.ForceQuery || reference.Fragment != "" {
		return nil, "", suiteHarness("invalid local file reference %q", node.attr(suiteFile))
	}

	path, err := suiteLocalReferencePath(root, base, node, reference)
	if err != nil {
		return nil, "", err
	}

	relative, err := filepath.Rel(root, path)
	if err != nil {
		return nil, "", err
	}

	return readSuiteFile(root, root, relative)
}

// @file is a URI reference. Its catalog XML base controls the retrieval path;
// a separately declared @uri still controls the language's resource identity.
func suiteLocalReferencePath(root, base string, node *suiteNode, reference *url.URL) (string, error) {
	location := node.baseURI
	if location == "" {
		location = suiteFileURI(base) + "/"
	}

	baseURI, err := url.Parse(location)
	if err != nil {
		return "", err
	}

	resolved := tree.ResolveURIReference(baseURI, reference)
	if resolved.Scheme != suiteFile || resolved.Host != "" || resolved.User != nil || resolved.RawQuery != "" || resolved.ForceQuery {
		return "", suiteHarness("file reference requires a local catalog base URI")
	}

	relative, err := filepath.Rel(root, suiteFileURIPath(resolved.Path))
	if err != nil {
		return "", err
	}

	return localPath(root, root, relative)
}

func readSuiteFileLimit(root, base, name string, maximum int) ([]byte, string, error) {
	path, err := localPath(root, base, filepath.FromSlash(name))
	if err != nil {
		return nil, "", err
	}

	file, err := os.Open(path) // #nosec G304 -- localPath resolves symlinks and confines the explicit file to the suite checkout.
	if err != nil {
		return nil, "", err
	}

	data, err := readBoundedSuiteFile(file, maximum)
	if err != nil {
		return nil, "", err
	}

	return data, path, nil
}

func readBoundedSuiteFile(file *os.File, maximum int) ([]byte, error) {
	data, readErr := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err := errors.Join(readErr, file.Close()); err != nil {
		return nil, err
	}

	if len(data) > maximum {
		return nil, fmt.Errorf("%w: suite file exceeds the %d-byte harness input limit", transform.ErrLimit, maximum)
	}

	return data, nil
}

func readSuiteNode(root, base, name string) (*suiteNode, string, error) {
	data, path, err := readSuiteFile(root, base, name)
	if err != nil {
		return nil, "", err
	}

	return decodeSuiteNode(data, path)
}

func readSuiteReferencedNode(root, base string, node *suiteNode) (*suiteNode, string, error) {
	data, path, err := readSuiteReferencedFile(root, base, node)
	if err != nil {
		return nil, "", err
	}

	return decodeSuiteNode(data, path)
}

func decodeSuiteNode(data []byte, path string) (*suiteNode, string, error) {
	var node suiteNode

	decoder := xml.NewDecoder(bytes.NewReader(data)) // #nosec G709 -- Bounded local catalog; encoding/xml does not resolve external entities or execute type constructors.

	decoder.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(charset, "iso-8859-1") {
			return charmap.ISO8859_1.NewDecoder().Reader(input), nil
		}

		if !strings.EqualFold(charset, "us-ascii") && !strings.EqualFold(charset, "ascii") {
			return nil, fmt.Errorf("unsupported suite catalog encoding %q", charset)
		}

		for _, value := range data {
			if value > 0x7f {
				return nil, errors.New("non-ASCII byte in an ASCII catalog")
			}
		}

		return input, nil
	}
	if err := decoder.Decode(&node); err != nil {
		return nil, "", fmt.Errorf("suite catalog XML: %w", err)
	}

	// Decode stops at the first element. Consume the rest so an extra root,
	// truncated markup or trailing text cannot disappear from the catalog.
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, "", fmt.Errorf("suite catalog XML: %w", err)
		}

		switch token := token.(type) {
		case xml.Comment:
			continue
		case xml.ProcInst:
			if !strings.EqualFold(token.Target, "xml") {
				continue
			}
		case xml.CharData:
			if len(bytes.Trim(token, " \t\r\n")) == 0 {
				continue
			}
		}

		return nil, "", errors.New("suite catalog XML has unexpected content after the root element")
	}

	if err := bindSuiteStaticContext(&node, nil, suiteFileURI(path)); err != nil {
		return nil, "", err
	}

	return &node, path, nil
}

func bindSuiteStaticContext(node *suiteNode, inherited map[string]string, baseURI string) error {
	node.baseURI = baseURI
	for _, attribute := range node.Attributes {
		if attribute.Name.Space == lexicon.NamespaceXML && attribute.Name.Local == "base" {
			base, err := url.Parse(baseURI)
			if err != nil {
				return err
			}

			ref, err := url.Parse(attribute.Value)
			if err != nil {
				return err
			}

			node.baseURI = tree.ResolveURIReference(base, ref).String()
		}
	}

	node.namespaces = inherited
	for _, attribute := range node.Attributes {
		if attribute.Name.Space == lexicon.PrefixXMLNS {
			node.namespaces = make(map[string]string, len(inherited)+1)
			maps.Copy(node.namespaces, inherited)
			suiteNamespaceDeclarations(node, node.namespaces)

			break
		}
	}

	for _, child := range node.Children {
		if err := bindSuiteStaticContext(child, node.namespaces, node.baseURI); err != nil {
			return err
		}
	}

	return nil
}

func writeSuiteReport(path string, out io.Writer, report *suiteReport) error {
	write := func(dst io.Writer) error {
		metadata := struct {
			Suite                 string         `json:"suite"`
			Pin                   suitePin       `json:"pin"`
			Language              string         `json:"language"`
			Go                    string         `json:"go"`
			Platform              string         `json:"platform"`
			LibraryRevision       string         `json:"library_revision"`
			LibraryModified       bool           `json:"library_modified"`
			SourceSHA256          string         `json:"source_sha256"`
			ExecutableSHA256      string         `json:"executable_sha256"`
			Settings              map[string]any `json:"settings"`
			Totals                map[string]int `json:"totals"`
			StreamingDispositions map[string]int `json:"streaming_dispositions,omitempty"`
		}{report.Suite, report.Pin, report.Language, report.Go, report.Platform, report.LibraryRevision, report.LibraryModified, report.SourceSHA256, report.ExecutableSHA256, report.Settings, report.Totals, report.StreamingDispositions}
		encoder := json.NewEncoder(checkedJSONWriter{dst})

		return writeJSONListObject(dst, metadata, "cases", report.Cases, func(_ io.Writer, item *suiteOutcome) error { return encoder.Encode(item) })
	}
	if path != "" {
		return writeJSONFile(path, len(report.Cases) > reportStreamingThreshold, write)
	}

	return write(out)
}

type suiteCase struct {
	set                  string
	file                 string
	base                 string
	setNode              *suiteNode
	node                 *suiteNode
	environments         map[string]suiteEnvironmentRef
	ignoredSetDependency *suiteNode
}

type suiteEnvironmentRef struct {
	node *suiteNode
	base string
}

func executeSuite(ctx context.Context, options suiteOptions, pin suitePin) (*suiteReport, error) {
	options.catalogRevision = pin.Revision

	catalog, _, err := readSuiteNode(options.directory, options.directory, pin.Catalog)
	if err != nil {
		return nil, err
	}

	if catalog.XMLName.Space != pin.Namespace || catalog.XMLName.Local != "catalog" {
		return nil, errors.New("unexpected suite catalog namespace or root")
	}

	report := &suiteReport{
		Suite:    options.kind,
		Pin:      pin,
		Language: options.version,
		Go:       runtime.Version(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Totals:   map[string]int{suitePassed: 0, suiteFailed: 0, suiteSkipped: 0, suiteNotApplicable: 0},
		Settings: map[string]any{
			"limits":                      suiteLimits(options),
			"limits_profile":              options.limitsProfile,
			"case_timeout":                options.timeout.String(),
			"current_time":                suiteDynamicContext(options.currentTime, options.languageName()).CurrentTime.Format(time.RFC3339Nano),
			"implicit_timezone":           "UTC",
			"default_language":            options.languageName(),
			"package_version_resolution":  options.packageResolution(),
			"default_collation":           "Unicode codepoint",
			"schema_aware":                options.schemaAware,
			"legacy_xslt_extensions":      options.kind == suiteXSLT,
			"xsd_version":                 suiteXSDVersionName(options),
			"xml_version":                 suiteXMLVersionName(options),
			"xpath_1_0_compatibility":     options.xpath10Compatibility,
			"xslt_assertions":             options.xsltAssertions,
			"unicode_version":             unicode.Version,
			"w3c_streaming":               false,
			"streaming_source_documents":  options.streamingSourceDocuments,
			"assertion_language":          "XPath 3.1 through the public engine",
			"network":                     false,
			"allow_single_byte_encodings": true,
			"set_pattern":                 options.setMatch.String(),
			"case_pattern":                options.caseMatch.String(),
			"case_limit":                  options.limit,
		},
	}
	if len(options.resourceSnapshots) > 0 {
		mediaTypes := make(map[string]string)
		digests := make(map[string]string, len(options.resourceSnapshots))

		for uri, snapshot := range options.resourceSnapshots {
			digests[uri] = snapshot.digest
			if snapshot.mediaType != "" {
				mediaTypes[uri] = snapshot.mediaType
			}
		}

		report.Settings["resource_snapshots_sha256"] = digests
		if len(mediaTypes) != 0 {
			report.Settings["resource_snapshot_media_types"] = mediaTypes
		}
	}

	if options.applicabilityCorrections.digest != "" {
		report.Settings["applicability_corrections_sha256"] = options.applicabilityCorrections.digest
	}

	if options.expectations.digest != "" {
		report.Settings["corrected_expectations_sha256"] = options.expectations.digest
	}

	configureSuiteDiagnosticReport(options, report)

	selected := 0

	seenCorrections := make(map[suiteExpectationKey]struct{}, len(options.expectations.cases))

	seenApplicability := make(map[suiteExpectationKey]struct{}, len(options.applicabilityCorrections.cases))

	for _, entry := range catalog.children("test-set") {
		set, path, err := readSuiteReferencedNode(options.directory, options.directory, entry)
		if err != nil {
			return nil, err
		}

		if set.XMLName.Space != pin.Namespace || set.XMLName.Local != suiteTestSetTag {
			return nil, errors.New("unexpected test-set namespace or root")
		}

		environments := suiteEnvironments(catalog, options.directory, nil)
		environments = suiteEnvironments(set, filepath.Dir(path), environments)

		for _, node := range set.children("test-case") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			item := suiteCase{set: entry.attr(lexicon.AttrName), file: entry.attr(suiteFile), base: filepath.Dir(path), setNode: set, node: node, environments: environments}

			outcome := suiteOutcome{Set: item.set, File: item.file, Name: node.attr(lexicon.AttrName)}

			key := suiteExpectationKey{file: outcome.File, name: outcome.Name}
			if err := trackSuiteCorrections(options, &item, key, seenCorrections, seenApplicability); err != nil {
				return nil, err
			}

			outcome = executeSelectedSuiteCase(ctx, options, item, outcome, &selected)

			report.Cases = append(report.Cases, outcome)
			report.Totals[outcome.Status]++
			recordSuiteStreamingDisposition(report, outcome.Streaming)
		}
	}

	if err := validateSuiteCorrectionCoverage(options, seenCorrections, seenApplicability); err != nil {
		return nil, err
	}

	return report, nil
}

func executeSelectedSuiteCase(ctx context.Context, options suiteOptions, item suiteCase, outcome suiteOutcome, selected *int) suiteOutcome {
	switch {
	case !options.setMatch.MatchString(item.set) || !options.caseMatch.MatchString(outcome.Name):
		outcome.Status, outcome.Reason = suiteSkipped, "not selected by the explicit set/case filter"
	case options.limit > 0 && *selected >= options.limit:
		outcome.Status, outcome.Reason = suiteSkipped, "explicit selected-case limit reached"
	default:
		outcome = executeSuiteCase(ctx, options, item, outcome)
		if outcome.Status != suiteSkipped {
			(*selected)++
		}
	}

	return outcome
}

func trackSuiteCorrections(options suiteOptions, item *suiteCase, key suiteExpectationKey, seenCorrections, seenApplicability map[suiteExpectationKey]struct{}) error {
	if _, exists := options.applicabilityCorrections.cases[key]; exists {
		if _, duplicate := seenApplicability[key]; duplicate {
			return fmt.Errorf("duplicate publisher case for suite applicability correction %s/%s", key.file, key.name)
		}

		if err := options.applicabilityCorrections.apply(item); err != nil {
			return err
		}

		seenApplicability[key] = struct{}{}
	}

	if options.expectations.has(key) {
		if _, exists := seenCorrections[key]; exists {
			return fmt.Errorf("duplicate publisher case for suite expectation %s/%s", key.file, key.name)
		}

		seenCorrections[key] = struct{}{}
	}

	return nil
}

func validateSuiteCorrectionCoverage(options suiteOptions, seenCorrections, seenApplicability map[suiteExpectationKey]struct{}) error {
	if missing := missingSuiteCorrections(options.expectations.cases, seenCorrections); len(missing) != 0 {
		return fmt.Errorf("suite expectations have no publisher case: %s", strings.Join(missing, ", "))
	}

	if missing := missingSuiteCorrections(options.expectations.strictSources, seenCorrections); len(missing) != 0 {
		return fmt.Errorf("suite source corrections have no publisher case: %s", strings.Join(missing, ", "))
	}

	if missing := missingSuiteCorrections(options.applicabilityCorrections.cases, seenApplicability); len(missing) != 0 {
		return fmt.Errorf("suite applicability corrections have no publisher case: %s", strings.Join(missing, ", "))
	}

	return nil
}

func missingSuiteCorrections[T any](corrections map[suiteExpectationKey]T, seen map[suiteExpectationKey]struct{}) []string {
	var missing []string

	for key := range corrections {
		if _, exists := seen[key]; !exists {
			missing = append(missing, key.file+"/"+key.name)
		}
	}

	slices.Sort(missing)

	return missing
}

func suiteEnvironments(node *suiteNode, base string, previous map[string]suiteEnvironmentRef) map[string]suiteEnvironmentRef {
	result := make(map[string]suiteEnvironmentRef, len(previous))
	maps.Copy(result, previous)

	for _, environment := range node.children("environment") {
		result[environment.attr(lexicon.AttrName)] = suiteEnvironmentRef{node: environment, base: base}
	}

	return result
}

func executeSuiteCase(parent context.Context, options suiteOptions, item suiteCase, outcome suiteOutcome) suiteOutcome {
	result := runSuiteInvocation(parent, options, item, outcome, false)
	if result.Status != suitePassed || !result.Streaming.needsStrictReplay() {
		return result
	}

	// Rebuild the environment so that a materialized fallback input cannot
	// supply the second invocation. Check the same catalog assertion twice.
	strict := runSuiteInvocation(parent, options, item, outcome, true)
	if strict.Streaming != nil {
		strict.Streaming.FallbackPassed = true
	}

	return strict
}

func runSuiteInvocation(parent context.Context, options suiteOptions, item suiteCase, outcome suiteOutcome, strict bool) (result suiteOutcome) {
	result = outcome

	var executionErr, assertionErr error

	defer func() {
		if value := recover(); value != nil {
			result.Status, result.Kind, result.Reason = suiteFailed, "panic", fmt.Sprint(value)
		}

		recordSuiteFailure(&result, executionErr, assertionErr)

		if result.Status == suiteFailed && result.Kind != suiteResourceLimit {
			result.FailureSignature = normalizeSuiteFailureReason(result.Reason, options.directory)
		}
	}()

	if !prepareSuiteCase(options, item, &result) {
		return result
	}

	options.streamingFallback = !strict && result.Streaming != nil && result.Streaming.permitsFallback()

	ctx, cancel := context.WithTimeout(parent, options.timeout)
	defer cancel()

	environment, err := prepareSuiteEnvironment(ctx, options, item)
	if err != nil {
		executionErr = err

		result.Status, result.Kind, result.Reason = suiteFailed, suiteHarnessFailure, err.Error()
		if suiteBudgetFailure(ctx, err) != nil {
			result.Kind = suiteResourceLimit
		}

		return result
	}

	environment.streamingDiagnostic = result.Streaming
	result.CorrectedSource = options.schemaAware && options.expectations.strictSources[suiteExpectationKey{file: outcome.File, name: outcome.Name}] != ""

	evaluation := evaluateSuiteCase(ctx, options, item, environment)
	executionErr = evaluation.err
	recordSuiteExecution(&result, evaluation)

	if failure := suiteDeadlineFailure(ctx, evaluation.err); failure != nil {
		executionErr = failure
		result.Status, result.Kind, result.Reason = suiteFailed, suiteResourceLimit, failure.Error()

		return result
	}

	assertionErr = finishSuiteCase(ctx, options, item, evaluation, &result)

	return result
}

func finishSuiteCase(ctx context.Context, options suiteOptions, item suiteCase, evaluation *suiteEvaluation, result *suiteOutcome) error {
	var assertionErr error

	assertion := item.node.child(suiteResultVariable)
	correction := options.expectations.cases[suiteExpectationKey{file: result.File, name: result.Name}]

	if correction != nil && assertion != nil {
		bound, err := bindCorrectedExpectation(correction, assertion)
		if err != nil {
			assertionErr = suiteHarness("corrected suite expectation: %w", err)
		} else {
			assertion = bound
			result.CorrectedExpectation = true
		}
	}

	if assertionErr == nil {
		if recordSuiteStreamUnavailable(ctx, evaluation.err, assertion, result) {
			return nil
		}

		assertionErr = checkSuiteAssertion(ctx, evaluation, assertion)
	}

	if failure := suiteDeadlineFailure(ctx, assertionErr); failure != nil {
		result.Status, result.Kind, result.Reason = suiteFailed, suiteResourceLimit, failure.Error()

		return failure
	}

	if err := assertionErr; err != nil {
		result.Status, result.Kind, result.Reason = suiteFailed, "assertion", err.Error()

		if errors.Is(evaluation.err, transform.ErrLimit) || errors.Is(err, transform.ErrLimit) {
			result.Kind = suiteResourceLimit
		} else if _, ok := errors.AsType[*suiteHarnessError](err); ok {
			result.Kind = suiteHarnessFailure
		} else if errors.Is(evaluation.err, transform.ErrUnsupported) {
			result.Kind = "unsupported-profile"
		} else if options.kind == suiteXSLT && !result.CorrectedExpectation {
			if detail, ok := errors.AsType[*transform.Error](evaluation.err); ok && detail.Code != "" {
				verdict, expected := suiteXSLTErrorVerdict(assertion, detail.Code)
				result.WrongError = verdict == suiteWrongError
				result.ExpectedErrorCode = expected
			}
		}
	} else {
		result.Status = suitePassed
		markUnverifiedSuiteStreaming(options.catalogRevision, result)
	}

	return assertionErr
}

func normalizeSuiteFailureReason(reason, directory string) string {
	if directory == "" {
		return reason
	}
	// Keep argument-dependent diagnostics, but remove the machine's checkout
	// location from URI and filesystem spellings of the same publisher input.
	lines := strings.Split(reason, "\n")
	lines = slices.DeleteFunc(lines, func(line string) bool {
		return strings.Contains(line, directory) && (strings.HasPrefix(line, "lstat ") || strings.HasPrefix(line, "stat ") || strings.HasPrefix(line, "open ") || strings.HasPrefix(line, "CreateFile "))
	})
	reason = strings.Join(lines, "\n")
	reason = strings.ReplaceAll(reason, suiteFileURI(directory), "suite:")
	reason = strings.ReplaceAll(reason, directory, "suite-root")

	return strings.ReplaceAll(reason, filepath.ToSlash(directory), "suite-root")
}

func recordSuiteExecution(result *suiteOutcome, evaluation *suiteEvaluation) {
	environment := evaluation.environment
	result.ExecutionVersion = environment.executionVersion
	result.StreamedSourceDocument = evaluation.result.StreamedSourceDocument()
	result.StreamedPrincipal = environment.streamedPrincipal

	if failure, ok := errors.AsType[*transform.Error](evaluation.err); ok {
		result.StreamedSourceDocument = result.StreamedSourceDocument || failure.StreamedSourceDocument()
	}

	if result.Streaming != nil {
		result.Streaming.recordExecution(evaluation)
	}
}

// Failure identity is independent of diagnostic spelling and timeout timing.
// It is recorded from typed errors while those original causes are available.
func recordSuiteFailure(result *suiteOutcome, executionErr, assertionErr error) {
	if result.Status != suiteFailed {
		return
	}

	for _, err := range []error{executionErr, assertionErr} {
		if detail, ok := errors.AsType[*transform.Error](err); ok && detail.Code != "" {
			result.ErrorCode = detail.Code
			result.TargetExpressionErrorCode = detail.TargetExpressionErrorCode().Local

			break
		}
	}

	switch {
	case result.Kind == suiteResourceLimit:
		result.TimedOut = errors.Is(executionErr, context.DeadlineExceeded) || errors.Is(assertionErr, context.DeadlineExceeded)
		if result.TimedOut || errors.Is(executionErr, transform.ErrLimit) || errors.Is(assertionErr, transform.ErrLimit) {
			result.FailureCause = "resource-bound"

			return
		}

		result.FailureCause = "untyped-resource-failure"
	case result.Kind == suiteHarnessFailure && assertionErr != nil:
		result.FailureCause = "assertion-error"
	case result.Kind == suiteHarnessFailure:
		result.FailureCause = "harness-error"
	case executionErr != nil:
		result.FailureCause = "execution-error"
	default:
		result.FailureCause = "assertion-mismatch"
	}
}

// Deadline expiry is a runner failure, even if an error assertion would match
// a surrounding language code. Explicit standard resource-limit alternatives
// such as XPDY0130 remain eligible for normal assertion matching.
func suiteDeadlineFailure(ctx context.Context, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ctx.Err()
	}

	return nil
}

func suiteBudgetFailure(ctx context.Context, err error) error {
	if errors.Is(err, transform.ErrLimit) {
		return err
	}

	return suiteDeadlineFailure(ctx, err)
}

type suiteHarnessError struct{ cause error }

func (e *suiteHarnessError) Error() string { return "harness: " + e.cause.Error() }

func (e *suiteHarnessError) Unwrap() error { return e.cause }

func suiteHarness(format string, args ...any) error {
	return &suiteHarnessError{cause: fmt.Errorf(format, args...)}
}
