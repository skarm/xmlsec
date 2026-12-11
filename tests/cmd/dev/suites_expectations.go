package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"
)

const (
	suiteExpectationsPath = "build/w3c-expectations.json"
	suiteBothXSDEditions  = "both"
)

type suiteExpectationKey struct {
	file string
	name string
}

type suiteExpectation struct {
	Suite                string `json:"suite"`
	Version              string `json:"version"`
	File                 string `json:"file"`
	Name                 string `json:"name"`
	Reference            string `json:"reference"`
	Reason               string `json:"reason"`
	Result               string `json:"result,omitempty"`
	StrictSource         string `json:"strict_source,omitempty"`
	SchemaAware          *bool  `json:"schema_aware,omitempty"`
	XSDVersion           string `json:"xsd_version,omitempty"`
	StreamingDiagnostics bool   `json:"streaming_diagnostics,omitempty"`
}

type suiteExpectationFile struct {
	Revisions   map[string]string  `json:"revisions"`
	Corrections []suiteExpectation `json:"corrections"`
}

type suiteExpectations struct {
	digest        string
	cases         map[suiteExpectationKey]*suiteNode
	strictSources map[suiteExpectationKey]string
}

func loadSuiteExpectations(root string, options suiteOptions, pin suitePin) (suiteExpectations, error) {
	raw, file, err := readSuiteFileLimit(root, root, suiteExpectationsPath, 256<<10)
	if err != nil {
		return suiteExpectations{}, err
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	var data suiteExpectationFile
	if err := decoder.Decode(&data); err != nil {
		return suiteExpectations{}, fmt.Errorf("suite expectations: %w", err)
	}

	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return suiteExpectations{}, errors.New("suite expectations must contain one JSON object")
	}

	if pin.Revision == "" || data.Revisions[options.kind] != pin.Revision {
		return suiteExpectations{}, errors.New("suite expectations do not match the selected publisher revision")
	}

	digest := sha256.Sum256(raw)
	result := suiteExpectations{
		digest: hex.EncodeToString(digest[:]), cases: make(map[suiteExpectationKey]*suiteNode),
		strictSources: make(map[suiteExpectationKey]string),
	}

	for _, entry := range data.Corrections {
		if !validSuiteExpectationVersion(entry.Suite, entry.Version) {
			return suiteExpectations{}, fmt.Errorf("invalid edition for suite expectation %s/%s", entry.File, entry.Name)
		}

		selected, err := selectedSuiteExpectation(options, entry)
		if err != nil {
			return suiteExpectations{}, err
		}

		if !selected {
			continue
		}

		key := suiteExpectationKey{file: entry.File, name: entry.Name}
		if result.has(key) {
			return suiteExpectations{}, fmt.Errorf("duplicate suite expectation for %s/%s", key.file, key.name)
		}

		assertion, err := decodeSuiteExpectation(entry, file)
		if err != nil {
			return suiteExpectations{}, fmt.Errorf("suite expectation %s/%s: %w", key.file, key.name, err)
		}

		if entry.StrictSource != "" {
			result.strictSources[key] = entry.StrictSource
		}

		if assertion != nil {
			result.cases[key] = assertion
		}
	}

	if len(result.cases) == 0 && len(result.strictSources) == 0 {
		return suiteExpectations{}, errors.New("no reviewed expectations for this suite and language/schema edition")
	}

	return result, nil
}

func selectedSuiteExpectation(options suiteOptions, entry suiteExpectation) (bool, error) {
	xsdVersion := entry.XSDVersion
	if xsdVersion == "" {
		xsdVersion = suiteVersion10
	}

	if xsdVersion != suiteVersion10 && xsdVersion != suiteVersion11 && xsdVersion != suiteBothXSDEditions {
		return false, fmt.Errorf("invalid XSD edition for suite expectation %s/%s", entry.File, entry.Name)
	}

	selectedXSD := options.xsdVersion
	if selectedXSD == "" {
		selectedXSD = suiteVersion10
	}

	return entry.Suite == options.kind && entry.Version == options.version &&
		(xsdVersion == selectedXSD || xsdVersion == suiteBothXSDEditions) &&
		(entry.SchemaAware == nil || *entry.SchemaAware == options.schemaAware) &&
		(!entry.StreamingDiagnostics || options.streamingDiagnostics), nil
}

func (e suiteExpectations) has(key suiteExpectationKey) bool {
	return e.cases[key] != nil || e.strictSources[key] != ""
}

func (e suiteExpectations) correctSource(item suiteCase, ref suiteEnvironmentRef) (suiteEnvironmentRef, error) {
	filename := e.strictSources[suiteExpectationKey{file: item.file, name: item.node.attr("name")}]
	if filename == "" {
		return ref, nil
	}

	if ref.node == nil {
		return ref, suiteHarness("source correction has no test environment")
	}

	var matched *suiteNode

	for _, source := range ref.node.children("source") {
		if source.attr(suiteFile) == filename && source.attr(suiteRoleAttribute) == "." {
			if matched != nil || source.attr("validation") != "" {
				return ref, suiteHarness("source correction %q requires one context source without validation", filename)
			}

			matched = source
		}
	}

	if matched == nil {
		return ref, suiteHarness("source correction %q does not match the catalog context source", filename)
	}

	parent, source := *ref.node, *matched
	parent.Children = slices.Clone(parent.Children)
	source.Attributes = append(slices.Clone(source.Attributes), xml.Attr{Name: xml.Name{Local: "validation"}, Value: suiteStrictValidation})
	parent.Children[slices.Index(parent.Children, matched)] = &source
	ref.node = &parent

	return ref, nil
}

func validSuiteExpectationVersion(suite, version string) bool {
	return suite == suiteQT3 && version == suiteVersion31 || suite == suiteXSLT && version == suiteVersion30
}

func decodeSuiteExpectation(entry suiteExpectation, file string) (*suiteNode, error) {
	if !strings.HasSuffix(entry.File, ".xml") || path.Clean(entry.File) != entry.File ||
		strings.HasPrefix(entry.File, "/") || strings.HasPrefix(entry.File, "../") ||
		strings.TrimSpace(entry.Name) == "" || strings.TrimSpace(entry.Reason) == "" {
		return nil, errors.New("expected a relative catalog file, case name and reason")
	}

	reference, err := url.Parse(entry.Reference)
	if err != nil || reference.Scheme != "https" || reference.Host != "www.w3.org" || reference.User != nil || reference.Path == "" {
		return nil, errors.New("expected a W3C reference for the correction")
	}

	if entry.StrictSource != "" {
		if entry.Suite != suiteXSLT || !strings.HasSuffix(entry.StrictSource, ".xml") ||
			path.Base(entry.StrictSource) != entry.StrictSource {
			return nil, errors.New("expected an XSLT context source filename")
		}

		if entry.Result == "" {
			return nil, nil
		}
	}

	result, _, err := decodeSuiteNode([]byte("<result>"+entry.Result+"</result>"), file)
	if err != nil {
		return nil, err
	}

	if len(result.Children) == 0 || strings.TrimSpace(result.Text) != "" {
		return nil, errors.New("expected one or more result assertions")
	}

	if err := validateCorrectedErrors(result); err != nil {
		return nil, err
	}

	return result, nil
}

func validateCorrectedErrors(node *suiteNode) error {
	if node.XMLName.Local == suiteErrorElement || node.XMLName.Local == "assert-serialization-error" {
		codes := strings.Fields(node.attr("code"))
		if len(codes) == 0 {
			return errors.New("corrected error assertion requires a named error code")
		}

		if slices.Contains(codes, "*") {
			return errors.New("wildcard error codes are unavailable in corrected expectations")
		}
	}

	for _, child := range node.Children {
		if err := validateCorrectedErrors(child); err != nil {
			return err
		}
	}

	return nil
}

// Keep the manifest's parsed assertions immutable across catalog runs. The
// copy inherits the original result's namespaces and base URI.
func bindCorrectedExpectation(correction, original *suiteNode) (*suiteNode, error) {
	bound := copySuiteExpectation(correction)
	if err := bindSuiteStaticContext(bound, original.namespaces, original.baseURI); err != nil {
		return nil, err
	}

	return bound, nil
}

func copySuiteExpectation(node *suiteNode) *suiteNode {
	copyNode := *node
	copyNode.Children = make([]*suiteNode, 0, len(node.Children))

	for _, child := range node.Children {
		copyNode.Children = append(copyNode.Children, copySuiteExpectation(child))
	}

	return &copyNode
}
