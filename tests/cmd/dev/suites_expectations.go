package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
)

const suiteExpectationsPath = "build/w3c-expectations.json"

type suiteExpectationKey struct {
	file string
	name string
}

type suiteExpectation struct {
	Suite     string `json:"suite"`
	Version   string `json:"version"`
	File      string `json:"file"`
	Name      string `json:"name"`
	Reference string `json:"reference"`
	Reason    string `json:"reason"`
	Result    string `json:"result"`
}

type suiteExpectationFile struct {
	Revisions   map[string]string  `json:"revisions"`
	Corrections []suiteExpectation `json:"corrections"`
}

type suiteExpectations struct {
	digest string
	cases  map[suiteExpectationKey]*suiteNode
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
	result := suiteExpectations{digest: hex.EncodeToString(digest[:]), cases: make(map[suiteExpectationKey]*suiteNode)}

	for _, entry := range data.Corrections {
		if !validSuiteExpectationVersion(entry.Suite, entry.Version) {
			return suiteExpectations{}, fmt.Errorf("invalid edition for suite expectation %s/%s", entry.File, entry.Name)
		}

		if entry.Suite != options.kind || entry.Version != options.version {
			continue
		}

		key := suiteExpectationKey{file: entry.File, name: entry.Name}
		if _, exists := result.cases[key]; exists {
			return suiteExpectations{}, fmt.Errorf("duplicate suite expectation for %s/%s", key.file, key.name)
		}

		assertion, err := decodeSuiteExpectation(entry, file)
		if err != nil {
			return suiteExpectations{}, fmt.Errorf("suite expectation %s/%s: %w", key.file, key.name, err)
		}

		result.cases[key] = assertion
	}

	if len(result.cases) == 0 {
		return suiteExpectations{}, errors.New("no reviewed expectations for this suite and language version")
	}

	return result, nil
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
	if node.XMLName.Local == "error" || node.XMLName.Local == "assert-serialization-error" {
		codes := strings.Fields(node.attr("code"))
		if len(codes) == 0 {
			return errors.New("corrected error assertion requires a named error code")
		}

		for _, code := range codes {
			if code == "*" {
				return errors.New("wildcard error codes are unavailable in corrected expectations")
			}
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
