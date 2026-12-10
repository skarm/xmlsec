package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

const (
	suiteApplicabilityCorrectionsPath = "build/w3c-applicability.json"
	suiteDependencyFeature            = "feature"
	suiteFalse                        = "false"
)

type suiteApplicabilityCorrectionFile struct {
	Revisions   map[string]string              `json:"revisions"`
	Corrections []suiteApplicabilityCorrection `json:"corrections"`
}

type suiteApplicabilityCorrections struct {
	digest string
	cases  map[suiteExpectationKey]suiteApplicabilityCorrection
}

type suiteApplicabilityCorrection struct {
	Suite     string                 `json:"suite"`
	File      string                 `json:"file"`
	Name      string                 `json:"name"`
	Inherited suiteDependencyMatcher `json:"inherited"`
	Local     suiteDependencyMatcher `json:"local"`
	Reason    string                 `json:"reason"`
}

type suiteDependencyMatcher struct {
	Kind      string `json:"kind"`
	Value     string `json:"value,omitempty"`
	Satisfied string `json:"satisfied,omitempty"`
	Range     string `json:"range,omitempty"`
}

func suiteDependencyMatcherFor(node *suiteNode) suiteDependencyMatcher {
	kind := node.attr("type")
	if kind == "" {
		kind = node.XMLName.Local
	}

	return suiteDependencyMatcher{Kind: kind, Value: node.attr("value"), Satisfied: node.attr("satisfied"), Range: node.attr("range")}
}

func (c suiteApplicabilityCorrections) apply(item *suiteCase) error {
	key := suiteExpectationKey{file: item.file, name: item.node.attr("name")}

	correction, exists := c.cases[key]
	if !exists {
		return nil
	}

	ignored, err := correction.inheritedDependency(*item)
	if err != nil {
		return err
	}

	item.ignoredSetDependency = ignored

	return nil
}

func loadSuiteApplicabilityCorrections(root, kind string, pin suitePin) (suiteApplicabilityCorrections, error) {
	raw, _, err := readSuiteFileLimit(root, root, suiteApplicabilityCorrectionsPath, 64<<10)
	if err != nil {
		return suiteApplicabilityCorrections{}, err
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	var data suiteApplicabilityCorrectionFile
	if err := decoder.Decode(&data); err != nil {
		return suiteApplicabilityCorrections{}, fmt.Errorf("suite applicability corrections: %w", err)
	}

	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return suiteApplicabilityCorrections{}, errors.New("suite applicability corrections must contain one JSON object")
	}

	if pin.Revision == "" || data.Revisions[kind] != pin.Revision {
		return suiteApplicabilityCorrections{}, errors.New("suite applicability corrections do not match the selected publisher revision")
	}

	digest := sha256.Sum256(raw)
	result := suiteApplicabilityCorrections{digest: hex.EncodeToString(digest[:]), cases: make(map[suiteExpectationKey]suiteApplicabilityCorrection)}
	seen := make(map[[3]string]struct{})

	for _, entry := range data.Corrections {
		if err := entry.validate(); err != nil {
			return suiteApplicabilityCorrections{}, fmt.Errorf("suite applicability correction %s/%s/%s: %w", entry.Suite, entry.File, entry.Name, err)
		}

		identity := [3]string{entry.Suite, entry.File, entry.Name}
		if _, exists := seen[identity]; exists {
			return suiteApplicabilityCorrections{}, fmt.Errorf("duplicate suite applicability correction for %s/%s/%s", entry.Suite, entry.File, entry.Name)
		}

		seen[identity] = struct{}{}

		if entry.Suite == kind {
			result.cases[suiteExpectationKey{file: entry.File, name: entry.Name}] = entry
		}
	}

	return result, nil
}

func (c suiteApplicabilityCorrection) validate() error {
	if c.Suite != suiteQT3 && c.Suite != suiteXSLT {
		return errors.New("expected a known suite")
	}

	if !strings.HasSuffix(c.File, ".xml") || path.Clean(c.File) != c.File ||
		path.IsAbs(c.File) || strings.HasPrefix(c.File, "../") || strings.ContainsAny(c.File, "\\:\x00") ||
		strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Reason) == "" {
		return errors.New("expected a relative catalog file, case name and reason")
	}

	if !c.Inherited.conflictsWith(c.Local) {
		return errors.New("expected conflicting inherited and local dependencies")
	}

	return nil
}

func (d suiteDependencyMatcher) conflictsWith(other suiteDependencyMatcher) bool {
	if d.Kind != other.Kind || d.Range != "" || other.Range != "" {
		return false
	}

	positive, known := d.polarity()
	otherPositive, otherKnown := other.polarity()

	if !known || !otherKnown {
		return false
	}

	switch d.Kind {
	case "spec":
		return positive && otherPositive && disjointSuiteSpecs(d.Value, other.Value)
	case suiteDependencyFeature:
		return d.Value != "" && d.Value == other.Value && positive != otherPositive
	case "enable_assertions":
		return d.Value == "" && other.Value == "" && positive != otherPositive
	default:
		return false
	}
}

func (d suiteDependencyMatcher) polarity() (bool, bool) {
	switch d.Satisfied {
	case "", suiteTrue, "1":
		return true, true
	case suiteFalse, "0":
		return false, true
	default:
		return false, false
	}
}

func disjointSuiteSpecs(a, b string) bool {
	langA, versionA, laterA := parseSuiteSpec(a)
	langB, versionB, laterB := parseSuiteSpec(b)

	if langA == "" || langB == "" {
		return false
	}

	if langA != langB {
		return true
	}

	return versionA < versionB && !laterA || versionB < versionA && !laterB
}

func parseSuiteSpec(value string) (string, int, bool) {
	value, later := strings.CutSuffix(value, "+")
	for _, language := range []string{"XP", "XQ", "XSLT"} {
		edition, found := strings.CutPrefix(value, language)
		if !found || len(edition) != 2 || edition[0] < '1' || edition[0] > '9' || edition[1] < '0' || edition[1] > '9' {
			continue
		}

		version, _ := strconv.Atoi(edition)

		return language, version, later
	}

	return "", 0, false
}

// Verify both sides against the catalog and return only the inherited node to
// omit. Other restrictions and the complete case remain untouched.
func (c suiteApplicabilityCorrection) inheritedDependency(item suiteCase) (*suiteNode, error) {
	inherited := c.Inherited.uniqueMatch(suiteNodeDependencies(item.setNode))
	if inherited == nil {
		return nil, fmt.Errorf("suite applicability correction %s/%s requires exactly one matching inherited dependency", item.file, item.node.attr("name"))
	}

	if c.Local.uniqueMatch(suiteNodeDependencies(item.node)) == nil {
		return nil, fmt.Errorf("suite applicability correction %s/%s requires exactly one matching local dependency", item.file, item.node.attr("name"))
	}

	return inherited, nil
}

func (d suiteDependencyMatcher) uniqueMatch(nodes []*suiteNode) *suiteNode {
	var match *suiteNode

	for _, node := range nodes {
		if suiteDependencyMatcherFor(node) != d {
			continue
		}

		if match != nil {
			return nil
		}

		match = node
	}

	return match
}
