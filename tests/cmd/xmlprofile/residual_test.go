package main

import (
	"bytes"
	"errors"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

// The review register identifies cases, not alternative catalog expectations.
// A test name alone is ambiguous in the IBM sets.
func TestXSDResidualCauses(t *testing.T) {
	s := reviewSuite(t)
	residualCases(t, s, func(t *testing.T, g group, instance test, fields []string) {
		if instance.Name == "" {
			checkSchemaResidual(t, s, g, fields[2], fields[1])
		} else {
			checkInstanceResidual(t, s, g, instance, fields[2], fields[1])
		}
	})
}

func residualCases(t *testing.T, s suite, visit func(*testing.T, group, test, []string)) {
	t.Helper()
	review, err := os.ReadFile("../../../docs/xsd-review-48.tsv")
	if err != nil {
		t.Fatal(err)
	}
	sets := make(map[string]set)
	seen := make(map[string]bool)
	for line := range strings.Lines(string(review)) {
		fields := strings.Split(line, "\t")
		if len(fields) != 14 {
			t.Fatal("unexpected review row", line)
		}
		if fields[8] != "FAIL" {
			continue
		}
		version, ref, name, href, want := fields[1], fields[2], fields[3], fields[4], fields[5]
		catalog, ok := sets[ref]
		if !ok {
			if err := s.readXML(ref, &catalog); err != nil {
				t.Fatal(err)
			}
			sets[ref] = catalog
		}
		key := version + "/" + name
		if seen[key] || (version != "1.0" && version != edition11) {
			t.Fatal("duplicate case or unknown edition", key)
		}
		if got := fields[7]; !(want == "valid" && got == "invalid" || want == "invalid" && got == "valid") {
			t.Fatal("expected opposite catalog and engine verdicts", key, want, got)
		}
		seen[key] = true
		t.Run(key, func(t *testing.T) {
			for _, g := range catalog.Groups {
				if g.Schema.Name == name && len(g.Schema.Schemas) == 1 && g.Schema.Schemas[0].Href == href && g.Schema.expected(version) == want {
					visit(t, g, test{}, fields)
					return
				}
				for _, instance := range g.Instances {
					if instance.Name == name && instance.Instance.Href == href && instance.expected(version) == want {
						visit(t, g, instance, fields)
						return
					}
				}
			}
			t.Fatal("publisher case or expectation changed", ref, href, want)
		})
	}
	if count := len(seen); count != 46 {
		t.Fatalf("expected 46 open observations, got %d", count)
	}
}

func residualDocument(t *testing.T, file string, raw []byte) *document.Document {
	t.Helper()
	opts := document.ParseOptions{Profile: document.XML11DTDProfile, Limits: catalogLimits(), BaseURI: origin + file}
	doc, err := opts.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func checkValidity(t *testing.T, err, kind error, valid bool) {
	t.Helper()
	if (err == nil) != valid || (err != nil && (!errors.Is(err, kind) || assessmentBlocked(err))) {
		t.Fatalf("want valid=%t at stage %v, got %v", valid, kind, err)
	}
}

func checkSchemaResidual(t *testing.T, s suite, g group, ref, version string) {
	t.Helper()
	file := path.Join("xsdtests", path.Dir(ref), g.Schema.Schemas[0].Href)
	raw, err := s.root.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	compile := func(data []byte, v string) (*xsd.Schema, error) {
		return xsd.Compile(t.Context(), residualDocument(t, file, data), s.options(file, v, false))
	}
	_, err = compile(raw, version)
	wantValid := g.Schema.expected(version) == "valid"
	checkValidity(t, err, xsd.ErrSchema, !wantValid)
	if strings.HasPrefix(ref, "ibmMeta/") {
		if len(g.Instances) != 1 || version != "1.0" {
			t.Fatal("unexpected wildcard test group")
		}
		schema, err := compile(raw, edition11)
		if err != nil {
			t.Fatal(err)
		}
		checkWildcardInstance(t, s, schema, ref, g.Instances[0])
		return
	}
	_, err = compile(schemaControl(t, g.Schema.Name, raw), version)
	checkValidity(t, err, xsd.ErrSchema, wantValid)
}

func schemaControl(t *testing.T, name string, raw []byte) []byte {
	t.Helper()
	var before, after string
	switch name {
	case "elemZ026":
		before = ` substitutionGroup="test:basicBit"`
	case "particlesV020":
		before, after = `ref="x:bar" maxOccurs="2"`, `ref="x:bar" maxOccurs="4"`
	case "particlesZ001":
		before, after = `name="element" minOccurs="0" maxOccurs="unbounded"`, `name="element" minOccurs="1" maxOccurs="1"`
	case "particlesZ007":
		before = `<xsd:simpleType name="no">`
		after = `<xsd:notation name="jpeg" public="image/jpeg"/>
		<xsd:simpleType name="image"><xsd:restriction base="xsd:NOTATION">
			<xsd:enumeration value="jpeg"/>
		</xsd:restriction></xsd:simpleType>` + before
		raw = bytes.Replace(raw, []byte(`memberTypes="xsd:NOTATION"`), []byte(`memberTypes="image"`), 1)
	case "particlesZ033_g":
		before, after = `<xsd:any/>`, `<xsd:element ref="m1"/>`
	case "ste110":
		before, after = `memberTypes="st"`, `memberTypes="xsd:decimal"`
	default:
		t.Fatal("missing schema control")
	}
	return bytes.Replace(raw, []byte(before), []byte(after), 1)
}

func checkWildcardInstance(t *testing.T, s suite, schema *xsd.Schema, ref string, instance test) {
	t.Helper()
	file := path.Join("xsdtests", path.Dir(ref), instance.Instance.Href)
	raw, err := s.root.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(data []byte, valid bool) {
		t.Helper()
		_, err := schema.Validate(t.Context(), residualDocument(t, file, data))
		checkValidity(t, err, xsd.ErrValidation, valid)
	}
	validate(raw, false)
	switch path.Base(file) {
	case "s3_10_6ii01.xml":
		validate(bytes.ReplaceAll(raw, []byte(":notAllowed="), []byte(":other=")), true)
	case "s3_10_6ii02.xml":
		// The undeclared unqualified d fails strict assessment first.
		// Leave c:b as the declared, permitted attribute and test each exclusion.
		excluded := []string{`d="1"`, `b:a="1"`, `c:a="1"`}
		for _, attribute := range excluded {
			raw = bytes.Replace(raw, []byte(attribute), nil, 1)
		}
		validate(raw, true)
		for _, attribute := range excluded {
			validate(bytes.Replace(raw, []byte(`c:b="1"`), []byte(attribute), 1), false)
		}
	case "s3_10_6ii04.xml":
		allowed := []byte(` b:asd="asd"`)
		local, target := []byte(` asd="asd"`), []byte(` a:asd="asd"`)
		validate(bytes.Replace(raw, local, allowed, 1), false)
		validate(bytes.Replace(raw, target, allowed, 1), false)
		validate(bytes.Replace(bytes.Replace(raw, local, allowed, 1), target, allowed, 1), true)
	case "s3_10_1ii08.xml", "s3_10_1ii09.xml":
		// Keep the required first b and last c. Only the middle child
		// must match the wildcard excluding siblings and their substitutes.
		first, rest, ok := bytes.Cut(raw, []byte("</b>"))
		if !ok {
			t.Fatal("missing initial b")
		}
		middle := "<b>1</b>"
		if path.Base(file) == "s3_10_1ii09.xml" {
			middle = "<d>1</d>"
		}
		edited := bytes.Replace(rest, []byte(middle), []byte("<other>1</other>"), 1)
		validate(bytes.Join([][]byte{first, edited}, []byte("</b>")), true)
	default:
		t.Fatal("missing wildcard control", file)
	}
}

func checkInstanceResidual(t *testing.T, s suite, g group, instance test, ref, version string) {
	t.Helper()
	dir := path.Join("xsdtests", path.Dir(ref))
	file := path.Join(dir, instance.Instance.Href)
	raw, err := s.root.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var schema *xsd.Schema
	if roots := g.Schema.Schemas; len(roots) > 0 {
		principal := path.Join(dir, roots[0].Href)
		doc, err := s.load(t.Context(), dir, roots, principal)
		if err != nil {
			t.Fatal(err)
		}
		schema, err = xsd.Compile(t.Context(), doc, s.options(principal, version, len(roots) > 1))
		if err != nil {
			t.Fatal(err)
		}
	}
	validate := func(data []byte, v string, valid bool) {
		t.Helper()
		doc := residualDocument(t, file, data)
		status, why, err := s.assess(t.Context(), schema, g.Schema.Schemas, doc, ref, file, v)
		if status != "ok" {
			t.Fatal(status, why, err)
		}
		checkValidity(t, err, xsd.ErrValidation, valid)
	}
	wantValid := instance.expected(version) == "valid"
	validate(raw, version, !wantValid)
	if strings.HasPrefix(instance.Name, "addB") {
		// Only the root hint is loaded. Later hints after namespace use are
		// errors in 1.0, including an identical location in addB163.
		compat := s
		compat.allowRepeatedLocations = true
		seen := false
		compat.runGroup(t.Context(), ref, g, "1.0", func(o observation) {
			if o.entry.Name == instance.Name {
				seen = true
				checkValidity(t, o.err, xsd.ErrValidation, instance.Name == "addB163.v")
				if o.status != "ok" {
					t.Fatalf("repeat profile %s: %v", instance.Name, o.err)
				}
			}
		})
		if !seen {
			t.Fatalf("missing repeat control %s", instance.Name)
		}
		if version == edition11 {
			validate(raw, "1.0", false)
		} else {
			validate(raw, edition11, true)
		}
		hints := regexp.MustCompile(`[ \t]xsi:(?:noNamespaceSchemaLocation|schemaLocation)="[^"]+"`)
		locations := hints.FindAllIndex(raw, -1)
		if len(locations) < 2 {
			t.Fatal("missing nested location hint")
		}
		last := locations[len(locations)-1]
		edited := append(bytes.Clone(raw[:last[0]]), raw[last[1]:]...)
		validate(edited, "1.0", true)
		return
	}
	if ref == "msMeta/Regex_w3c.xml" || instance.Name == "gMonth002_2061.v" || instance.Name == "gMonth004_2063.v" {
		// Recheck the original publisher input under just the applicable
		// compatibility option. Keep the default mismatch above.
		compat := s
		compat.legacyPatternClasses = ref == "msMeta/Regex_w3c.xml"
		compat.allowLegacyGMonth = !compat.legacyPatternClasses
		seen := false
		compat.runGroup(t.Context(), ref, g, version, func(o observation) {
			if o.entry.Name == instance.Name {
				seen = true
				checkValidity(t, o.err, xsd.ErrValidation, wantValid)
				if o.status != "ok" {
					t.Fatal(instance.Name, o.status)
				}
			}
		})
		if !seen {
			t.Fatal(instance.Name, "missing observation")
		}
	}
	var edited []byte
	switch instance.Name {
	case "attP031.i":
		edited = bytes.Replace(raw, []byte(` x:att="37"`), nil, 1)
	case "anyURI_a004_1339.i":
		// URI enumeration uses the whitespace-collapsed string, without
		// percent decoding or resolving references to a common resource.
		uri := []byte("California/Los%20Angeles")
		if bytes.Count(raw, uri) != 1 {
			t.Fatal("missing or ambiguous encoded URI")
		}
		validate(bytes.Replace(raw, uri, []byte("California/Los Angeles"), 1), version, false)
		validate(bytes.Replace(raw, uri, []byte("California/Los%20Angeles  "), 1), version, true)
		edited = bytes.Replace(raw, []byte(`att="telnet://melvyl.ucop.edu/"`), []byte(`att="urn:outside"`), 1)
	case "gMonth002_2061.v":
		edited = bytes.ReplaceAll(raw, []byte("--03--"), []byte("--03"))
	case "gMonth004_2063.v":
		edited = bytes.ReplaceAll(raw, []byte("--05---05:00"), []byte("--05-05:00"))
	case "e1bis.xml":
		edited = bytes.Replace(raw, []byte("Test case for substitution groups."), []byte("42"), 1)
	default:
		if ref != "msMeta/Regex_w3c.xml" {
			t.Fatal("missing instance control")
		}
		// Replace a supplementary character, preserving all other code points.
		index := regexp.MustCompile(`&#x[0-9A-Fa-f]{5,6};`).FindIndex(raw)
		if index == nil {
			t.Fatal("no supplementary character")
		}
		substitute := "!"
		if strings.HasPrefix(instance.Name, "reT") {
			substitute = "0"
		}
		edited = bytes.Replace(raw, raw[index[0]:index[1]], []byte(substitute), 1)
	}
	validate(edited, version, wantValid)
}

func reviewSuite(t *testing.T) suite {
	t.Helper()
	dir := os.Getenv("XMLSEC_XMLPROFILE_DIR")
	if dir == "" {
		t.Skip("set XMLSEC_XMLPROFILE_DIR to the offline XML profile directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return suite{root: root}
}

// Compare both policies on the same publisher groups. Two stable tests
// deliberately expect acceptance where five queried tests expect rejection.
func TestXSDConsistentLocations(t *testing.T) {
	s := reviewSuite(t)
	const ref = "msMeta/Additional_w3c.xml"
	var catalog set
	if err := s.readXML(ref, &catalog); err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{
		"addB156.i": "stable", "addB158.i": "stable",
		"addB159.i": "queried", "addB161.i": "queried", "addB162.i": "queried",
		"addB164.i": "queried", "addB166.i": "queried",
	}
	for _, g := range catalog.Groups {
		for _, instance := range g.Instances {
			state, ok := expected[instance.Name]
			if !ok {
				continue
			}
			delete(expected, instance.Name)
			if instance.Current.Status != state || (instance.expected(edition11) == accepted) != (state == "stable") {
				t.Fatal(instance.Name, "publisher metadata changed")
			}
			for _, strict := range []bool{false, true} {
				s.requireConsistentLocations = strict
				seen := false
				s.runGroup(t.Context(), ref, g, edition11, func(o observation) {
					if o.entry.Name != instance.Name {
						return
					}
					seen = true
					checkValidity(t, o.err, xsd.ErrValidation, !strict)
					if (o.status == "ok") != (strict == (state == "queried")) || (o.status != "ok" && o.status != disagreement) {
						t.Errorf("%s strict=%t: %s (%v)", instance.Name, strict, o.status, o.err)
					}
				})
				if !seen {
					t.Fatal(instance.Name, "missing observation")
				}
			}
		}
	}
	if len(expected) != 0 {
		t.Fatal("missing groups", expected)
	}
}
