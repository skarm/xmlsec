package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

type link struct {
	Href string `xml:"href,attr"`
}
type expectation struct {
	Version string `xml:"version,attr"`
	Result  string `xml:"validity,attr"`
}
type test struct {
	Name     string        `xml:"name,attr"`
	Version  string        `xml:"version,attr"`
	Schemas  []link        `xml:"schemaDocument"`
	Instance link          `xml:"instanceDocument"`
	Expected []expectation `xml:"expected"`
	Current  struct {
		Status string `xml:"status,attr"`
	} `xml:"current"`
}
type group struct {
	Version   string `xml:"version,attr"`
	Schema    test   `xml:"schemaTest"`
	Instances []test `xml:"instanceTest"`
}
type set struct {
	Version string  `xml:"version,attr"`
	Groups  []group `xml:"testGroup"`
}

func (s suite) readXML(file string, out any) error {
	f, e := s.root.Open(path.Join("xsdtests", file))
	if e != nil {
		return e
	}
	defer func() { _ = f.Close() }()

	return xml.NewDecoder(f).Decode(out)
}

func (s suite) schemas(ctx context.Context, emit func(observation)) error {
	var catalog struct {
		Refs []link `xml:"testSetRef"`
	}
	if err := s.readXML("suite.xml", &catalog); err != nil {
		return err
	}

	for _, r := range catalog.Refs {
		var tests set
		if err := s.readXML(r.Href, &tests); err != nil {
			return err
		}

		for _, g := range tests.Groups {
			for _, v := range []string{edition10, edition11} {
				if tests.includes(g, v) {
					s.runGroup(ctx, r.Href, g, v, emit)
				}
			}
		}
	}

	return nil
}

func (catalog set) includes(g group, v string) bool {
	version := g.Version
	if version == "" {
		version = catalog.Version
	}

	return version == "" || slices.Contains(strings.Fields(version), v)
}

func (t test) expected(v string) string {
	var want string

	for _, a := range t.Expected {
		if a.Version == v {
			return a.Result
		}

		if a.Version == "" && want == "" {
			want = a.Result
		}
	}

	return want
}

type observation struct {
	status, edition, ref, want, href, reason string
	entry                                    test
	err                                      error
}

func printObservation(o observation) {
	fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", o.status, o.edition, o.ref, o.entry.Name, o.want, o.href, o.reason, o.entry.Current.Status, strings.ReplaceAll(fmt.Sprint(o.err), "\n", " "))
}

func (s suite) runGroup(ctx context.Context, ref string, g group, v string, emit func(observation)) {
	var schema *xsd.Schema

	for i, t := range append([]test{g.Schema}, g.Instances...) {
		if i == 0 && t.Name == "" && len(t.Schemas) == 0 && len(t.Expected) == 0 {
			continue
		}

		want := t.expected(v)

		p := t.Instance.Href
		if i == 0 && len(t.Schemas) > 0 {
			p = t.Schemas[0].Href
		}

		file := path.Join("xsdtests", path.Dir(ref), p)
		status, reason := "ok", ""

		doc, err := s.load(ctx, path.Dir(path.Join("xsdtests", ref)), t.Schemas, file)
		switch {
		case err != nil:
			status = inputError
		case i == 0:
			if len(t.Schemas) > 1 {
				reason = "composition"
			}

			schema, err = xsd.Compile(ctx, doc, s.options(file, v, len(t.Schemas) > 1))
		case schema == nil && len(g.Schema.Schemas) > 0:
			status, reason = skipped, "no schema"
		default:
			status, reason, err = s.assess(ctx, schema, g.Schema.Schemas, doc, ref, file, v)
		}

		if status == "ok" && assessmentBlocked(err) {
			status, reason = inputError, "assessment interrupted"
		}

		if why := t.unscored(v, want); why != "" {
			if status != "ok" {
				why += " / " + status
			}

			status, reason = "unscored", why
		} else if status == "ok" && (err == nil) != (want == accepted) {
			status = disagreement
		}

		emit(observation{status, v, ref, want, p, reason, t, err})
	}
}

// An incomplete assessment cannot satisfy an expected rejection even
// when the outer error is ErrSchema or ErrValidation.
func assessmentBlocked(err error) bool {
	return errors.Is(err, xsd.ErrLimit) || errors.Is(err, document.ErrLimit) ||
		errors.Is(err, resource.ErrResource) || errors.Is(err, resource.ErrPolicy) ||
		errors.Is(err, xsd.ErrUnsupported) || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// Run diagnostic probes for non-applicable and indeterminate rows without
// turning their outcomes into publisher expectations.
func (t test) unscored(v, want string) string {
	if t.Version != "" && !slices.Contains(strings.Fields(t.Version), v) {
		return "requires " + t.Version
	}

	if want == "" {
		return "no expectation for edition"
	}

	if want != accepted && want != "invalid" {
		return want
	}

	return ""
}

func (s suite) assess(ctx context.Context, schema *xsd.Schema, roots []link, doc *document.Document, ref, file, v string) (string, string, error) {
	selected, why, err := s.instanceSchema(ctx, schema, roots, doc, ref, file, v)
	if err != nil {
		return inputError, why, err
	}

	if selected == nil {
		return s.standalone(ctx, doc, file, v)
	}

	_, err = selected.Validate(ctx, doc)

	return "ok", why, err
}

func (s suite) options(file, v string, composed bool) xsd.CompileOptions {
	if composed {
		file = "__catalog__.xsd"
	}

	opt := xsd.CompileOptions{
		RequireConsistentLocations: s.requireConsistentLocations,
		AllowRepeatedLocations:     s.allowRepeatedLocations,
		AllowLegacyGMonth:          s.allowLegacyGMonth,
		UseLegacyPatternClasses:    s.legacyPatternClasses,
		XMLLimits:                  catalogLimits(), BaseURI: origin + file, Resolver: resource.ResolverFunc(s.schemaSource),
	}
	if v == edition11 {
		opt.Version = xsd.Version11
	}

	return opt
}

// Some publisher schema documents use an internal DTD to build regexes.
// Materialize them under the same bounded XML profile as principal schemas.
// External entities remain disabled here and in the production schema loader.
func (s suite) schemaSource(ctx context.Context, id string) (io.ReadCloser, error) {
	// Match catalog paths case-sensitively even on case-folding hosts.
	// A different spelling must not reopen an ancestor as a second schema.
	if after, ok := strings.CutPrefix(id, origin); ok {
		name, e := url.PathUnescape(after)
		if e != nil {
			return nil, e
		}

		entries, e := fs.ReadDir(s.root.FS(), path.Dir(name))
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return nil, e
		}

		if e == nil && !slices.ContainsFunc(entries, func(entry fs.DirEntry) bool { return entry.Name() == path.Base(name) }) {
			return nil, xsd.ErrLocationAbsent
		}
	}

	src, err := s.resolve(ctx, id)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errOffline) {
		return nil, xsd.ErrLocationAbsent
	}

	if err != nil {
		return nil, err
	}

	defer func() { _ = src.Close() }()

	limits := catalogLimits()

	data, err := io.ReadAll(io.LimitReader(src, int64(limits.MaxBytes)+1))
	if err != nil {
		return nil, err
	}

	if len(data) > limits.MaxBytes {
		return nil, document.ErrLimit
	}

	if !bytes.Contains(data, []byte("<!DOCTYPE")) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}

	o := document.ParseOptions{Profile: document.XML11DTDProfile, Limits: limits, BaseURI: id}

	doc, err := o.Parse(ctx, data)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer

	if _, err = doc.WriteXML(ctx, &buf, limits.MaxBytes); err != nil {
		return nil, err
	}

	return io.NopCloser(&buf), nil
}
