package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"path"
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

func (s suite) schemas(ctx context.Context) error {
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
			version := g.Version
			if version == "" {
				version = tests.Version
			}

			for _, v := range []string{"1.0", edition11} {
				if version == "" || strings.Contains(version, v) {
					s.runGroup(ctx, r.Href, g, v)
				}
			}
		}
	}

	return nil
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

func (s suite) runGroup(ctx context.Context, ref string, g group, v string) {
	var schema *xsd.Schema

	for i, t := range append([]test{g.Schema}, g.Instances...) {
		status, reason, want := "ok", "", t.expected(v)

		p := t.Instance.Href
		switch {
		case t.Version != "" && !strings.Contains(t.Version, v) || want != "valid" && want != "invalid":
			status, reason = skipped, "expectation"
		case i == 0 && len(t.Schemas) != 1:
			status, reason = skipped, "schema count"
		case i == 0:
			p = t.Schemas[0].Href
		case schema == nil:
			status, reason = skipped, "no schema"
		}

		var err error

		if status == "ok" {
			file := path.Join("xsdtests", path.Dir(ref), p)

			doc, e := s.parse(ctx, file, document.XML11DTDProfile, false)
			switch {
			case e != nil:
				status, err = "input", e
			case i == 0:
				opt := xsd.CompileOptions{XMLLimits: catalogLimits(), BaseURI: origin + file, Resolver: resource.ResolverFunc(s.resolve)}
				if v == edition11 {
					opt.Version = xsd.Version11
				}

				schema, err = xsd.Compile(ctx, doc, opt)
			default:
				_, err = schema.Validate(ctx, doc)
			}

			if status == "ok" && (err == nil) != (want == "valid") {
				status = "FAIL"
			}
		}

		fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", status, v, ref, t.Name, want, p, reason, t.Current.Status, strings.ReplaceAll(fmt.Sprint(err), "\n", " "))
	}
}
