// Command xmlprofile compares XML and XML Schema outcomes with the offline
// publisher catalogs. Results are tab-separated. Each row is an observation,
// including input errors and omitted cases. Differences are not approvals.
package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"strings"

	"github.com/skarm/xmlsec/document"
)

const (
	inputError   = "input"
	edition10    = "1.0"
	disagreement = "FAIL"
	accepted     = "valid"
	origin       = "https://suite.invalid/"
	edition11    = "1.1"
	skipped      = "skip"
)

// Large catalog documents and character-class fixtures exceed the host
// defaults. These bounds apply to the diagnostic command alone.
func catalogLimits() document.Limits {
	l := document.DefaultLimits()
	l.MaxBytes = 32 << 20
	l.MaxNodes = 1_000_000
	l.MaxAttributesPerElement = 4096

	return l
}

type suite struct {
	root                       *os.Root
	requireConsistentLocations bool
	allowRepeatedLocations     bool
	allowLegacyGMonth          bool
	legacyPatternClasses       bool
}

func main() {
	if len(os.Args) != 3 {
		panic("usage: xmlprofile xml|xsd[-consistent][-legacy-month][-legacy-classes][-repeat]|xsd-review DIRECTORY")
	}

	root, e := os.OpenRoot(os.Args[2])
	if e != nil {
		panic(e)
	}
	defer func() { _ = root.Close() }()

	s := suite{root: root}

	var err error

	mode, repeat := strings.CutSuffix(os.Args[1], "-repeat")

	mode, legacyClasses := strings.CutSuffix(mode, "-legacy-classes")
	if (legacyClasses || repeat) && (mode == "xml" || mode == "xsd-review") {
		panic("unknown catalog")
	}

	switch mode {
	case "xml":
		err = s.xmlCatalog(context.Background())
	case "xsd-review":
		var counts map[string]int

		counts, err = s.review(context.Background(), os.DirFS("docs"), os.Stdout)
		if err == nil {
			fmt.Fprintln(os.Stderr, "Reviewed XSD observations", counts)
		}
	case "xsd", "xsd-consistent", "xsd-legacy-month", "xsd-consistent-legacy-month":
		s.legacyPatternClasses = legacyClasses
		s.allowRepeatedLocations = repeat
		s.requireConsistentLocations = strings.HasPrefix(mode, "xsd-consistent")
		s.allowLegacyGMonth = strings.HasSuffix(mode, "-legacy-month")
		err = s.schemas(context.Background(), printObservation)
	default:
		panic("unknown catalog")
	}

	if err != nil {
		panic(err)
	}
}

var errOffline = errors.New("offline reference")

func (s suite) resolve(_ context.Context, id string) (io.ReadCloser, error) {
	switch id {
	case "http://www.w3.org/XML/2008/06/xlink.xsd":
		return s.root.Open("xlink.xsd")
	case "http://www.w3.org/2001/xml.xsd":
		return s.root.Open("xml.xsd")
	}

	if !strings.HasPrefix(id, origin) {
		return nil, fmt.Errorf("%w %q", errOffline, id)
	}

	name, err := url.PathUnescape(strings.TrimPrefix(id, origin))
	if err != nil {
		return nil, err
	}

	return s.root.Open(name)
}

func (s suite) entity(ctx context.Context, id, base string) (io.ReadCloser, string, error) {
	u, e := url.Parse(base)
	if e != nil {
		return nil, "", e
	}

	ref, e := u.Parse(id)
	if e != nil {
		return nil, "", e
	}

	reader, e := s.resolve(ctx, ref.String())

	return reader, ref.String(), e
}

func (s suite) parse(ctx context.Context, file string, profile document.ParseProfile, diagnose bool) (*document.Document, error) {
	src, e := s.root.Open(file)
	if e != nil {
		return nil, e
	}
	defer func() { _ = src.Close() }()

	o := document.ParseOptions{Limits: catalogLimits(), Profile: profile, BaseURI: origin + file, EntityResolver: s.entity}
	if diagnose {
		o.Report = func(d document.Diagnostic) {
			if d.Code == "undeclared-entity" {
				fmt.Fprintln(os.Stderr, file, d.Code, d.Name)
			}
		}
		o.AllowUndeclared = true
	}

	return o.ParseReader(ctx, src)
}

func (s suite) xmlCatalog(ctx context.Context) error {
	f, e := s.root.Open("catalog.xml")
	if e != nil {
		return e
	}
	defer func() { _ = f.Close() }()

	dec := xml.NewDecoder(f)
	stack := []string{"xmlconf"}

	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil {
			return err
		}

		switch v := t.(type) {
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.StartElement:
			a := map[string]string{}
			for _, p := range v.Attr {
				a[p.Name.Local] = p.Value
			}

			base := path.Join(stack[len(stack)-1], a["base"])

			stack = append(stack, base)
			if v.Name.Local == "TEST" {
				s.xmlCase(ctx, base, a)
			}
		}
	}
}

func (s suite) xmlCase(ctx context.Context, base string, a map[string]string) {
	rec := a["RECOMMENDATION"]
	// The 20130923 xml:base for the nine misc cases has an extra component.
	if base == "xmlconf/eduni/namespaces/misc" {
		base = "xmlconf/eduni/misc"
	}

	file := path.Join(base, a["URI"])
	status := "ok"

	var err error

	if a["NAMESPACE"] == "no" || a["EDITION"] == "1 2 3 4" || a["TYPE"] == "error" {
		status = skipped
	} else {
		p := document.DTDProfile
		if strings.Contains(rec, edition11) || a["VERSION"] == edition11 {
			p = document.XML11DTDProfile
		}

		_, err = s.parse(ctx, file, p, true)

		var pe *os.PathError
		if errors.As(err, &pe) || errors.Is(err, document.ErrLimit) {
			status = inputError
		} else if (err != nil) != (a["TYPE"] == "not-wf") {
			status = disagreement
		}
	}

	fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\t%v\n", status, rec, a["ID"], a["TYPE"], a["SECTIONS"], file, err)
}
