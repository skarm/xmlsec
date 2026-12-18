package transform_test

import (
	"testing"

	"github.com/skarm/xmlsec/transform"
)

type language10Case struct {
	id, positive, expected, boundary, alternate string
}

const xpath10Input = `<?pi top?><r xmlns:p="urn:p" xml:lang="en-US"><n xml:id="a" k="2">2<b>3</b><!--C--><?pi data?></n><n k="4">4</n><p:x>5</p:x></r>`

// Each row exercises both sides of a distinction in the corresponding clause.
// Return scalar values so comparisons do not depend on CLI node serialization.
func xpath10Cases() []language10Case {
	return []language10Case{
		{"CONVERSION", "/r/n/@k = true()", "true", "/r/n/@k = false()", "false"},
		{"CONTEXT", "count(/r/n[position()=last()])", "1", "count(/r/n[position()>last()])", "0"},
		{"2", "count(/r/n/b)", "1", "count(/n/b)", "0"},
		{"2.1", "count(/r/child::n[2]/attribute::k)", "1", "count(/r/child::n[2]/child::k)", "0"},
		{"2.2", "name(//b/ancestor::*[1])", "n", "name((//b/ancestor::*)[1])", "r"},
		{"2.3", "count(/r/*[namespace-uri()='urn:p'])", "1", "count(/r/x)", "0"},
		{"2.4", "string(/r/n[2]/@k)", "4", "count(/r/n[2][2])", "0"},
		{"2.5", "count(//b/../@k)", "1", "count(//b/./@k)", "0"},
		{"3", "(1+2)*3", "9", "1+2*3", "7"},
		{"3.1", "string((/r/n)[last()])", "4", "string((/r/n)[1])", "23"},
		{"3.2", "concat(true(),2,'!')", "true2!", "concat(false(),0,'?')", "false0?"},
		{"3.3", "count(//n | /r/n[1])", "2", "count(//n | //b)", "3"},
		{"3.4", "/r/n/@k != 2", "true", "not(/r/n/@k = 2)", "false"},
		{"3.5", "-5 mod 2", "-1", "5 mod -2", "1"},
		{"3.6", "string-length('a😀')", "2", "string-length('')", "0"},
		{"3.7", "count(/r/*) * 2", "6", "count(/r/*[2])", "1"},
		{"4", "sum(//n/@k)", "6", "sum(//missing)", "0"},
		{"4.1", "name(//n[last()]/@k)", "k", "name(/r/none)", ""},
		{"4.2", "substring('12345',0,3)", "12", "substring('12345',0 div 0,3)", ""},
		{"4.3", "count(//b[lang('EN')])", "1", "count(//b[lang('e')])", "0"},
		{"4.4", "round(-1.5)", "-1", "string(number('two'))", "NaN"},
		{"5", "string(/)", "2345", "count(/descendant::comment())", "1"},
		{"5.1", "count(/node())", "2", "count(/*)", "1"},
		{"5.2", "string(//n[1])", "23", "string(//n[1]/text())", "2"},
		{"5.2.1", "count(id('a a'))", "1", "count(id('4'))", "0"},
		{"5.3", "name(//b/../@k/..)", "n", "count(//@k/child::node())", "0"},
		{"5.4", "string(//b/namespace::p)", "urn:p", "count(//b/namespace::missing)", "0"},
		{"5.5", "string(//n/processing-instruction('pi'))", "data", "count(//n/processing-instruction('other'))", "0"},
		{"5.6", "string(//comment())", "C", "name(//comment())", ""},
		{"5.7", "count(//n[1]//text())", "2", "count(//n[1]/text())", "1"},
		{"6", "boolean(//n[@k=4])", "true", "boolean(//n[@k=3])", "false"},
		{"SECTION-1", "string(/r)", "a\nb", "string-length(/r)", "3"},
	}
}

func language10Input(id string, external bool) string {
	if id == "SECTION-1" {
		return xml11Input(external)
	}
	return xpath10Input
}

func xml11Input(external bool) string {
	// libxml2 lacks XML 1.1 line-end normalization. Supply its equivalent
	// XML 1.0 tree and independently assert the normalized string locally.
	if external {
		return "<r>a\nb</r>"
	}
	return "<?xml version=\"1.1\"?><r>a\u0085b</r>"
}

type language10Runner func(*testing.T, string, string) string

func checkLanguage10(t *testing.T, cases []language10Case, run language10Runner) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			for _, probe := range []struct{ name, program, want string }{{"positive", tc.positive, tc.expected}, {"boundary", tc.boundary, tc.alternate}} {
				t.Run(probe.name, func(t *testing.T) {
					if got := run(t, tc.id, probe.program); got != probe.want {
						t.Errorf("%s: got %q, want %q", probe.program, got, probe.want)
					}
				})
			}
		})
	}
}

func TestXPath10Clauses(t *testing.T) {
	checkLanguage10(t, xpath10Cases(), xpath10Runner(t))
}

func xpath10Runner(t *testing.T) language10Runner {
	t.Helper()
	e := engine(t, transform.Config{AllowXML11: true})
	return func(t *testing.T, id, expr string) string {
		d, err := e.Parse(t.Context(), []byte(language10Input(id, false)))
		if err != nil {
			t.Fatal(err)
		}
		result, err := query(t, e, expr, transform.XPath10).Evaluate(t.Context(), d, transform.XPathContext{})
		if err != nil {
			t.Fatal(err)
		}
		return text(t, result)
	}
}
