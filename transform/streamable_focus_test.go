package transform_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

const groupedStreamInput = `<feed xmlns="urn:feed" xmlns:p="urn:feed" source="ok">
 <g p:keep="yes"><row label="a"/><row/><other/><row label="b"/><row label="c"/></g>
 <g p:keep="no"><row label="x"/><row label="y"/></g>
 <g p:keep="yes"><row/><row label="d"/><row label="e"/></g>
 <g p:keep="yes"><row label="f"/></g>
</feed>`

const selectedGroups = "/f:feed[@source = 'ok']/f:g[boolean(@f:keep) and not(@f:keep='no')]/f:row"

func groupedStylesheet(filter string) string {
	return strings.Replace(forwardStreamStylesheet, "/f:feed/f:row", selectedGroups+filter, 1)
}

func TestGuaranteedStreamableSiblingFocus(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ filter, want string }{
		{"", "[a=;=;b=;c=;=;d=;e=;f=;]"},
		{"[2]", "[=;d=;]"},
		{"[0]", "[]"},
		{"[2][@label]", "[d=;]"},
		{"[@label][2]", "[b=;e=;]"},
		{"[@label][position() > 1][1]", "[b=;e=;]"},
		{"[position() le 2][@label][position() = 1]", "[a=;d=;f=;]"},
		{"[2 ge position() and @label]", "[a=;d=;f=;]"},
		{"[not(position() eq 1) or empty(@label)][1]", "[=;=;]"},
		{"[position() ne 2][2]", "[b=;e=;]"},
		{"[position() &lt; 2]", "[a=;=;f=;]"},
		{"[position() mod 2 = 1]", "[a=;b=;=;e=;f=;]"},
		{"[1 lt position() mod 3]", "[=;d=;]"},
		{"[position() = 2 to 3]", "[=;b=;d=;e=;]"},
		{"[2 to 3 = position()]", "[=;b=;d=;e=;]"},
		{"[position() != 1 to 2]", "[a=;=;b=;c=;=;d=;e=;f=;]"},
		{"[position() != 2 to 2]", "[a=;b=;c=;=;e=;f=;]"},
		{"[position() != 2 to 1]", "[]"},
		{"[position() mod 3 = 0 to 1]", "[a=;b=;c=;=;e=;f=;]"},
		{"[2 to 3 &lt; position()]", "[b=;c=;e=;]"},
		{"[position() &lt; 2 to 3]", "[a=;=;=;d=;f=;]"},
		{"[position() = 2 to 1]", "[]"},
		{"[3 &lt;= position()]", "[b=;c=;e=;]"},
	} {
		t.Run(tc.filter, func(t *testing.T) {
			t.Parallel()
			source := []byte(groupedStylesheet(tc.filter))
			sheet, err := e.CompileStreamableXSLT(t.Context(), source, transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			verify := func(t *testing.T) {
				t.Helper()
				var out bytes.Buffer
				n, err := sheet.Write(t.Context(), &out, strings.NewReader(groupedStreamInput), transform.StreamableOptions{})
				if err != nil || n != int64(len(tc.want)) || out.String() != tc.want {
					t.Fatalf("streamed = %q, %d, %v; want %q", out.String(), n, err, tc.want)
				}
			}
			verify(t)
			for _, name := range []string{"first", "second"} {
				t.Run(name, func(t *testing.T) { t.Parallel(); verify(t) })
			}
			style, err := e.CompileXSLT(t.Context(), source, transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			doc, err := e.Parse(t.Context(), []byte(groupedStreamInput))
			if err != nil {
				t.Fatal(err)
			}
			result, err := style.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}
			if string(result.Primary) != tc.want {
				t.Fatalf("tree output = %q, want %q", result.Primary, tc.want)
			}
		})
	}
}

func TestGuaranteedStreamableAncestorLimits(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	sheet, err := e.CompileStreamableXSLT(t.Context(), []byte(groupedStylesheet("[@label][2]")), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// The second group is excluded before grounding. The last row of
	// the third group remains the seventh candidate, including rejected rows.
	n, err := sheet.Write(t.Context(), &out, strings.NewReader(groupedStreamInput), transform.StreamableOptions{MaxRecords: 7})
	if !errors.Is(err, transform.ErrLimit) || out.String() != "[b=;e=;" || n != int64(out.Len()) {
		t.Fatal(n, out.String(), err)
	}
	out.Reset()
	rejected := strings.Replace(groupedStreamInput, `source="ok"`, `source="other"`, 1)
	if n, err := sheet.Write(t.Context(), &out, strings.NewReader(rejected), transform.StreamableOptions{MaxRecords: 1}); err != nil || n != 2 || out.String() != "[]" {
		t.Fatal(n, out.String(), err)
	}
	if _, err := sheet.Write(t.Context(), &out, strings.NewReader(rejected+"<bad>"), transform.StreamableOptions{}); err == nil {
		t.Fatal("skipped validation after rejecting root")
	}
}

func indexedStylesheet() string {
	return strings.Replace(forwardStreamStylesheet, "/f:feed/f:row", "/f:feed[1]/f:g[3]/f:row[@label][2]", 1)
}

func TestGuaranteedStreamableIndexedPrefix(t *testing.T) {
	t.Parallel()
	sheet, err := engine(t, transform.Config{}).CompileStreamableXSLT(t.Context(), []byte(indexedStylesheet()), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_, err = sheet.Write(t.Context(), &out, strings.NewReader(groupedStreamInput), transform.StreamableOptions{MaxRecords: 3})
	if err != nil || out.String() != "[e=;]" {
		t.Fatal(out.String(), err)
	}
}

func TestGuaranteedStreamableAncestorWork(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1000}})
	source := strings.Replace(forwardStreamStylesheet, "/f:feed/f:row", "/f:feed/f:g[@missing and @other]/f:row", 1)
	sheet, err := e.CompileStreamableXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(body string) (string, error) {
		var out bytes.Buffer
		_, err := sheet.Write(t.Context(), &out, strings.NewReader(`<feed xmlns="urn:feed">`+body+"</feed>"), transform.StreamableOptions{})
		return out.String(), err
	}
	if got, err := run("<g>" + strings.Repeat("<row/>", 340) + "</g>"); err != nil || got != "[]" {
		t.Fatal(got, err)
	}
	if got, err := run(strings.Repeat("<g><row/></g>", 340)); !errors.Is(err, transform.ErrLimit) || got != "[" {
		t.Fatal(got, err)
	}
}

const nestedStreamInput = `<feed xmlns="urn:feed">
 <batch><g><row label="wrong"/></g></batch>
 <batch ready="yes">
  <g open="1"/><g open="0"><row label="skip"/></g><g open="1"><row label="a"/><row label="b"/></g>
  <g open="1"><row label="c"/></g>
 </batch>
 <batch ready="yes"><g open="1"><row label="d"/></g><g open="1"><row label="e"/><row label="f"/></g></batch>
</feed>`

const selectedPrefix = "/f:feed[1]/f:batch[@ready][position() le 2]/f:g[@open='1'][2]/f:row"

func focusStyle(selection string) string {
	style := strings.Replace(forwardStreamStylesheet, "/f:feed/f:row", selection, 1)
	if strings.HasPrefix(selection, "copy-of(") {
		style = strings.Replace(style, "copy-of(.)", ".", 1)
	}
	return style
}

func TestGuaranteedStreamablePrefixChains(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ selection, want string }{
		{selectedPrefix, "[a=;b=;e=;f=;]"},
		{"/f:feed/f:batch[position() = 2 to 3]/f:g[@open='1'][position() mod 2 = 0]/f:row[1]", "[a=;e=;]"},
		{selectedPrefix + "[2]", "[b=;f=;]"},
		{"/f:feed/f:batch[2][@ready]/f:g[2][@open='1']/f:row", "[]"},
		{"/f:feed/f:batch[2][@ready]/f:g[@open='1'][2]/f:row", "[a=;b=;]"},
		{"/f:feed/f:batch[@ready and position() gt 1][2]/f:g[position() gt 1][1]/f:row", "[e=;f=;]"},
		{"/f:feed/f:batch[0]/f:g/f:row", "[]"},
		{"copy-of(" + selectedPrefix + ")", "[a=;b=;e=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[position() = last()-2 to last()-1]", "[b=;e=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-2 to last() = position()]", "[b=;e=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[position() = last() to last()-1]", "[]"},
		{"copy-of(" + selectedPrefix + ")[position() != last()-1 to last()]", "[a=;b=;e=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[position() > last()-2 to last()-1]", "[e=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-position() le 1]", "[e=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[1 lt last()-position()]", "[a=;b=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-position() = 1 to 2]", "[b=;e=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-position() eq 0 or position() eq 1]", "[a=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-position() eq 1][last()]", "[e=;]"},
		{"copy-of(" + selectedPrefix + ")[position() eq 1 or position() eq last()]", "[a=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[position() ne last() and @label!='b']", "[a=;e=;]"},
		{"copy-of(" + selectedPrefix + ")[position() ge last()-2 and position() mod 2 = 0]", "[b=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[not(position() eq last() or last()-2 eq position())]", "[a=;e=;]"},
		{"copy-of(" + selectedPrefix + ")[position() ge last()-7 and position() lt last()-1]", "[a=;b=;]"},
		{"copy-of(" + selectedPrefix + ")[position() eq last() or @label='a'][last()-1]", "[a=;]"},
		{"copy-of(" + selectedPrefix + ")[position() eq last() or @label='a'][position() eq 2 and position() eq last()]", "[f=;]"},
		{"copy-of(" + selectedPrefix + ")[@label!='b'][position() eq 2 or position() eq last()]", "[e=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-2]", "[b=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-1][last()]", "[e=;]"},
		{"copy-of(" + selectedPrefix + ")[position() ne last()][last()-1]", "[b=;]"},
		{"copy-of(" + selectedPrefix + ")[position() ge last()-2][position() ne 2][last()]", "[f=;]"},
		{"copy-of(" + selectedPrefix + ")[last()][last()-1]", "[]"},
		{"copy-of(" + selectedPrefix + ")[position() ge last()-4][position() le last()-1][last()]", "[e=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-7]", "[]"},
		{"copy-of(" + selectedPrefix + ")[2]", "[b=;]"},
		{"copy-of(" + selectedPrefix + ")[position() != last()-1]", "[a=;b=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[position() le last()-2]", "[a=;b=;]"},
		{"copy-of(" + selectedPrefix + ")[last()-2 lt position()]", "[e=;f=;]"},
		{"copy-of(" + selectedPrefix + ")[position() ge last()-2][2]", "[e=;]"},
		{"copy-of(" + selectedPrefix + ")[position() mod 2 = 0][last()-1]", "[b=;]"},
		{"copy-of(" + selectedPrefix + ")[@label!='b'][last()-1][@label='e']", "[e=;]"},
		{"copy-of(" + selectedPrefix + ")[position() ne last()-2][position() ge 2][1]", "[e=;]"},
		{"copy-of(" + selectedPrefix + ")[last()]", "[f=;]"},
		{"copy-of(" + selectedPrefix + "[2])[position() ne last()]", "[b=;]"},
		{"copy-of(" + selectedPrefix + ")[position() &lt; last()]", "[a=;b=;e=;]"},
		{"copy-of(" + selectedPrefix + ")[last() > position()]", "[a=;b=;e=;]"},
		{"copy-of(" + selectedPrefix + ")[last() eq position()]", "[f=;]"},
		{"copy-of(" + selectedPrefix + "[3])[last()]", "[]"},
		{"copy-of(/f:feed/f:batch[1]/f:g/f:row)[position()!=last()]", "[]"},
	} {
		t.Run(tc.selection, func(t *testing.T) {
			t.Parallel()
			source := []byte(focusStyle(tc.selection))
			options := transform.XSLTOptions{CheckStreamability: true}
			sheet, err := e.CompileStreamableXSLT(t.Context(), source, options)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			n, err := sheet.Write(t.Context(), &out, strings.NewReader(nestedStreamInput), transform.StreamableOptions{})
			if err != nil || n != int64(out.Len()) || out.String() != tc.want {
				t.Fatal(out.String(), n, err)
			}
			normal, err := e.CompileXSLT(t.Context(), source, options)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := e.Parse(t.Context(), []byte(nestedStreamInput))
			if err != nil {
				t.Fatal(err)
			}
			result, err := normal.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil || !bytes.Equal(result.Primary, out.Bytes()) {
				t.Fatal(result, err)
			}
		})
	}
}

func TestGuaranteedStreamableTerminalLimits(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})
	const selected = "copy-of(/f:feed/f:row[@label])"
	sheet, err := e.CompileStreamableXSLT(t.Context(), []byte(focusStyle(selected+"[last()]")), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}
	const start = `<feed xmlns="urn:feed"><row label="a"><n>1</n></row>`
	const end = `<row label="z"/><row/></feed>`
	for _, tc := range []struct {
		name, input string
		opt         transform.StreamableOptions
		want        string
	}{
		{"many siblings", start + strings.Repeat(`<row label="middle"/>`, 2000) + end, transform.StreamableOptions{}, "[z=;]"},
		{"candidate bound", start + end, transform.StreamableOptions{MaxRecords: 2}, "["},
		{"input bound", start + end, transform.StreamableOptions{MaxInputBytes: int64(len(start))}, "["},
		{"late error", start + end + "<bad>", transform.StreamableOptions{}, "["},
		{"empty sequence", `<feed xmlns="urn:feed"><row/></feed>`, transform.StreamableOptions{}, "[]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			n, err := sheet.Write(t.Context(), &out, strings.NewReader(tc.input), tc.opt)
			if (tc.want == "[") != (err != nil) || n != int64(out.Len()) || out.String() != tc.want {
				t.Fatal(out.String(), n, err)
			}
			if (tc.opt.MaxRecords != 0 || tc.opt.MaxInputBytes != 0) && !errors.Is(err, transform.ErrLimit) {
				t.Fatal(err)
			}
		})
	}

	// The first row can be emitted as soon as the second accepted row is
	// available. Reading the rest before that write fails the source.
	except, err := e.CompileStreamableXSLT(t.Context(), []byte(focusStyle(selected+"[position() ne last()]")), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	src := &streamProgressReader{prefix: strings.NewReader(start + `<row/><row label="b"/>`), rest: strings.NewReader(end)}
	n, err := except.Write(t.Context(), src, src, transform.StreamableOptions{})
	if err != nil || n != int64(len("[a=1;b=;]")) {
		t.Fatal(n, err)
	}
}

func TestGuaranteedStreamableTailWork(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1000}})
	const copies = "copy-of(/f:feed/f:row)"
	input := `<feed xmlns="urn:feed">` + strings.Repeat("<row/>", 340) + "</feed>"
	for _, test := range []struct {
		filter  string
		limited bool
	}{
		{"[@missing][position() eq last()]", false},
		{"[@missing and position() eq last()]", true},
	} {
		sheet, err := e.CompileStreamableXSLT(t.Context(), []byte(focusStyle(copies+test.filter)), transform.XSLTOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		_, err = sheet.Write(t.Context(), &out, strings.NewReader(input), transform.StreamableOptions{})
		if test.limited {
			if !errors.Is(err, transform.ErrLimit) || out.String() != "[" {
				t.Fatal(test.filter, out.String(), err)
			}
		} else if err != nil || out.String() != "[]" {
			t.Fatal(test.filter, out.String(), err)
		}
	}
}

func TestGuaranteedStreamableTailProgress(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const selection = "copy-of(/f:feed/f:row)[position() eq 1 or (last()-position() eq 0 and @label)]"
	sheet, err := e.CompileStreamableXSLT(t.Context(), []byte(focusStyle(selection)), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const first = `<feed xmlns="urn:feed"><row label="a"><n>1</n></row><row/>`
	rest := strings.Repeat(`<row label="middle"/>`, 100) + `<row label="z"/></feed>`
	src := &streamProgressReader{prefix: strings.NewReader(first), rest: strings.NewReader(rest)}
	n, err := sheet.Write(t.Context(), src, src, transform.StreamableOptions{})
	if err != nil || n != int64(len("[a=1;z=;]")) {
		t.Fatal(n, err)
	}
	var out bytes.Buffer
	_, err = sheet.Write(t.Context(), &out, strings.NewReader(first+rest+"<bad>"), transform.StreamableOptions{})
	if err == nil || out.String() != "[a=1;" {
		t.Fatal("unverified tail emitted", out.String(), err)
	}
}

func TestGuaranteedStreamableCopyWindow(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const copies = "copy-of(/f:feed/f:row)"
	for _, filter := range []string{
		"[last()-8]",
		"[last()-position() eq 8]",
		"[position() = last()-8 to last()]",
		"[last()-position() = 0 to 8]",
		"[position() eq last()-2 to last()]",
		"[last() and @label]",
		"[not(last()-1)]",
		"[position() eq last()-7 or @label][last()]",
		"[position() eq last()-8 or @label]",
		"[last()-7][last()]",
		"[position() le last()-9999999999999999999999999999]",
		"[last()-position()]",
		"[last()-1.5]",
		"[f:last()-1]",
	} {
		if _, err := e.CompileStreamableXSLT(t.Context(), []byte(focusStyle(copies+filter)), transform.XSLTOptions{}); !errors.Is(err, transform.ErrUnsupported) {
			t.Errorf("filter %s: %v", filter, err)
		}
	}
	sheet, err := e.CompileStreamableXSLT(t.Context(), []byte(focusStyle(copies+"[@label][last()-7]")), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	input := `<feed xmlns="urn:feed">` + strings.Repeat(`<row label="old"/>`, 100) + `<row label="first"/>` + strings.Repeat(`<row/><row label="next"/>`, 7) + `</feed>`
	for _, suffix := range []string{"", "<bad>"} {
		t.Run("reuse", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			n, err := sheet.Write(t.Context(), &out, strings.NewReader(input+suffix), transform.StreamableOptions{})
			want := "[first=;]"
			if suffix != "" {
				want = "["
			}
			if (suffix == "") != (err == nil) || out.String() != want || n != int64(out.Len()) {
				t.Fatal(out.String(), n, err)
			}
		})
	}
}
