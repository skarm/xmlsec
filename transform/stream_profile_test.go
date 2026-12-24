package transform_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

const groupRows = `<xsl:for-each-group select="/r/v" group-adjacent="@k">
 <xsl:value-of select="concat(current-grouping-key(), ':', sum(current-group()/@n), ';')"/>
</xsl:for-each-group>`

func streamHosts() map[string]string {
	return map[string]string{
		"principal": sheet(version30, `<xsl:mode streamable="yes"/><xsl:template match="/">`+groupRows+`</xsl:template>`),
		"source":    sheet(version30, `<xsl:template name="start"><xsl:source-document streamable="yes" href="input.xml">`+groupRows+`</xsl:source-document></xsl:template>`),
		"merge": sheet(version30, `<xsl:template name="start"><xsl:merge>
   <xsl:merge-source for-each-source="'input.xml'" select="/r/v" streamable="yes"><xsl:merge-key select="xs:integer(@k)"/></xsl:merge-source>
   <xsl:merge-action><xsl:value-of select="concat(current-merge-key(), ':', sum(current-merge-group()/@n), ';')"/></xsl:merge-action>
  </xsl:merge></xsl:template>`),
	}
}

func streamRows() (string, string) {
	var data, want strings.Builder
	data.WriteString("<r>")
	for i := 1; i <= 180; i++ {
		fmt.Fprintf(&data, `<v k="%d" n="%d"/><ignored><v k="0" n="99"/></ignored><v k="%d" n="-1"/>`, i, i*2, i)
		fmt.Fprintf(&want, "%d:%d;", i, i*2-1)
	}
	data.WriteString("</r>")
	return data.String(), want.String()
}

func runStreamHost(t *testing.T, host, style, input string) (string, error) {
	t.Helper()
	const uri = "https://example.test/input.xml"
	reads := 0
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 384}, Resolver: transform.ResolverFunc(func(_ context.Context, s string) (io.ReadCloser, error) {
		reads++
		if s != uri || reads > 1 {
			return nil, fmt.Errorf("unexpected read %d of %q", reads, s)
		}
		return io.NopCloser(strings.NewReader(input)), nil
	})})
	if _, err := e.Parse(t.Context(), []byte(input)); !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("grounded control: %v", err)
	}
	s, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/style.xsl", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	var result *transform.Result
	if host == "principal" {
		result, err = s.ExecuteStream(t.Context(), strings.NewReader(input), uri, transform.XSLTContext{})
	} else {
		result, err = s.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, DisallowStreamedResourceFallback: true})
		if err == nil && (!result.StreamedSourceDocument() || reads != 1) {
			t.Fatalf("stream completion not observed, reads %d", reads)
		}
	}
	if err != nil {
		return "", err
	}
	out, err := result.Serialize(t.Context())
	if err != nil {
		return "", err
	}
	return string(out.Primary), nil
}

func TestBoundedStreamHosts(t *testing.T) {
	input, want := streamRows()
	for host, style := range streamHosts() {
		t.Run(host, func(t *testing.T) {
			got, err := runStreamHost(t, host, style, input)
			if err != nil || got != want {
				t.Fatalf("result %q, %v", got, err)
			}
			if got, err = runStreamHost(t, host, style, input+"<tail/>"); err == nil || got != "" {
				t.Fatalf("malformed tail accepted: %v", err)
			}
		})
	}
	unsorted := strings.Replace(input, `k="180"`, `k="0"`, 1)
	_, err := runStreamHost(t, "merge", streamHosts()["merge"], unsorted)
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTDE2220" {
		t.Fatalf("late merge inversion %v", err)
	}
}
