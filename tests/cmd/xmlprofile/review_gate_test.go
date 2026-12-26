package main

import (
	"errors"
	"io"
	"os"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

func TestReviewChanges(t *testing.T) {
	r, err := readReview(os.DirFS("../../../docs"))
	if err != nil {
		t.Fatal(err)
	}
	o := observation{status: inputError, edition: edition10, ref: "sunMeta/Wildcard.testSet", want: "invalid", href: "../sunData/Wildcard/psContents/psContents00201m/psContents00201m1_n.xml"}
	o.entry.Name = "Negative"
	o.entry.Current.Status = "accepted"
	for _, failure := range []error{os.ErrNotExist, xsd.ErrSchema, document.ErrLimit} {
		o.err = failure
		if r.observe(o, io.Discard) == nil {
			t.Fatal("unexpected failure treated as malformed XML", failure)
		}
	}
	o.err = document.ErrMalformed
	if err := r.observe(o, io.Discard); err != nil {
		t.Fatal(err)
	}
	if r.observe(o, io.Discard) == nil {
		t.Fatal("duplicate observation accepted")
	}
	if r.finish() == nil {
		t.Fatal("missing observations accepted")
	}
	clear(r.pending)
	if r.finish() == nil {
		t.Fatal("empty catalog accepted")
	}
}

func TestReviewProbeChanges(t *testing.T) {
	r, err := readReview(os.DirFS("../../../docs"))
	if err != nil {
		t.Fatal(err)
	}
	o := observation{status: "unscored", edition: edition11, ref: "msMeta/Additional_w3c.xml", want: "indeterminate", reason: "indeterminate", href: "../msData/additional/adhocAddC002.xsd"}
	o.entry.Name = "addC002"
	o.err = xsd.ErrSchema
	if r.observe(o, io.Discard) == nil {
		t.Fatal("changed probe result accepted")
	}
	o.err = nil
	if err := r.observe(o, closedOutput{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

type closedOutput struct{}

func (closedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
