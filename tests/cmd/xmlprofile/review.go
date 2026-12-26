package main

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

// Match every recorded exception, including the actual probe result for
// cases without a publisher verdict. A repeated catalog entry consumes a
// separate occurrence. The success digests cover the ordered first eight
// xsd TSV columns, excluding platform-specific diagnostic messages.
type catalogReview struct {
	pending map[string]int
	matches map[string]hash.Hash
	counts  map[string]int
}

func readReview(files fs.FS) (*catalogReview, error) {
	r := &catalogReview{pending: map[string]int{}, matches: map[string]hash.Hash{edition10: sha256.New(), edition11: sha256.New()}, counts: map[string]int{}}

	for _, name := range []string{"xsd-open-cases.tsv", "xsd-skipped.tsv"} {
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}

		rows := csv.NewReader(strings.NewReader(string(data)))
		rows.Comma = '\t'

		fields := 8
		if name == "xsd-open-cases.tsv" {
			fields = 13
		}

		rows.FieldsPerRecord = fields

		records, err := rows.ReadAll()
		if err != nil {
			return nil, err
		}

		if len(records) < 2 {
			return nil, fmt.Errorf("empty review %s", name)
		}

		for _, row := range records[1:] {
			r.pending[reviewKey(row)]++
		}
	}

	return r, nil
}

func reviewKey(row []string) string {
	if len(row) == 8 {
		return strings.Join([]string{row[6], strings.Join(row[:6], "\t"), row[7]}, "\t")
	}

	probe := row[7]
	if row[0] == inputError {
		switch row[12] {
		case "malformed XML instance":
			probe = "instance XML"
		case "malformed hint target":
			probe = "schema XML"
		default:
			probe = "schema compilation"
		}
	}

	return strings.Join(row[:7], "\t") + "\t" + probe
}

func reviewProbe(o observation) string {
	switch o.status {
	case inputError:
		switch {
		case errors.Is(o.err, document.ErrMalformed):
			if o.reason == "" {
				return "instance XML"
			}

			return "schema XML"
		case errors.Is(o.err, xsd.ErrSchema) && !assessmentBlocked(o.err):
			return "schema compilation"
		default:
			return "unexpected input failure"
		}
	case skipped:
		return "blocked"
	case "unassessed":
		return "no declaration"
	case "unscored":
		if strings.HasSuffix(o.reason, " / skip") && o.err == nil {
			return "blocked"
		}

		if strings.HasSuffix(o.reason, " / input") && errors.Is(o.err, fs.ErrNotExist) {
			return inputError
		}
	}

	if o.err != nil {
		return "invalid"
	}

	return accepted
}

func (r *catalogReview) observe(o observation, w io.Writer) error {
	h := r.matches[o.edition]
	if h == nil {
		return fmt.Errorf("unknown edition %q", o.edition)
	}

	r.counts[o.edition+" "+o.status]++
	if o.status == "ok" {
		_, _ = fmt.Fprintln(h, strings.Join([]string{o.status, o.edition, o.ref, o.entry.Name, o.want, o.href, o.reason, o.entry.Current.Status}, "\t"))
		return nil
	}

	if o.want == "" {
		o.want = "-"
	}

	detail := o.reason
	if o.status == disagreement || o.status == inputError {
		detail = o.entry.Current.Status
		if detail == "" {
			detail = "-"
		}
	}

	key := strings.Join([]string{o.status, o.edition, o.ref, o.entry.Name, o.want, o.href, detail, reviewProbe(o)}, "\t")
	if r.pending[key] == 0 {
		return fmt.Errorf("unreviewed observation %s", key)
	}

	r.pending[key]--
	_, err := fmt.Fprintln(w, key)

	return err
}

func (r *catalogReview) finish() error {
	for row, n := range r.pending {
		if n != 0 {
			return fmt.Errorf("missing %d observations of %s", n, row)
		}
	}

	for edition, want := range map[string]string{
		edition10: "d32c7065fb934d2206fd29ac319dd5c253d34ca84c13966f0e09ee1d28f770fd",
		edition11: "ca0ea06314c431850a5c67940b316b8c29779a4212ec42ed3234f1e6fc98f0a3",
	} {
		got := hex.EncodeToString(r.matches[edition].Sum(nil))
		if got != want {
			return fmt.Errorf("XSD %s matched rows changed, got %s, want %s", edition, got, want)
		}
	}

	return nil
}

func (s suite) review(ctx context.Context, files fs.FS, w io.Writer) (map[string]int, error) {
	r, err := readReview(files)
	if err != nil {
		return nil, err
	}

	var mismatch error

	err = s.schemas(ctx, func(o observation) {
		if mismatch == nil {
			mismatch = r.observe(o, w)
		}
	})
	if err != nil || mismatch != nil {
		return nil, errors.Join(err, mismatch)
	}

	return r.counts, r.finish()
}
