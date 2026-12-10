package xslt

import (
	"context"
	"io"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

// JSON serialization does not normalize sequences into arrays (SER31 §9).
// The same cardinality rules apply to the result and every map/array member.
func writeJSONItems(ctx context.Context, w io.Writer, seq xdm.Sequence, out *OutputDef, depth int) error {
	const errCodeSERE0023 = "SERE0023"

	item, empty, valid := xpath.JSONSequenceItem(seq)
	if !valid {
		return dynamicError(errCodeSERE0023, "JSON serialization requires at most one item")
	}

	if empty {
		return writeFullString(w, xpath.JSONNull)
	}

	return writeJSONItem(ctx, w, item, out, depth)
}

func writeJSONItem(ctx context.Context, w io.Writer, item xdm.Item, out *OutputDef, depth int) error {
	const (
		errCodeSERE0020 = "SERE0020"
		errCodeSERE0021 = "SERE0021"
	)

	if err := xpath.ChargeJSONItem(ctx, depth); err != nil {
		return err
	}

	switch v := item.(type) {
	case xdm.MapItem:
		return writeJSONMap(ctx, w, v, out, depth)
	case xdm.ArrayItem:
		return writeJSONArray(ctx, w, v, out, depth)
	case xdm.NodeItem:
		method := lexicon.MethodXML
		if out != nil && out.JSONNodeOutputMethod != "" {
			method = out.JSONNodeOutputMethod
		}

		var (
			charMap   map[rune]string
			form      string
			canEncode func(rune) bool
		)

		if out != nil {
			charMap, form, canEncode = out.ResolvedCharMap, out.NormalizationForm, out.canEncode
		}

		return xpath.WriteJSONNode(ctx, w, v, method, charMap, form, canEncode)
	case xdm.AtomicValue:
		text, quoted, err := xpath.JSONAtomicText(v)
		if err != nil {
			return err
		}

		if quoted {
			return writeJSONString(ctx, w, text, out)
		}

		if xpath.IsNonFiniteJSONNumber(text) || text == lexicon.FloatPosINF {
			return dynamicError(errCodeSERE0020, "cannot serialize NaN or infinity as JSON")
		}

		return writeFullString(w, text)
	default:
		return dynamicError(errCodeSERE0021, "cannot serialize %T as JSON", item)
	}
}

func writeJSONString(ctx context.Context, w io.Writer, value string, out *OutputDef) error {
	var (
		charMap   map[rune]string
		form      string
		canEncode func(rune) bool
	)

	if out != nil {
		charMap, form = out.ResolvedCharMap, out.NormalizationForm
		canEncode = out.canEncode
	}

	return xpath.WriteJSONString(ctx, w, value, charMap, form, canEncode)
}

func writeJSONMap(ctx context.Context, w io.Writer, v xdm.MapItem, out *OutputDef, depth int) error {
	if err := writeFullString(w, "{"); err != nil {
		return err
	}

	first := true
	seen := make(xpath.JSONNames, v.Size())

	err := v.ForEachView(func(key xdm.AtomicValue, value xdm.Sequence) error {
		if !first {
			if err := writeFullString(w, ","); err != nil {
				return err
			}
		}

		first = false

		text, err := xpath.AtomicToString(key)
		if err != nil {
			return err
		}

		if seen.Add(text) && (out == nil || !out.AllowDuplicateNames) {
			return dynamicError(lexicon.ErrSERE0022, "duplicate key %q in JSON output", text)
		}

		if err := writeJSONString(ctx, w, text, out); err != nil {
			return err
		}

		if err := writeFullString(w, ":"); err != nil {
			return err
		}

		return writeJSONItems(ctx, w, value, out, depth+1)
	})
	if err != nil {
		return err
	}

	return writeFullString(w, "}")
}

func writeJSONArray(ctx context.Context, w io.Writer, v xdm.ArrayItem, out *OutputDef, depth int) error {
	if err := writeFullString(w, "["); err != nil {
		return err
	}

	for i, value := range v.MembersView() {
		if i > 0 {
			if err := writeFullString(w, ","); err != nil {
				return err
			}
		}

		if err := writeJSONItems(ctx, w, value, out, depth+1); err != nil {
			return err
		}
	}

	return writeFullString(w, "]")
}
