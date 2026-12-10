package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

const (
	cliMaxConfigBytes = 4 << 20
	cliMaxConfigDepth = 256
)

func readJSONFile(ctx context.Context, path string, target any) error {
	if path == "" || path == stdioPath {
		return usageError("configuration must be a trusted local JSON file")
	}

	raw, err := readInputContext(ctx, path, nil, cliMaxConfigBytes)
	if err != nil {
		return err
	}

	return decodeJSON(raw, target)
}

func decodeJSON(raw []byte, target any) error {
	// Bound nesting and reject exact duplicates even inside custom JSON unmarshaling.
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := uniqueJSON(d, 0); err != nil {
		return err
	}

	// The in-memory decoder must report its exact end-of-input sentinel.
	if _, err := d.Token(); err != io.EOF {
		return errors.New("configuration must contain exactly one JSON value")
	}

	// Keep legacy field matching while rejecting different names that map to
	// the same struct field. Map keys still use their exact spelling.
	return jsonv2.Unmarshal(raw, target, json.DefaultOptionsV1(), jsontext.AllowDuplicateNames(false), jsonv2.RejectUnknownMembers(true))
}

func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > cliMaxConfigDepth {
		return errors.New("JSON nesting exceeds 256")
	}

	t, err := d.Token()
	if err != nil {
		return err
	}

	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}

	switch delim {
	case '{':
		seen := map[string]struct{}{}

		for d.More() {
			t, err := d.Token()
			if err != nil {
				return err
			}

			key, ok := t.(string)
			if !ok {
				return errors.New("invalid JSON key")
			}

			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON key %q", key)
			}

			seen[key] = struct{}{}

			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}

	_, err = d.Token()

	return err
}
