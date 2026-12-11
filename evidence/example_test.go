package evidence_test

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/skarm/xmlsec/evidence"
)

func ExampleNewStore() {
	store, err := evidence.NewStore("", 1<<20)
	if err != nil {
		panic(err)
	}
	defer store.Close()
	// Store the exact untrusted bytes; authenticate them separately on replay.
	record, err := store.PutReader(context.Background(), evidence.CRL, strings.NewReader("untrusted CRL bytes"), evidence.Provenance{}, 1<<20)
	if err != nil {
		panic(err)
	}
	defer record.Close()
	reader, err := record.Open(context.Background())
	if err != nil {
		panic(err)
	}
	defer reader.Close()
	n, err := io.Copy(io.Discard, reader)
	if err != nil {
		panic(err)
	}

	fmt.Println(record.Kind(), n)
	// Output: crl 19
}
