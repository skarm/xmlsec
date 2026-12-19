package xmldsig_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig"
)

func ExampleVerify_untrustedResponse() {
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	input, err := document.Parse(ctx, []byte(`<order ID="o1"/>`), document.DefaultLimits())
	if err != nil {
		log.Fatal(err)
	}
	signed, err := xmldsig.SignEnveloped(ctx, input, key, xmldsig.SignOptions{})
	if err != nil {
		log.Fatal(err)
	}

	// The server supplies the trusted key and expected document type.
	// Keep the cause of failure private even if verification fails before hashing.
	accepted := func(doc *document.Document, expected document.Name) bool {
		_, err := xmldsig.Verify(ctx, doc, &key.PublicKey, xmldsig.VerifyOptions{ExpectedRoot: expected})
		return err == nil
	}
	order := document.Name{Local: "order"}
	fmt.Println(accepted(signed, order))
	fmt.Println(accepted(input, order))
	fmt.Println(accepted(signed, document.Name{Local: "invoice"}))
	// Output:
	// true
	// false
	// false
}
