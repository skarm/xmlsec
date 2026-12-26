//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
	"github.com/skarm/xmlsec/saml/protocol"
	"github.com/skarm/xmlsec/saml/replay"
)

func compileAuthorityOracle(t *testing.T, f *interopFixture, cp string, extra ...string) {
	t.Helper()
	args := make([]string, 0, 6+len(extra))
	args = append(args, "-cp", cp, "-d", f.work,
		filepath.Join(f.root, "tests/interop/testdata/OpenSAMLAuthorityOracle.java"),
		filepath.Join(f.root, "tests/interop/testdata/OpenSAMLMapping.java"))
	command(t, f, true, nil, "javac", append(args, extra...)...)
}

func TestOpenSAMLAuthorityContracts(t *testing.T) {
	selected(t, "opensaml")
	f := newInteropFixture(t)
	_ = openSAMLOracle(t, f)
	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	compileAuthorityOracle(t, f, cp)
	oracle := func(t *testing.T, args ...string) {
		t.Helper()
		command(t, f, true, nil, "java", append([]string{"-Dlogback.configurationFile=" + filepath.Join(f.work, "oracle-logback.xml"), "-cp", cp, "OpenSAMLAuthorityOracle"}, args...)...)
	}
	key := generateKey(t, f.work, nameRSASHA256)
	signer := protocol.SigningKey{Key: key.signer}
	keys := []crypto.PublicKey{key.signer.Public()}
	at := time.Now().UTC()
	const requester, authority, endpoint = "https://requester.test/entity", "https://authority.test/entity", "https://authority.test/soap"
	t.Run("TargetOnlyMapping", func(t *testing.T) { testTargetOnlyMapping(t, f, oracle) })
	for _, kind := range []string{"AuthnQuery", "AttributeQuery", "AuthzDecisionQuery", "AssertionIDRequest", "NameIDMappingRequest"} {
		t.Run(kind, func(t *testing.T) {
			queryPath := filepath.Join(f.work, "independent-query.xml")
			oracle(t, "query", kind, key.private, key.certificate, queryPath, requester, endpoint, at.Format(time.RFC3339Nano))
			d, err := document.Parse(t.Context(), read(t, queryPath), document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			o := protocol.ExchangeOptions{Issuer: requester, Destination: endpoint, At: at, Binding: metadata.SOAP}
			var q protocol.Query
			var mapping protocol.NameIDMappingRequest
			if kind == "NameIDMappingRequest" {
				wrong := o
				wrong.Destination = "https://other.test/mapping"
				if _, err := protocol.VerifyNameIDMappingRequest(t.Context(), d, keys, wrong); err == nil {
					t.Fatal("wrong mapping endpoint")
				}
				v, err := protocol.VerifyNameIDMappingRequest(t.Context(), d, keys, o)
				if err != nil {
					t.Fatal(err)
				}
				mapping = v.Request()
				d, err = protocol.SignNameIDMappingRequest(t.Context(), mapping, signer)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				v, err := protocol.VerifyQuery(t.Context(), d, keys, o)
				if err != nil {
					t.Fatal(err)
				}
				q = v.Query()
				d, err = protocol.SignQuery(t.Context(), q, signer)
				if err != nil {
					t.Fatal(err)
				}
			}
			ours := write(t, filepath.Join(f.work, "go-query.xml"), xmlBytes(t, d))
			oracle(t, "verify", ours, key.public)
			responsePath := filepath.Join(f.work, "independent-response.xml")
			oracle(t, "response", ours, key.private, key.certificate, responsePath, authority, at.Format(time.RFC3339Nano))
			raw := read(t, responsePath)
			response, err := document.Parse(t.Context(), raw, document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			requestID, _ := d.Root().Attribute(document.Name{Local: "ID"})
			options := protocol.ExchangeOptions{Issuer: authority, ExpectedRequestID: requestID, At: at, Binding: metadata.SOAP}
			if kind == "NameIDMappingRequest" {
				wrong := options
				wrong.ExpectedRequestID = "_wrong"
				if _, err := protocol.VerifyNameIDMappingResponse(t.Context(), response, keys, wrong); err == nil {
					t.Fatal("uncorrelated mapping")
				}
				v, err := protocol.VerifyNameIDMappingResponse(t.Context(), response, keys, options)
				if err != nil {
					t.Fatal(err)
				}
				other := mapping.Policy
				other.SPNameQualifier = "https://other.test/entity"
				if protocol.CheckMappedPolicy(t.Context(), v.Identifier(), other) == nil {
					t.Fatal("cross-federation mapping")
				}
				if err = protocol.CheckMappedPolicy(t.Context(), v.Identifier(), mapping.Policy); err != nil {
					t.Fatal(err)
				}
				response, err = protocol.SignNameIDMappingResponse(t.Context(), protocol.NameIDMappingResponse{MessageHeader: protocol.MessageHeader{Issuer: authority, IssueInstant: at}, InResponseTo: mapping.ID, Identifier: v.Identifier()}, signer)
				if err != nil {
					t.Fatal(err)
				}
				input, _ := protocol.NameIDDocument(t.Context(), mapping.NameID)
				failure, err := protocol.SignNameIDMappingResponse(t.Context(), protocol.NameIDMappingResponse{MessageHeader: protocol.MessageHeader{Issuer: authority, IssueInstant: at}, InResponseTo: mapping.ID, Status: protocol.Status{Code: protocol.Requester, Subcodes: []string{protocol.UnknownPrincipal}}, Identifier: input}, signer)
				if err != nil {
					t.Fatal(err)
				}
				oracle(t, "verify", write(t, filepath.Join(f.work, "go-error.xml"), xmlBytes(t, failure)), key.public)
			} else {
				v, err := protocol.VerifyQueryResponse(t.Context(), response, keys, q, protocol.QueryResponseOptions{ExchangeOptions: options, Audience: requester})
				if err != nil {
					t.Fatal(err)
				}
				want := 2
				if kind == "AssertionIDRequest" {
					want = 1
				}
				if len(v.Assertions()) != want {
					t.Fatal("independent assertion count")
				}
				empty, err := protocol.SignQueryResponse(t.Context(), protocol.QueryResponse{MessageHeader: protocol.MessageHeader{Issuer: authority, IssueInstant: at}, InResponseTo: q.ID}, signer)
				if err != nil {
					t.Fatal(err)
				}
				oracle(t, "verify", write(t, filepath.Join(f.work, "go-empty.xml"), xmlBytes(t, empty)), key.public)
				verified := v.Assertions()
				wrong := q
				switch kind {
				case "AuthnQuery":
					wrong.SessionIndex = "other-session"
				case "AttributeQuery":
					wrong.Attributes = []*document.Document{xmlDoc(t, []byte(`<saml:Attribute xmlns:saml="`+protocol.AssertionNamespace+`" Name="another"/>`))}
					if !bytes.Contains(raw, []byte("InclusiveNamespaces")) {
						t.Errorf("peer emitted no prefix list")
					}
					modified := bytes.ReplaceAll(raw, []byte(`http://www.w3.org/2001/XMLSchema"`), []byte(`urn:other:type"`))
					if bytes.Equal(raw, modified) {
						t.Fatal("missing XML Schema type")
					}
					if _, err := protocol.VerifyQueryResponse(t.Context(), xmlDoc(t, modified), keys, q, protocol.QueryResponseOptions{ExchangeOptions: options, Audience: requester}); err == nil {
						t.Fatal("modified type namespace accepted")
					}
				case "AuthzDecisionQuery":
					wrong.Resource = "urn:other:resource"
				case "AssertionIDRequest":
					wrong.AssertionIDs = []string{"_other"}
				}
				if err := protocol.MatchQueryResponse(t.Context(), wrong, verified, protocol.QueryMatchOptions{}); err == nil {
					t.Fatal("result disclosed for mismatched query")
				}
				if q.Subject != nil {
					wrong = q
					wrong.Subject, err = protocol.NewSubject(t.Context(), protocol.NameIdentifier{Value: "other"})
					if err != nil {
						t.Fatal(err)
					}
					if err := protocol.MatchQueryResponse(t.Context(), wrong, verified, protocol.QueryMatchOptions{}); err == nil {
						t.Fatal("different principal matched")
					}
				}
				if kind == "AuthnQuery" {
					for _, classes := range [][]string{{"urn:other", "urn:example:strong"}, {"urn:example:strong", "urn:other"}, {"urn:other"}} {
						candidate := q
						candidate.Context = &protocol.RequestedContext{Classes: classes}
						matchErr := protocol.MatchQueryResponse(t.Context(), candidate, verified, protocol.QueryMatchOptions{})
						if len(classes) == 2 && matchErr != nil {
							t.Fatal("ordered classes", matchErr)
						}
						if len(classes) == 1 {
							var status *protocol.StatusError
							if !errors.As(matchErr, &status) || status.Code != protocol.Responder || len(status.Subcodes) != 1 || status.Subcodes[0] != protocol.NoAuthnContext {
								t.Fatal("unavailable class", matchErr)
							}
						}
					}
				}
				assertions := make([]*document.Document, 0, len(verified))
				for _, a := range verified {
					assertions = append(assertions, a.Document())
				}
				response, err = protocol.SignQueryResponse(t.Context(), protocol.QueryResponse{MessageHeader: protocol.MessageHeader{Issuer: authority, IssueInstant: at}, InResponseTo: q.ID, Assertions: assertions}, signer)
				if err != nil {
					t.Fatal(err)
				}
			}
			path := write(t, filepath.Join(f.work, "go-response.xml"), xmlBytes(t, response))
			oracle(t, "verify", path, key.public)
		})
	}
	t.Run("authority-metadata", func(t *testing.T) {
		role := func(service string) *metadata.RoleDescriptor {
			return &metadata.RoleDescriptor{Keys: []metadata.KeyDescriptor{{CertificateDER: key.cert.Raw}}, Endpoints: map[string][]metadata.Endpoint{service: {{Binding: metadata.SOAP, Location: endpoint}}, metadata.AssertionIDRequestService: {{Binding: metadata.SOAP, Location: endpoint}, {Binding: metadata.URI, Location: "https://authority.test/assertions"}}}}
		}
		idp := role(metadata.NameIDMappingService)
		delete(idp.Endpoints, metadata.AssertionIDRequestService)
		idp.Endpoints[metadata.SingleSignOnService] = []metadata.Endpoint{{Binding: metadata.HTTPRedirect, Location: "https://authority.test/sso"}}
		d, err := metadata.Build(t.Context(), metadata.EntityDescriptor{EntityID: authority, IDP: idp, ValidUntil: at.Add(time.Hour), AuthnAuthority: role(metadata.AuthnQueryService), AttributeAuthority: role(metadata.AttributeService), PDP: role(metadata.AuthzService)}, at, metadata.Options{})
		if err != nil {
			t.Fatal(err)
		}
		oracle(t, "schema", write(t, filepath.Join(f.work, "authority-metadata.xml"), xmlBytes(t, d)))
	})
}

func testTargetOnlyMapping(t *testing.T, f *interopFixture, oracle func(*testing.T, ...string)) {
	const requester, issuer, target = "https://requester.test/entity", "https://authority.test/entity", "https://target.test/entity"
	ctx := t.Context()
	sp := hokOracleKey(t, f, "requester", nameRSASHA256)
	idp := hokOracleKey(t, f, "authority", nameRSASHA256)
	rp := hokOracleKey(t, f, "target", nameRSASHA256)
	at := time.Now().UTC().Truncate(time.Second)
	keys := []crypto.PublicKey{idp.signer.Public()}
	signer := protocol.SigningKey{Key: idp.signer}
	q := protocol.NameIDMappingRequest{
		MessageHeader: protocol.MessageHeader{ID: "_target_request", Issuer: requester, Destination: "https://authority.test/soap", IssueInstant: at},
		NameID:        protocol.NameIdentifier{Value: "alice"},
		Policy:        protocol.NameIDPolicy{Format: protocol.NameIDPersistent, SPNameQualifier: target, AllowCreate: true},
	}
	soap := func(path string, d *document.Document, k protocol.SigningKey) string {
		t.Helper()
		envelope, err := protocol.SignSOAP(ctx, d, k)
		if err != nil {
			t.Fatal(err)
		}
		return write(t, path, xmlBytes(t, envelope))
	}
	requestKey := protocol.SigningKey{Key: sp.signer}
	request, err := protocol.SignNameIDMappingRequest(ctx, q, requestKey)
	if err != nil {
		t.Fatal(err)
	}
	input := soap(filepath.Join(f.work, "mapping-request.xml"), request, requestKey)
	want := protocol.NameIdentifier{Value: "mapped-alice", Format: q.Policy.Format, SPNameQualifier: target}
	name, err := protocol.NameIDDocument(ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := protocol.NewSubject(ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	expiry := at.Add(time.Minute)
	conditions := xmlDoc(t, []byte(`<saml:Conditions xmlns:saml="`+protocol.AssertionNamespace+`" NotOnOrAfter="`+expiry.Format(time.RFC3339)+`"><saml:AudienceRestriction><saml:Audience>`+target+`</saml:Audience></saml:AudienceRestriction><saml:OneTimeUse/></saml:Conditions>`))
	signed, err := protocol.SignAuthorityAssertion(ctx, protocol.AuthorityAssertion{ID: "_limited_go", Issuer: issuer, IssueInstant: at, Subject: subject, Conditions: conditions}, signer)
	if err != nil {
		t.Fatal(err)
	}
	options := protocol.AssertionOptions{Issuer: issuer, Audience: target, At: at}
	a, err := protocol.VerifyAuthorityAssertion(ctx, signed, keys, options)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := rp.signer.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected RSA target")
	}
	enc := &protocol.EncryptionOptions{Targets: protocol.EncryptNameID, Recipient: pub}
	plain, err := protocol.EncryptMappedIdentifier(ctx, name, enc)
	if err != nil {
		t.Fatal(err)
	}
	limited, err := protocol.EncryptMappedAssertion(ctx, a, enc)
	if err != nil {
		t.Fatal(err)
	}
	goPrefix, javaPrefix := filepath.Join(f.work, "go-mapping-"), filepath.Join(f.work, "java-mapping-")
	for kind, value := range map[string]*document.Document{"name": plain, "limited": limited} {
		response, err := protocol.SignNameIDMappingResponse(ctx, protocol.NameIDMappingResponse{
			MessageHeader: protocol.MessageHeader{ID: "_go_" + kind, Issuer: issuer, Destination: requester, IssueInstant: at},
			InResponseTo:  q.ID, Identifier: value,
		}, signer)
		if err != nil {
			t.Fatal(err)
		}
		soap(goPrefix+kind, response, signer)
	}
	oracle(t, "mapping", input, sp.private, sp.certificate, idp.private, idp.certificate, rp.private, rp.certificate, goPrefix, javaPrefix)
	for _, kind := range []string{"name", "limited"} {
		t.Run(kind, func(t *testing.T) {
			o := protocol.ExchangeOptions{Issuer: issuer, At: at, Destination: requester, ExpectedRequestID: q.ID, Binding: metadata.SOAP}
			v := verifyMappedSOAP(t, read(t, javaPrefix+kind), keys, o, sp, want)
			if kind == "name" {
				if _, err := v.DecryptNameID(ctx, mappingDecryption(t, sp)); !errors.Is(err, protocol.ErrEncryption) {
					t.Fatalf("requester decryption: %v", err)
				}
				if got, err := v.DecryptNameID(ctx, mappingDecryption(t, rp)); err != nil || got != want {
					t.Fatalf("target mapping: %+v %v", got, err)
				}
				return
			}
			checkLimitedMapping(t, v, keys, options, sp, rp, want)
		})
	}
}

func mappingDecryption(t *testing.T, k testKey) *protocol.DecryptionOptions {
	t.Helper()
	key, ok := k.signer.(crypto.Decrypter)
	if !ok {
		t.Fatal("expected decryption key")
	}
	return &protocol.DecryptionOptions{Keys: []crypto.Decrypter{key}}
}

func verifyMappedSOAP(t *testing.T, raw []byte, keys []crypto.PublicKey, o protocol.ExchangeOptions, sp testKey, want protocol.NameIdentifier) *protocol.VerifiedNameIDMappingResponse {
	t.Helper()
	ctx := t.Context()
	if bytes.Contains(raw, []byte(want.Value)) {
		t.Fatal("mapped identity exposed")
	}
	envelope, err := binding.DecodeSOAP(ctx, raw, binding.SOAPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	response, err := envelope.Payload(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := protocol.VerifyNameIDMappingResponse(ctx, response, keys, o)
	if err != nil {
		t.Fatal(err)
	}
	wrong := o
	wrong.Destination = want.SPNameQualifier
	if _, err := protocol.VerifyNameIDMappingResponse(ctx, response, keys, wrong); err == nil {
		t.Fatal("wrong response destination")
	}
	if _, err := protocol.VerifyNameIDMappingResponse(ctx, response, []crypto.PublicKey{sp.signer.Public()}, o); !errors.Is(err, protocol.ErrSignature) {
		t.Fatalf("wrong issuer key: %v", err)
	}

	wrong = o
	wrong.ExpectedRequestID = "_different"
	if _, err := protocol.VerifyNameIDMappingResponse(ctx, response, keys, wrong); !errors.Is(err, protocol.ErrCorrelation) {
		t.Fatalf("mapping correlation: %v", err)
	}
	return v
}

func checkLimitedMapping(t *testing.T, v *protocol.VerifiedNameIDMappingResponse, keys []crypto.PublicKey, options protocol.AssertionOptions, sp, rp testKey, want protocol.NameIdentifier) {
	t.Helper()
	ctx := t.Context()
	expiry := options.At.Add(time.Minute)
	options.Decryption = mappingDecryption(t, sp)
	if _, err := v.DecryptAssertion(ctx, keys, options); !errors.Is(err, protocol.ErrEncryption) {
		t.Fatalf("requester assertion: %v", err)
	}
	options.Decryption = mappingDecryption(t, rp)
	got, err := v.DecryptAssertion(ctx, keys, options)
	if err != nil || !got.OneTimeUse() || len(got.Statements()) != 0 || !got.NotOnOrAfter().Equal(expiry) || got.Subject().Text() != want.Value {
		t.Fatalf("target assertion: %v", err)
	}
	if _, err := v.DecryptNameID(ctx, options.Decryption); err == nil {
		t.Fatal("limited assertion treated as NameID")
	}
	if _, err := v.DecryptAssertion(ctx, []crypto.PublicKey{sp.signer.Public()}, options); err == nil {
		t.Fatal("wrong inner signature key")
	}
	bad := options
	bad.At = expiry
	if _, err := v.DecryptAssertion(ctx, keys, bad); err == nil {
		t.Fatal("expired assertion")
	}
	bad = options
	bad.Audience = v.Header().Destination
	if _, err := v.DecryptAssertion(ctx, keys, bad); err == nil {
		t.Fatal("wrong audience")
	}
	names := got.Subject().Children()
	if len(names) != 1 || names[0].Name().Local != "NameID" {
		t.Fatal("missing mapped NameID")
	}
	format, _ := names[0].Attribute(document.Name{Local: "Format"})
	qualifier, _ := names[0].Attribute(document.Name{Local: "SPNameQualifier"})
	if format != want.Format || qualifier != want.SPNameQualifier {
		t.Fatal("wrong mapped subject policy")
	}
	store, err := replay.NewMemoryStore(replay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	entry := []replay.Entry{{Scope: got.Issuer(), ID: got.ID(), ExpiresAt: got.NotOnOrAfter()}}
	if err := store.Consume(ctx, entry, options.At); err != nil {
		t.Fatal(err)
	}
	if err := store.Consume(ctx, entry, options.At); !errors.Is(err, replay.ErrReplay) {
		t.Fatalf("OneTimeUse replay: %v", err)
	}
}
