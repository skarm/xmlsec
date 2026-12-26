// Fixed SOAP exchange with separate requester, mapping authority and target pins.
import java.io.*;
import java.nio.file.*;
import java.util.UUID;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.security.credential.UsageType;
import org.opensaml.xmlsec.keyinfo.KeyInfoSupport;
import java.security.PublicKey;
import java.time.Instant;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.xml.SAMLSchemaBuilder;
import org.opensaml.saml.saml2.core.*;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.soap.soap11.Body;
import org.opensaml.soap.soap11.Envelope;
import org.opensaml.xmlsec.encryption.support.*;
import org.opensaml.xmlsec.keyinfo.impl.StaticKeyInfoCredentialResolver;

class OpenSAMLMapping extends OpenSAMLAuthorityOracle {
    static final String REQUESTER = "https://requester.test/entity";
    static final String TARGET = "https://target.test/entity";
    static final String AUTHORITY = "https://authority.test/entity";
    static final String ENDPOINT = "https://authority.test/soap";

    static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException("mapping contract");
    }

    static void schema(XMLObject payload) throws Exception {
        new SAMLSchemaBuilder(SAMLSchemaBuilder.SAML1Version.SAML_11).getSAMLSchema()
            .newValidator().validate(new DOMSource(payload.getDOM()));
    }

    static XMLObject payload(byte[] raw, PublicKey pin) throws Exception {
        var root = DetachedOracle.builder().parse(new ByteArrayInputStream(raw)).getDocumentElement();
        Envelope soap = (Envelope) XMLObjectSupport.getUnmarshaller(root).unmarshall(root);
        var items = soap.getBody().getUnknownXMLObjects();
        require(soap.getHeader() == null && items.size() == 1);
        XMLObject item = items.get(0);
        schema(item);
        verify(item, pin);
        return item;
    }

    static Assertion limited(NameID name, Instant at, BasicX509Credential authority) throws Exception {
        Assertion assertion = (Assertion)object(Assertion.DEFAULT_ELEMENT_NAME);
        assertion.setID("_limited_"+UUID.randomUUID());
        assertion.setVersion(SAMLVersion.VERSION_20);
        assertion.setIssueInstant(at);
        assertion.setIssuer(issuer(AUTHORITY));
        Subject subject = (Subject)object(Subject.DEFAULT_ELEMENT_NAME);
        subject.setNameID(name);
        assertion.setSubject(subject);
        Conditions conditions = (Conditions)object(Conditions.DEFAULT_ELEMENT_NAME);
        conditions.setNotOnOrAfter(at.plusSeconds(60));
        AudienceRestriction restriction = (AudienceRestriction)object(AudienceRestriction.DEFAULT_ELEMENT_NAME);
        Audience audience = (Audience)object(Audience.DEFAULT_ELEMENT_NAME);
        audience.setURI(TARGET);
        restriction.getAudiences().add(audience);
        conditions.getAudienceRestrictions().add(restriction);
        conditions.getConditions().add((OneTimeUse)object(OneTimeUse.DEFAULT_ELEMENT_NAME));
        assertion.setConditions(conditions);
        sign(assertion, authority);
        schema(assertion);
        return assertion;
    }

    static EncryptedID encrypt(Instant at, BasicX509Credential authority,
                               BasicX509Credential target, boolean restricted) throws Exception {
        NameID name = (NameID)object(NameID.DEFAULT_ELEMENT_NAME);
        name.setValue("mapped-alice");
        name.setFormat(NameID.PERSISTENT);
        name.setSPNameQualifier(TARGET);
        XMLObject value = restricted ? limited(name, at, authority) : name;
        var data = new DataEncryptionParameters();
        data.setAlgorithm("http://www.w3.org/2009/xmlenc11#aes256-gcm");
        var key = new KeyEncryptionParameters();
        key.setEncryptionCredential(target);
        key.setRecipient(TARGET);
        key.setAlgorithm("http://www.w3.org/2009/xmlenc11#rsa-oaep");
        key.setRSAOAEPParameters(new RSAOAEPParameters("http://www.w3.org/2001/04/xmlenc#sha256",
            "http://www.w3.org/2009/xmlenc11#mgf1sha256", null));
        EncryptedID id = (EncryptedID)object(EncryptedID.DEFAULT_ELEMENT_NAME);
        id.setEncryptedData(new Encrypter().encryptElement(value, data, key));
        return id;
    }

    static byte[] issue(NameIDMappingRequest request, BasicX509Credential authority,
                        BasicX509Credential target, boolean restricted, Instant at) throws Exception {
        NameIDMappingResponse response = (NameIDMappingResponse)object(NameIDMappingResponse.DEFAULT_ELEMENT_NAME);
        response.setID("_java_"+UUID.randomUUID());
        response.setVersion(SAMLVersion.VERSION_20);
        response.setIssueInstant(at);
        response.setIssuer(issuer(AUTHORITY));
        response.setDestination(REQUESTER);
        response.setInResponseTo(request.getID());
        if (target == null) {
            var failure = status(StatusCode.REQUESTER);
            var reason = (StatusCode)object(StatusCode.DEFAULT_ELEMENT_NAME);
            reason.setValue(StatusCode.INVALID_NAMEID_POLICY);
            failure.getStatusCode().setStatusCode(reason);
            response.setStatus(failure);
            response.setNameID((NameID)XMLObjectSupport.cloneXMLObject(request.getNameID()));
        } else {
            response.setStatus(status(StatusCode.SUCCESS));
            response.setEncryptedID(encrypt(at, authority, target, restricted));
        }
        Envelope soap = (Envelope)object(Envelope.DEFAULT_ELEMENT_NAME);
        Body body = (Body)object(Body.DEFAULT_ELEMENT_NAME);
        soap.setBody(body);
        body.getUnknownXMLObjects().add(response);
        response.setSignature(OpenSAMLHoKOracle.signing(authority));
        var root = XMLObjectSupport.marshall(soap);
        org.opensaml.xmlsec.signature.support.Signer.signObject(response.getSignature());
        schema(response);
        var out = new ByteArrayOutputStream();
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(root), new StreamResult(out));
        return out.toByteArray();
    }

    // A locally provisioned metadata document, revalidated for every exchange.
    static BasicX509Credential recipient(String file, PublicKey pin) throws Exception {
        var entity = (EntityDescriptor)read(file);
        verify(entity, pin);
        require(TARGET.equals(entity.getEntityID()) && Instant.now().isBefore(entity.getValidUntil()));
        var role = entity.getSPSSODescriptor(NS);
        require(role != null && role.isValid());
        var keys = role.getKeyDescriptors().stream().filter(k -> k.getUse() == UsageType.ENCRYPTION).toList();
        require(keys.size() == 1);
        var certs = KeyInfoSupport.getCertificates(keys.get(0).getKeyInfo());
        require(certs.size() == 1);
        return new BasicX509Credential(certs.get(0));
    }

    static byte[] reply(byte[] raw, String path, String[] args, java.util.Set<String> seen) throws Exception {
        require(path.equals("/map") || path.equals("/limited"));
        var request = (NameIDMappingRequest)payload(raw, OpenSAMLHoKOracle.certificate(args[3]).getPublicKey());
        require((args[0]+path).equals(request.getDestination()) && REQUESTER.equals(request.getIssuer().getValue())
            && "alice".equals(request.getNameID().getValue())
            && java.time.Duration.between(request.getIssueInstant(), Instant.now()).abs().toSeconds() < 60
            && seen.add(request.getID()));
        var policy = request.getNameIDPolicy();
        var authority = credential(args[1], args[2]);
        if (!TARGET.equals(policy.getSPNameQualifier()) || !NameID.PERSISTENT.equals(policy.getFormat())
            || !Boolean.TRUE.equals(policy.getAllowCreate())) return issue(request, authority, null, false, Instant.now());
        var target = recipient(args[4], OpenSAMLHoKOracle.certificate(args[5]).getPublicKey());
        return issue(request, authority, target, path.equals("/limited"), Instant.now());
    }

    static XMLObject open(EncryptedID id, BasicX509Credential key) throws DecryptionException {
        var decrypt = new Decrypter(null, new StaticKeyInfoCredentialResolver(key),
            new InlineEncryptedKeyResolver());
        return decrypt.decryptData(id.getEncryptedData(), true);
    }

    static void exchange(String[] args) throws Exception {
        // mapping request requesterKey requesterCert authorityKey authorityCert targetKey targetCert goReply javaReply
        var requester = credential(args[2], args[3]);
        var authority = credential(args[4], args[5]);
        var target = credential(args[6], args[7]);
        var request = (NameIDMappingRequest)payload(Files.readAllBytes(Path.of(args[1])), requester.getPublicKey());
        var policy = request.getNameIDPolicy();
        require(ENDPOINT.equals(request.getDestination()) && REQUESTER.equals(request.getIssuer().getValue())
            && "alice".equals(request.getNameID().getValue()) && NameID.PERSISTENT.equals(policy.getFormat())
            && TARGET.equals(policy.getSPNameQualifier()) && Boolean.TRUE.equals(policy.getAllowCreate()));
        for (String kind : new String[]{"name", "limited"}) {
            boolean restricted = kind.equals("limited");
            var response = (NameIDMappingResponse)payload(Files.readAllBytes(Path.of(args[8]+kind)), authority.getPublicKey());
            require(request.getID().equals(response.getInResponseTo()) && REQUESTER.equals(response.getDestination())
                && AUTHORITY.equals(response.getIssuer().getValue()) && StatusCode.SUCCESS.equals(response.getStatus().getStatusCode().getValue()));
            try {
                open(response.getEncryptedID(), requester);
                throw new IllegalStateException("requester decrypted target identifier");
            } catch (DecryptionException expected) { }
            XMLObject value = open(response.getEncryptedID(), target);
            schema(value);
            if (restricted) {
                Assertion a = (Assertion)value;
                verify(a, authority.getPublicKey());
                Conditions c = a.getConditions();
                require(AUTHORITY.equals(a.getIssuer().getValue()) && a.getStatements().isEmpty()
                    && c.getOneTimeUse() != null && request.getIssueInstant().plusSeconds(60).equals(c.getNotOnOrAfter())
                    && c.getAudienceRestrictions().size() == 1 && c.getAudienceRestrictions().get(0).getAudiences().size() == 1
                    && TARGET.equals(c.getAudienceRestrictions().get(0).getAudiences().get(0).getURI()));
                value = a.getSubject().getNameID();
            }
            NameID name = (NameID)value;
            require("mapped-alice".equals(name.getValue()) && NameID.PERSISTENT.equals(name.getFormat())
                && TARGET.equals(name.getSPNameQualifier()));
            Files.write(Path.of(args[9]+kind), issue(request, authority, new BasicX509Credential(target.getEntityCertificate()), restricted, request.getIssueInstant()));
        }
    }
}
