package ai.sigill.gate;

import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESService;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DigestDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.tsp.KeyEntityTSPSource;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;

/** A throwaway CA, seal certificates, a TSA and CRLs — and seals made with them — for the tests. */
class TestPki {
    record Entity(KeyPair key, X509Certificate cert) {}

    private static long serial = 1000;
    final Entity ca;

    TestPki(String caName) throws Exception {
        KeyPair k = keyPair();
        X500Name name = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.C, "NO").addRDN(BCStyle.O, caName).addRDN(BCStyle.CN, caName).build();
        ca = new Entity(k, issue(name, name, k, k, true, false, null));
    }

    Entity sealCertificate(String organization, String organizationIdentifier) throws Exception {
        return sealCertificate(organization, organizationIdentifier, null);
    }

    /** @param notAfter when the certificate expires; null = a year from now */
    Entity sealCertificate(String organization, String organizationIdentifier, Instant notAfter) throws Exception {
        KeyPair k = keyPair();
        X500NameBuilder n = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.C, "NO").addRDN(BCStyle.O, organization);
        if (organizationIdentifier != null) n.addRDN(BCStyle.ORGANIZATION_IDENTIFIER, organizationIdentifier);
        return new Entity(k, issue(X500Name.getInstance(ca.cert.getSubjectX500Principal().getEncoded()),
            n.addRDN(BCStyle.CN, organization + " seal").build(), k, ca.key, false, false, notAfter));
    }

    Entity tsa() throws Exception {
        KeyPair k = keyPair();
        return new Entity(k, issue(X500Name.getInstance(ca.cert.getSubjectX500Principal().getEncoded()),
            new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.C, "NO").addRDN(BCStyle.O, "Test TSA").addRDN(BCStyle.CN, "Test TSA").build(),
            k, ca.key, false, true, null));
    }

    private static KeyPair keyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    private static X509Certificate issue(X500Name issuer, X500Name subject, KeyPair subjectKey, KeyPair issuerKey,
                                         boolean isCa, boolean isTsa, Instant notAfter) throws Exception {
        Instant now = Instant.now();
        var b = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(serial++), Date.from(now.minus(Duration.ofDays(60))),
            Date.from(notAfter != null ? notAfter : now.plus(Duration.ofDays(365))), subject, subjectKey.getPublic());
        var ext = new JcaX509ExtensionUtils();
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(isCa ? KeyUsage.keyCertSign | KeyUsage.cRLSign
            : isTsa ? KeyUsage.digitalSignature : KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(subjectKey.getPublic()));
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(issuerKey.getPublic()));
        if (isTsa) b.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKey.getPrivate())));
    }

    /** A CRL issued now by the CA, listing these certificates as revoked at the given times. */
    byte[] crl(Map<X509Certificate, Instant> revoked) throws Exception {
        return crl(revoked, Instant.now());
    }

    /** The same, issued at {@code now} (valid for a week from then). */
    byte[] crl(Map<X509Certificate, Instant> revoked, Instant now) throws Exception {
        var b = new X509v2CRLBuilder(X500Name.getInstance(ca.cert.getSubjectX500Principal().getEncoded()), Date.from(now));
        b.setNextUpdate(Date.from(now.plus(Duration.ofDays(7))));
        b.addExtension(Extension.authorityKeyIdentifier, false, new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(ca.key.getPublic()));
        b.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.ONE));
        for (var e : revoked.entrySet())
            b.addCRLEntry(e.getKey().getSerialNumber(), Date.from(e.getValue()), CRLReason.keyCompromise);
        return b.build(new JcaContentSignerBuilder("SHA256withRSA").build(ca.key.getPrivate())).getEncoded();
    }

    /**
     * A detached CAdES seal over an image digest, the shape Sigill's /seal/sign-hash returns: only the digest is
     * signed, and a signature timestamp is embedded. {@code tsa == null} leaves the timestamp out.
     */
    static byte[] seal(Entity signer, String digest, Entity tsa, Instant when) throws Exception {
        CAdESSignatureParameters p = new CAdESSignatureParameters();
        p.setSignatureLevel(tsa == null ? SignatureLevel.CAdES_BASELINE_B : SignatureLevel.CAdES_BASELINE_T);
        p.setSignaturePackaging(SignaturePackaging.DETACHED);
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setSigningCertificate(new CertificateToken(signer.cert));
        p.bLevel().setSigningDate(Date.from(when));
        CAdESService service = new CAdESService(new CommonCertificateVerifier());
        if (tsa != null) {
            KeyEntityTSPSource tsp = new KeyEntityTSPSource(tsa.key.getPrivate(), tsa.cert, List.of(tsa.cert));
            tsp.setProductionTime(Date.from(when));
            tsp.setTsaPolicy("1.2.3.4");
            service.setTspSource(tsp);
        }
        DSSDocument doc = new DigestDocument(DigestAlgorithm.SHA256, Registry.base64(digest.substring(7)));
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(signer.key.getPrivate());
        s.update(service.getDataToSign(doc, p).getBytes());
        return DSSUtils.toByteArray(service.signDocument(doc, p, new SignatureValue(SignatureAlgorithm.RSA_SHA256, s.sign())));
    }

    static void writePem(Path file, X509Certificate cert) throws IOException, java.security.cert.CertificateEncodingException {
        Files.writeString(file, "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(cert.getEncoded())
            + "\n-----END CERTIFICATE-----\n");
    }
}
