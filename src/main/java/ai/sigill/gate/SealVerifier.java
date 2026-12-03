package ai.sigill.gate;

import eu.europa.esig.dss.diagnostic.CertificateRevocationWrapper;
import eu.europa.esig.dss.diagnostic.CertificateWrapper;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.TimestampWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureQualification;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.enumerations.TimestampQualification;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.enumerations.TokenExtractionStrategy;
import eu.europa.esig.dss.model.DigestDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.tsl.TrustedListsCertificateSource;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * Validates a detached CAdES seal against an image digest, entirely from local trust material: no AIA, OCSP or
 * CRL download, and no call to Sigill.
 * <p>
 * The classic signature is judged by EU DSS (ETSI EN 319 102-1): that verdict is DSS's, not ours. A hybrid seal
 * also carries an ML-DSA signer (RFC 9882) over the same content. DSS cannot read that one, so it is checked
 * here with BouncyCastle against a pinned certificate — and when it is present, it has to verify too.
 */
public class SealVerifier {

    /**
     * One classic signature found in a seal, as DSS judged it, plus the outcome for the seal's post-quantum signer.
     *
     * @param postQuantum        who made the verified post-quantum signature; null when the seal has none
     * @param postQuantumFailure why the seal's post-quantum signature does not hold; null when it holds or is absent
     * @param level              how EU DSS classifies the seal against the EU trusted lists, e.g. "AdESeal-QC"; null
     *                           when no lists are loaded or they do not cover its certificate
     * @param qualifiedCertificate the lists say its certificate is a qualified certificate for electronic seals
     * @param unqualifiedTimestamp the seal carries a timestamp the lists do not confirm as qualified
     * @param run                the run identity every signer of the seal carries (attribute OID → value); empty
     *                           when the seal names no run. It is a claim under the seal, so it counts only once
     *                           the signatures do.
     */
    public record Seal(Indication indication, SubIndication subIndication, List<String> errors,
                       String organization, String organizationIdentifier, String commonName,
                       boolean pinnedCertificate, Instant sealedAt, boolean qualifiedTimestamp, String tsa,
                       String algorithm, Instant revokedAt, String etsiReport,
                       String postQuantum, String postQuantumFailure, String level, boolean qualifiedCertificate,
                       boolean unqualifiedTimestamp, Map<String, String> run) {
        String sealer() {
            String who = organization != null ? organization : commonName != null ? commonName : "an unnamed certificate";
            return organizationIdentifier == null ? who : who + " (" + organizationIdentifier + ")";
        }
    }

    /** A certificate found in a seal: "seal" (the signer), "tsa" (the signer of its timestamp) or "pqc" (the post-quantum signer). */
    public record Signer(String role, String subject, byte[] der) {}

    private record PostQuantum(String signer, String failure) {}

    // ML-DSA-44, -65 and -87 (FIPS 204; RFC 9881 for the identifiers).
    private static final Set<String> ML_DSA = Set.of("2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19");
    private static final String SHA256_OID = "2.16.840.1.101.3.4.2.1", SHA512_OID = "2.16.840.1.101.3.4.2.3";
    private static final Provider BC = new BouncyCastleProvider();   // used directly, never registered globally
    // The levels at which the EU trusted lists vouch for the certificate as a qualified certificate for electronic
    // seals. A natural person's signature certificate can carry their employer's identifier, so signatures do not
    // count. The "indeterminate" variants say the same of the certificate when the signature itself is not settled
    // (revocation unknown, or revoked): Gate.judge deals with that from the indication.
    private static final Set<SignatureQualification> QUALIFIED_SEAL_CERTIFICATE = Set.of(
        SignatureQualification.QESEAL, SignatureQualification.ADESEAL_QC,
        SignatureQualification.INDETERMINATE_QESEAL, SignatureQualification.INDETERMINATE_ADESEAL_QC);

    private volatile Supplier<TrustedListsCertificateSource> euLists;   // null: no EU trusted lists loaded
    private final CommonTrustedCertificateSource pinned = new CommonTrustedCertificateSource();
    private final List<byte[]> pinnedDer = new ArrayList<>();   // every pinned certificate, including key types DSS cannot use
    private final List<byte[]> crls = new ArrayList<>();

    /**
     * @param trustDir pinned trust material: every *.pem / *.crt / *.cer is a trust anchor (a seal certificate, a CA,
     *                 a TSA certificate or a post-quantum seal certificate), every *.crl is revocation data for
     *                 certificates below a pinned CA.
     */
    public SealVerifier(Path trustDir) throws IOException {
        if (trustDir == null) return;
        try (Stream<Path> files = Files.list(trustDir)) {
            for (Path f : files.filter(Files::isRegularFile).sorted().toList()) {
                String n = f.getFileName().toString().toLowerCase();
                if (n.endsWith(".crl")) crls.add(Files.readAllBytes(f));
                else if (n.endsWith(".pem") || n.endsWith(".crt") || n.endsWith(".cer"))
                    try (InputStream in = Files.newInputStream(f)) {
                        for (Certificate c : CertificateFactory.getInstance("X.509", BC).generateCertificates(in)) {
                            pinnedDer.add(c.getEncoded());
                            try {
                                pinned.addCertificate(new CertificateToken((X509Certificate) c));
                            } catch (RuntimeException e) {
                                // An ML-DSA certificate: DSS has no use for it; postQuantum() matches it by its bytes.
                            }
                        }
                    } catch (java.security.cert.CertificateException e) {
                        throw new IOException("trust material " + f + " is not a certificate: " + e.getMessage());
                    }
            }
        }
    }

    public int anchors() { return pinnedDer.size(); }

    /** The EU trusted lists to validate against under {@code trust: eu-trusted-list}, and to read qualification from. */
    public void euTrustedLists(Supplier<TrustedListsCertificateSource> lists) { euLists = lists; }

    /**
     * @param digest   the image digest, {@code sha256:<hex>}; the seal must cover exactly this value
     * @param manifest the manifest bytes behind that digest, needed for a hybrid seal (its post-quantum signer signs
     *                 their SHA-512); null when only the digest is known
     */
    public List<Seal> verify(byte[] p7s, String digest, byte[] manifest, String trust) {
        TrustedListsCertificateSource lists = euLists == null ? null : euLists.get();
        boolean eu = "eu-trusted-list".equals(trust);
        if (eu && lists == null)
            return List.of(failed("this gate has no EU trusted lists loaded (start it with --eu-trusted-lists)"));
        byte[] sha256 = HexFormat.of().parseHex(digest.substring(7));
        byte[] sha512 = manifest == null ? null : digest("SHA-512", manifest);
        if (manifest != null && !Arrays.equals(sha256, digest("SHA-256", manifest)))
            return List.of(failed("the manifest handed to the verifier does not match the image digest"));
        Reports reports;
        SimpleReport qualification;   // where the qualified labels are read from
        try {
            // The verdict leans on one kind of trust only: the EU lists, or what is pinned.
            reports = validate(p7s, sha256, sha512, eu ? lists : pinned);
            // Under pinned trust the lists, when loaded, still say whether the seal and its timestamp are qualified.
            qualification = eu ? reports.getSimpleReport()
                : lists == null ? null : validate(p7s, sha256, sha512, pinned, lists).getSimpleReport();
        } catch (RuntimeException e) {
            return List.of(failed("not a readable CAdES seal: " + e.getMessage()));
        }
        SimpleReport sr = reports.getSimpleReport();
        String etsi = reports.getXmlValidationReport();
        Map<String, String> run = runIdentity(p7s);
        List<Seal> seals = new ArrayList<>();
        for (String id : sr.getSignatureIdList()) {
            SignatureWrapper sig = reports.getDiagnosticData().getSignatureById(id);
            if (sig.getEncryptionAlgorithm() == null) continue;   // a signer DSS cannot read: postQuantum() judges it
            CertificateWrapper cert = sig.getSigningCertificate();

            // The sealing time is a signature timestamp DSS accepts — never the signer's own claimed time.
            // A qualified one wins; otherwise the earliest.
            Instant sealedAt = null;
            boolean qualified = false;
            String tsa = null;
            List<TimestampWrapper> stamps = new ArrayList<>(sig.getTimestampListByType(TimestampType.SIGNATURE_TIMESTAMP));
            stamps.sort(Comparator.comparing(TimestampWrapper::getProductionTime));
            for (TimestampWrapper t : stamps) {
                if (sr.getIndication(t.getId()) != Indication.PASSED) continue;
                boolean q = qualification != null && qualification.getTimestampQualification(t.getId()) == TimestampQualification.QTSA;
                if (sealedAt == null || (q && !qualified)) {
                    sealedAt = t.getProductionTime().toInstant();
                    qualified = q;
                    tsa = t.getSigningCertificate() == null ? null : t.getSigningCertificate().getCommonName();
                }
            }

            Instant revokedAt = null;
            if (cert != null)
                for (CertificateRevocationWrapper r : cert.getCertificateRevocationData())
                    if (r.isRevoked() && r.getRevocationDate() != null) revokedAt = r.getRevocationDate().toInstant();

            SignatureQualification level = qualification == null ? null : qualification.getSignatureQualification(id);
            if (level == SignatureQualification.NA) level = null;
            // DSS takes the earliest timestamp it accepts as the sealing time, also for judging revocation. So one
            // timestamp of a lesser kind is enough to move that time; Gate.judge refuses it under the EU lists.
            boolean unqualified = false;
            if (qualification != null)
                for (TimestampWrapper t : sig.getTimestampList())
                    unqualified |= qualification.getTimestampQualification(t.getId()) != TimestampQualification.QTSA;

            PostQuantum pq = postQuantum(p7s, sha256, sha512, sealedAt);
            seals.add(new Seal(sr.getIndication(id), sr.getSubIndication(id),
                sr.getAdESValidationErrors(id).stream().map(m -> m.getValue()).toList(),
                cert == null ? null : cert.getOrganizationName(),
                cert == null ? null : cert.getOrganizationIdentifier(),
                cert == null ? null : cert.getCommonName(),
                cert != null && cert.isTrusted(), sealedAt, qualified, tsa,
                "CAdES, " + sig.getEncryptionAlgorithm().getName()
                    + ", " + (sig.getDigestAlgorithm() == null ? "?" : sig.getDigestAlgorithm().getName()),
                revokedAt, etsi, pq == null ? null : pq.signer, pq == null ? null : pq.failure,
                level == null ? null : level.getReadable(), level != null && QUALIFIED_SEAL_CERTIFICATE.contains(level),
                unqualified, run));
        }
        return seals.isEmpty() ? List.of(failed("the seal contains no classic signature this gate can validate")) : seals;
    }

    /** One EU DSS validation of the seal against the given trust, with nothing fetched while deciding. */
    private Reports validate(byte[] p7s, byte[] sha256, byte[] sha512, CertificateSource... trusted) {
        CommonCertificateVerifier cv = new CommonCertificateVerifier();
        cv.setTrustedCertSources(trusted);
        cv.setAIASource(null);   // offline by design
        if (!crls.isEmpty()) {
            var offline = new ExternalResourcesCRLSource(crls.stream().map(ByteArrayInputStream::new).toArray(InputStream[]::new));
            cv.setCrlSource(offline::getRevocationToken);
        }
        SignedDocumentValidator v = SignedDocumentValidator.fromDocument(new InMemoryDocument(p7s));
        v.setCertificateVerifier(cv);
        // A seal is detached over the manifest; its message-digest must equal the image digest.
        DigestDocument content = new DigestDocument(DigestAlgorithm.SHA256, java.util.Base64.getEncoder().encodeToString(sha256));
        if (sha512 != null) content.addDigest(DigestAlgorithm.SHA512, java.util.Base64.getEncoder().encodeToString(sha512));
        v.setDetachedContents(List.of(content));
        return v.validateDocument();
    }

    /**
     * The seal's ML-DSA signer, if it has one: its certificate must be pinned and valid at the sealing time, its
     * message digest must be the manifest's, and its signature must verify. Null when the seal has no such signer.
     */
    private PostQuantum postQuantum(byte[] p7s, byte[] sha256, byte[] sha512, Instant sealedAt) {
        String who = null;
        try {
            Map<String, byte[]> digests = new HashMap<>();
            digests.put(SHA256_OID, sha256);
            if (sha512 != null) digests.put(SHA512_OID, sha512);
            CMSSignedData cms = new CMSSignedData(digests, p7s);
            for (SignerInformation signer : cms.getSignerInfos()) {
                if (!ML_DSA.contains(signer.getEncryptionAlgOID())) continue;
                @SuppressWarnings("unchecked")
                Collection<X509CertificateHolder> certs = cms.getCertificates().getMatches(signer.getSID());
                if (certs.isEmpty()) return new PostQuantum(null, "The seal's post-quantum signature names a certificate the seal does not carry.");
                X509CertificateHolder cert = certs.iterator().next();
                who = commonName(cert);
                byte[] der = cert.getEncoded();
                if (pinnedDer.stream().noneMatch(p -> Arrays.equals(p, der)))
                    return new PostQuantum(who, "The seal also carries a post-quantum signature by " + who + ", whose certificate this gate does not trust.");
                if (sealedAt != null && !cert.isValidOn(Date.from(sealedAt)))
                    return new PostQuantum(who, "The certificate of the seal's post-quantum signature (" + who + ") was not valid at the sealing time.");
                if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(cert)))
                    return new PostQuantum(who, "The seal's post-quantum signature by " + who + " does not verify against this image.");
                return new PostQuantum(who, null);
            }
            return null;
        } catch (Exception e) {
            return new PostQuantum(who, "The seal's post-quantum signature could not be checked: " + e.getMessage());
        }
    }

    /**
     * Who signed a seal and who timestamped it — read from the seal itself, trusting nothing. For an operator
     * deciding what to pin; what is listed here is a claim until they have checked it against another source.
     */
    public static List<Signer> signers(byte[] p7s) throws Exception {
        CommonCertificateVerifier cv = new CommonCertificateVerifier();
        cv.setAIASource(null);
        SignedDocumentValidator v = SignedDocumentValidator.fromDocument(new InMemoryDocument(p7s));
        v.setCertificateVerifier(cv);
        v.setTokenExtractionStrategy(TokenExtractionStrategy.EXTRACT_CERTIFICATES_ONLY);
        List<Signer> found = new ArrayList<>();
        for (SignatureWrapper sig : v.validateDocument().getDiagnosticData().getSignatures()) {
            CertificateWrapper c = sig.getSigningCertificate();
            if (c != null) found.add(new Signer("seal", c.getCertificateDN(), c.getBinaries()));
            for (TimestampWrapper t : sig.getTimestampListByType(TimestampType.SIGNATURE_TIMESTAMP))
                if (t.getSigningCertificate() != null)
                    found.add(new Signer("tsa", t.getSigningCertificate().getCertificateDN(), t.getSigningCertificate().getBinaries()));
        }
        CMSSignedData cms = new CMSSignedData(p7s);
        for (SignerInformation signer : cms.getSignerInfos()) {
            if (!ML_DSA.contains(signer.getEncryptionAlgOID())) continue;
            @SuppressWarnings("unchecked")
            Collection<X509CertificateHolder> certs = cms.getCertificates().getMatches(signer.getSID());
            for (X509CertificateHolder c : certs) found.add(new Signer("pqc", c.getSubject().toString(), c.getEncoded()));
        }
        return found;
    }

    private static String commonName(X509CertificateHolder cert) {
        var cn = cert.getSubject().getRDNs(BCStyle.CN);
        return cn.length == 0 ? cert.getSubject().toString() : IETFUtils.valueToString(cn[0].getFirst().getValue());
    }

    private static byte[] digest(String algorithm, byte[] bytes) {
        try {
            return MessageDigest.getInstance(algorithm).digest(bytes);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Seal failed(String why) {
        return new Seal(Indication.TOTAL_FAILED, SubIndication.FORMAT_FAILURE, List.of(why),
            null, null, null, false, null, false, null, "?", null, null, null, null, null, false, false, Map.of());
    }

    /**
     * The run identity a seal carries: the claimed attributes of {@code signer-attributes-v2} whose types are in
     * Fulcio's arc, each a single UTF8String. Every signer in the seal must carry the same set, the post-quantum
     * one included: an attribute that only one signature covers, or that an added signer contradicts, counts as
     * none. Who the signers are, and whether their signatures hold, is judged elsewhere.
     */
    static Map<String, String> runIdentity(byte[] p7s) {
        try {
            Map<String, String> common = null;
            for (SignerInformation signer : new CMSSignedData(p7s).getSignerInfos()) {
                Map<String, String> claimed = new java.util.TreeMap<>();
                var attribute = signer.getSignedAttributes() == null ? null
                    : signer.getSignedAttributes().get(new ASN1ObjectIdentifier("0.4.0.19122.1.1"));
                if (attribute != null)
                    for (var part : ASN1Sequence.getInstance(attribute.getAttrValues().getObjectAt(0))) {
                        ASN1TaggedObject tagged = ASN1TaggedObject.getInstance(part);
                        if (tagged.getTagNo() != 0) continue;   // [0] claimedAttributes
                        for (var each : ASN1Sequence.getInstance(tagged, true)) {
                            ASN1Sequence attr = ASN1Sequence.getInstance(each);
                            String type = ASN1ObjectIdentifier.getInstance(attr.getObjectAt(0)).getId();
                            if (!type.startsWith(Policy.RunRule.ARC)) continue;
                            ASN1Set values = ASN1Set.getInstance(attr.getObjectAt(1));
                            if (values.size() != 1 || !(values.getObjectAt(0) instanceof ASN1UTF8String value)
                                || claimed.put(type, value.getString()) != null) return Map.of();
                        }
                    }
                if (common == null) common = claimed;
                else if (!common.equals(claimed)) return Map.of();
            }
            return common == null ? Map.of() : java.util.Collections.unmodifiableMap(common);
        } catch (Exception e) {
            return Map.of();
        }
    }
}
