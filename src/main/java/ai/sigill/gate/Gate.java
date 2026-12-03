package ai.sigill.gate;

import ai.sigill.gate.Policy.Rule;
import ai.sigill.gate.Policy.Workload;
import ai.sigill.gate.SealVerifier.Seal;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SubIndication;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The decision: may this image run here? Platform-neutral — the Kubernetes webhook and the CLI both call
 * {@link #decide}. Reads the policy, the registry and local trust material; never calls Sigill.
 */
public class Gate {
    public enum Verdict { PASS, FAIL, INDETERMINATE, NOT_CHECKED }

    /**
     * @param pinned  the image pinned to the digest that was checked; null when it never got that far
     * @param allowed what the caller must enforce; true for a FAIL only in audit mode
     * @param seal    the seal the verdict rests on, when one was examined
     */
    public record Decision(String image, String pinned, String policy, Verdict verdict, boolean allowed,
                           boolean audit, String reason, Seal seal) {}

    // Indeterminate because revocation status could not be established. Only these may pass under
    // `onIndeterminate: allow` — an untrusted or revoked certificate is also "indeterminate" in ETSI terms
    // and must never be waved through.
    private static final Set<SubIndication> STATUS_UNKNOWN = EnumSet.of(
        SubIndication.TRY_LATER, SubIndication.REVOCATION_OUT_OF_BOUNDS_NO_POE, SubIndication.CERTIFICATE_CHAIN_GENERAL_FAILURE);
    private static final Set<SubIndication> REVOKED = EnumSet.of(SubIndication.REVOKED_NO_POE, SubIndication.REVOKED_CA_NO_POE);

    private static final DateTimeFormatter UTC = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final long PASS_TTL_MS = 3_600_000, OTHER_TTL_MS = 30_000;   // a missing seal may be attached a moment later

    private record Loaded(Policy policy, Registry registry, FileTime modified) {}
    private record Key(String name, String digest, Rule rule) {}
    record Cached(Verdict verdict, String reason, Seal seal, long expires) {}

    private final Path policyFile, dockerConfig, reportDir;
    private final SealVerifier verifier;
    private final Map<Key, Cached> cache = new ConcurrentHashMap<>();
    private volatile Loaded loaded;
    boolean logDecisions;   // serve: one JSON line per decision on stdout

    /** A gate whose policy file is re-read when it changes (a mounted ConfigMap updates without a restart). */
    public Gate(Path policyFile, SealVerifier verifier, Path dockerConfig, Path reportDir) throws IOException {
        this.policyFile = policyFile;
        this.verifier = verifier;
        this.dockerConfig = dockerConfig;
        this.reportDir = reportDir;
        Policy p = policyFile == null ? Policy.requireSeal() : Policy.load(policyFile);
        this.loaded = new Loaded(p, new Registry(p.registries(), dockerConfig),
            policyFile == null ? null : Files.getLastModifiedTime(policyFile));
    }

    /** A gate with a fixed policy and registry. */
    public Gate(Policy policy, Registry registry, SealVerifier verifier) {
        this.policyFile = this.dockerConfig = this.reportDir = null;
        this.verifier = verifier;
        this.loaded = new Loaded(policy, registry, null);
    }

    private Loaded current() {
        Loaded l = loaded;
        if (policyFile == null) return l;
        try {
            FileTime t = Files.getLastModifiedTime(policyFile);
            if (!t.equals(l.modified)) {
                Policy p = Policy.load(policyFile);
                loaded = l = new Loaded(p, new Registry(p.registries(), dockerConfig), t);
                System.err.println("image-gate: policy reloaded from " + policyFile);
            }
        } catch (IOException | RuntimeException e) {
            // A broken edit must not open the gate or change what it enforces: keep the last good policy.
            System.err.println("image-gate: policy " + policyFile + " not reloaded, keeping the previous one: " + e.getMessage());
        }
        return l;
    }

    /** For an image that cannot be verified ({@code why}): what its rule says without looking — an allow rule still allows. */
    Decision decideUnchecked(String image, Workload w, String why) {
        return decide(current(), image, w == null ? Workload.NONE : w, why);
    }

    /** Whether {@code child} is one of the platform manifests of the image index {@code index} names by digest. */
    boolean indexContains(ImageRef index, String child) {
        try {
            for (var m : JSON.readTree(current().registry.manifest(index, index.digest())).path("manifests"))
                if (child.equals(m.path("digest").asText())) return true;
        } catch (IOException | RuntimeException e) {
            // Unreadable: not shown to be a platform of it.
        }
        return false;
    }

    public Decision decide(String image, Workload w) {
        Decision d = decide(current(), image, w == null ? Workload.NONE : w, null);
        if (!logDecisions) return d;
        ObjectNode log = JSON.createObjectNode().put("time", Instant.now().toString()).put("image", image)
            .put("pinned", d.pinned).put("namespace", w == null ? null : w.namespace()).put("pod", w == null ? null : w.name())
            .put("policy", d.policy).put("verdict", d.verdict.name()).put("allowed", d.allowed).put("audit", d.audit)
            .put("reason", d.reason);
        if (d.seal != null && d.seal.sealedAt() != null)
            log.put("sealedBy", d.seal.sealer()).put("sealedAt", d.seal.sealedAt().toString());
        System.out.println(log);
        return d;
    }

    private Decision decide(Loaded l, String image, Workload w, String unverifiable) {
        boolean auditAll = "audit".equals(l.policy.mode());
        ImageRef ref;
        try {
            ref = ImageRef.parse(image);
        } catch (IllegalArgumentException e) {
            return new Decision(image, null, null, Verdict.FAIL, auditAll, auditAll, e.getMessage(), null);
        }
        Rule rule = l.policy.ruleFor(ref.name(), w);
        if (rule == null)
            return new Decision(image, null, null, Verdict.FAIL, auditAll, auditAll, "No policy covers this image.", null);
        boolean audit = rule.audit(l.policy);
        if ("allow".equals(rule.action()))
            return new Decision(image, null, rule.name(), Verdict.NOT_CHECKED, true, false,
                "Policy \"" + rule.name() + "\" allows this image without a seal.", null);
        if ("deny".equals(rule.action()))
            return new Decision(image, null, rule.name(), Verdict.FAIL, audit, audit,
                "Policy \"" + rule.name() + "\" denies this image.", null);
        if (unverifiable != null) return new Decision(image, null, rule.name(), Verdict.FAIL, audit, audit, unverifiable, null);

        String digest;
        Cached c;
        try {
            digest = l.registry.resolve(ref);
            Key key = new Key(ref.name(), digest, rule);
            c = cache.get(key);
            if (c == null || c.expires < System.currentTimeMillis()) {
                c = verify(l, ref, digest, rule);
                if (cache.size() > 10_000) cache.clear();
                cache.put(key, c);
            }
        } catch (IOException e) {
            // Registry unreachable: deny. The kubelet could not have pulled the image either.
            return new Decision(image, null, rule.name(), Verdict.FAIL, audit, audit, e.getMessage(), null);
        }
        boolean ok = c.verdict == Verdict.PASS || (c.verdict == Verdict.INDETERMINATE && rule.allowIndeterminate());
        return new Decision(image, ref.pinned(digest), rule.name(), c.verdict, ok || audit, !ok && audit, c.reason, c.seal);
    }

    private Cached verify(Loaded l, ImageRef ref, String digest, Rule rule) throws IOException {
        Cached best = null;
        List<byte[]> seals = l.registry.seals(ref, digest);
        // The manifest itself is only needed for a hybrid seal's post-quantum signer (it signs the SHA-512).
        byte[] manifest = seals.isEmpty() ? null : l.registry.manifest(ref, digest);
        for (byte[] p7s : seals)
            for (Seal seal : verifier.verify(p7s, digest, manifest, rule.trust())) {
                Cached c = judge(rule, seal);
                if (c.verdict == Verdict.PASS) {
                    report(digest, seal);
                    return c;
                }
                if (best == null || (c.verdict == Verdict.INDETERMINATE && best.verdict == Verdict.FAIL)) best = c;
            }
        if (best != null) {
            report(digest, best.seal);
            return best;
        }
        return new Cached(Verdict.FAIL, "No seal found for this image.\n" + requirement(rule), null,
            System.currentTimeMillis() + OTHER_TTL_MS);
    }

    /** The checks, in fixed order; the first "no" decides. */
    static Cached judge(Rule rule, Seal s) {
        // 1. The seal is a valid signature over this digest, by a certificate this gate trusts.
        if (s.indication() != Indication.TOTAL_PASSED
            && !(s.indication() == Indication.INDETERMINATE
                 && (STATUS_UNKNOWN.contains(s.subIndication()) || REVOKED.contains(s.subIndication())))) {
            if (s.subIndication() == SubIndication.NO_CERTIFICATE_CHAIN_FOUND)
                return fail(s, "Sealed by " + s.sealer() + ", whose certificate this gate does not trust.");
            if (s.subIndication() == SubIndication.HASH_FAILURE || s.subIndication() == SubIndication.SIGNED_DATA_NOT_FOUND)
                return fail(s, "The seal does not cover this image digest.");
            return fail(s, "The seal is not valid (" + s.indication() + "/" + s.subIndication() + "): " + String.join(" ", s.errors()));
        }
        // A hybrid seal is only as good as both of its signatures.
        if (s.postQuantumFailure() != null) return fail(s, s.postQuantumFailure());
        if ("eu-trusted-list".equals(rule.trust())) {
            // A chain to a listed service is not enough: the lists must call it a qualified certificate for seals.
            if (!s.qualifiedCertificate())
                return fail(s, "Sealed by " + s.sealer() + ", whose certificate the EU trusted lists do not confirm as a qualified certificate for electronic seals"
                    + (s.level() == null ? "." : " (" + s.level() + ")."));
            // The earliest timestamp decides when the seal was made, so each one has to be of the kind the lists vouch for.
            if (s.unqualifiedTimestamp())
                return fail(s, "The seal carries a timestamp that is not qualified. Under the EU trusted lists every timestamp in a seal must be.");
        }
        // 2. It names the expected organisation.
        var want = rule.seal();
        if (want != null && ((want.organizationIdentifier() != null && !want.organizationIdentifier().equals(s.organizationIdentifier()))
                          || (want.organization() != null && !want.organization().equals(s.organization()))))
            return fail(s, "Sealed by " + s.sealer() + ", not by the expected organisation "
                + (want.organizationIdentifier() != null ? want.organizationIdentifier() : want.organization()) + ".");
        // …and, when the rule asks, the run that made it. The certificate says who sealed; this says which release process asked.
        String notThatRun = want == null || want.run() == null ? null : want.run().mismatch(s.run());
        if (notThatRun != null) return fail(s, notThatRun + "\n" + requirement(rule));
        // 3. A trusted timestamp proves when.
        if (s.sealedAt() == null)
            return fail(s, "The seal carries no timestamp this gate trusts, so its sealing time is unproven.");
        if (rule.qualified() && !s.qualifiedTimestamp())
            return fail(s, "Sealed " + UTC.format(s.sealedAt()) + " with a timestamp that is not qualified.");
        if (rule.sealedBefore() != null && !s.sealedAt().isBefore(rule.sealedBefore()))
            return fail(s, "Sealed " + UTC.format(s.sealedAt()) + "; policy \"" + rule.name()
                + "\" only accepts seals made before " + UTC.format(rule.sealedBefore()) + ".");
        // 4. The certificate was good at that time.
        if (REVOKED.contains(s.subIndication()))
            return fail(s, "Sealed " + UTC.format(s.sealedAt()) + ", after the certificate was revoked"
                + (s.revokedAt() == null ? "." : " (" + UTC.format(s.revokedAt()) + ")."));
        if (s.indication() == Indication.INDETERMINATE)
            return new Cached(Verdict.INDETERMINATE, "Sealed by " + s.sealer() + " " + UTC.format(s.sealedAt())
                + ", but the certificate's status at that time cannot be established (" + s.subIndication() + "): "
                + String.join(" ", s.errors()), s, System.currentTimeMillis() + OTHER_TTL_MS);
        return new Cached(Verdict.PASS, "Sealed by " + s.sealer() + " " + UTC.format(s.sealedAt())
            + (s.level() == null ? "" : ", " + s.level())
            + (s.qualifiedTimestamp() ? ", qualified timestamp" : "")
            + (s.run().isEmpty() ? "" : "; made by " + Policy.RunRule.describe(s.run()))
            + (s.postQuantum() == null ? "." : "; post-quantum signature by " + s.postQuantum() + " verified."),
            s, System.currentTimeMillis() + PASS_TTL_MS);
    }

    private static Cached fail(Seal s, String reason) {
        return new Cached(Verdict.FAIL, reason, s, System.currentTimeMillis() + OTHER_TTL_MS);
    }

    static String requirement(Rule rule) {
        var want = rule.seal();
        String who = want == null ? null : want.organizationIdentifier() != null ? want.organizationIdentifier() : want.organization();
        return "Policy \"" + rule.name() + "\" requires a seal" + (who == null ? "" : " by organisation " + who)
            + (want == null || want.run() == null ? "" : ", made by a run of " + want.run().requirement())
            + (rule.qualified() ? " with a qualified timestamp." : ".");
    }

    /** The ETSI TS 119 102-2 validation report behind a decision, kept for the auditor. */
    private void report(String digest, Seal seal) {
        if (reportDir == null || seal == null || seal.etsiReport() == null) return;
        try {
            Files.writeString(reportDir.resolve(digest.replace(':', '-') + ".xml"), seal.etsiReport());
        } catch (IOException e) {
            System.err.println("image-gate: could not write the validation report for " + digest + ": " + e.getMessage());
        }
    }

    static String utc(Instant t) { return UTC.format(t); }
}
