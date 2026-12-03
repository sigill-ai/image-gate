package ai.sigill.gate;

import ai.sigill.gate.Gate.Decision;
import ai.sigill.gate.Gate.Verdict;
import ai.sigill.gate.Policy.Workload;
import ai.sigill.gate.SealVerifier.Seal;
import ai.sigill.gate.TestPki.Entity;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SubIndication;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The gate against a fake registry and a throwaway PKI: every way a seal can be right or wrong, and every
 * way a policy can be scoped. Seals are made by DSS in the shape Sigill returns (detached CAdES over the digest).
 */
class GateTest {
    static final String ACME_ID = "NTRNO-999999999";
    static final Instant NOW = Instant.now();
    static final Instant TWO_DAYS_AGO = NOW.minus(Duration.ofDays(2)), YESTERDAY = NOW.minus(Duration.ofDays(1)), AN_HOUR_AGO = NOW.minus(Duration.ofHours(1));

    @TempDir static Path tmp;
    static FakeRegistry registry;
    static TestPki pki, strangerPki;
    static Entity acme, other, tsa, stranger, strangerTsa;
    static SealVerifier pinnedCerts, pinnedCa, pinnedCaWithCrl;
    static String repo;

    @BeforeAll
    static void setUp() throws Exception {
        registry = new FakeRegistry();
        repo = registry.host() + "/acme/payments-api";
        pki = new TestPki("Test CA");
        acme = pki.sealCertificate("Acme AS", ACME_ID);
        other = pki.sealCertificate("Other AS", "NTRNO-111111111");
        tsa = pki.tsa();
        strangerPki = new TestPki("Stranger CA");
        stranger = strangerPki.sealCertificate("Acme AS", ACME_ID);   // claims to be Acme, from a CA nobody pinned
        strangerTsa = strangerPki.tsa();

        // Trust set 1: the seal certificates and the TSA certificate themselves are pinned.
        Path certs = Files.createDirectory(tmp.resolve("pinned-certs"));
        TestPki.writePem(certs.resolve("acme.pem"), acme.cert());
        TestPki.writePem(certs.resolve("other.pem"), other.cert());
        TestPki.writePem(certs.resolve("tsa.pem"), tsa.cert());
        pinnedCerts = new SealVerifier(certs);
        // Trust set 2: only the CA is pinned, and there is no revocation data.
        Path ca = Files.createDirectory(tmp.resolve("pinned-ca"));
        TestPki.writePem(ca.resolve("ca.pem"), pki.ca.cert());
        TestPki.writePem(ca.resolve("tsa.pem"), tsa.cert());
        pinnedCa = new SealVerifier(ca);
        // Trust set 3: the CA plus a CRL saying Acme's certificate was revoked yesterday.
        Path crl = Files.createDirectory(tmp.resolve("pinned-ca-crl"));
        TestPki.writePem(crl.resolve("ca.pem"), pki.ca.cert());
        TestPki.writePem(crl.resolve("tsa.pem"), tsa.cert());
        Files.write(crl.resolve("ca.crl"), pki.crl(Map.of(acme.cert(), YESTERDAY)));
        pinnedCaWithCrl = new SealVerifier(crl);
    }

    @AfterAll static void tearDown() { registry.close(); }

    static final String ACME_POLICY = """
        policies:
          - name: acme-production
            images: ['*/acme/*']
            seal:
              organizationIdentifier: NTRNO-999999999
        """;

    static Gate gate(String policyYaml, SealVerifier trust) throws Exception {
        return new Gate(Policy.parse(policyYaml), registry.client(), trust);
    }

    /** Pushes a fresh image under a unique tag and returns its digest. */
    static String push(String tag) { return registry.push("acme/payments-api", tag, tag + System.nanoTime()); }

    static void attach(String digest, byte[] seal) { registry.attach("acme/payments-api", digest, seal); }

    // ── a seal can be right ─────────────────────────────────────────────────────────────────────────────────

    @Test void sealedImageIsAllowedAndPinnedToItsDigest() throws Exception {
        String digest = push("v1");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        Decision d = gate(ACME_POLICY, pinnedCerts).decide(repo + ":v1", Workload.NONE);
        assertEquals(Verdict.PASS, d.verdict(), d.reason());
        assertTrue(d.allowed());
        assertEquals(repo + ":v1@" + digest, d.pinned());
        assertEquals("Acme AS", d.seal().organization());
        assertEquals(AN_HOUR_AGO.getEpochSecond(), d.seal().sealedAt().getEpochSecond());
        assertTrue(d.seal().etsiReport().contains("ValidationReport"), "an ETSI TS 119 102-2 report backs the decision");
    }

    @Test void certificatesInASealCanBeListedForPinning() throws Exception {
        var found = SealVerifier.signers(TestPki.seal(acme, "sha256:" + "a".repeat(64), tsa, AN_HOUR_AGO));
        assertEquals(java.util.List.of("seal", "tsa"), found.stream().map(SealVerifier.Signer::role).toList());
        assertArrayEquals(acme.cert().getEncoded(), found.get(0).der());
        assertArrayEquals(tsa.cert().getEncoded(), found.get(1).der());
    }

    @Test void sealIsFoundThroughTheTagFallbackWhenTheRegistryHasNoReferrersApi() throws Exception {
        String digest = push("fallback");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        registry.referrersApi = false;
        try {
            assertEquals(Verdict.PASS, gate(ACME_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE).verdict());
        } finally {
            registry.referrersApi = true;
        }
    }

    @Test void aSecondValidSealIsEnoughWhenTheFirstIsJunk() throws Exception {
        String digest = push("two-seals");
        attach(digest, "not a signature".getBytes());
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        assertEquals(Verdict.PASS, gate(ACME_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE).verdict());
    }

    // ── a seal can be wrong (the attacks the gate claims to stop) ───────────────────────────────────────────

    @Test void imageWithoutSealIsDenied() throws Exception {
        push("unsealed");
        Decision d = gate(ACME_POLICY, pinnedCerts).decide(repo + ":unsealed", Workload.NONE);
        assertDenied(d, "No seal found for this image.");
        assertTrue(d.reason().contains("requires a seal by organisation " + ACME_ID), d.reason());
    }

    @Test void tagMovedToAnotherImageIsDenied() throws Exception {
        String sealed = push("release");
        attach(sealed, TestPki.seal(acme, sealed, tsa, AN_HOUR_AGO));
        Gate gate = gate(ACME_POLICY, pinnedCerts);
        assertEquals(Verdict.PASS, gate.decide(repo + ":release", Workload.NONE).verdict());
        String swapped = push("release");   // same tag, different image, no seal
        Decision d = gate.decide(repo + ":release", Workload.NONE);
        assertDenied(d, "No seal found");
        assertTrue(d.pinned().endsWith(swapped));
    }

    @Test void sealCopiedFromAnotherImageIsDenied() throws Exception {
        String sealed = push("genuine"), target = push("impostor");
        attach(target, TestPki.seal(acme, sealed, tsa, AN_HOUR_AGO));
        assertDenied(gate(ACME_POLICY, pinnedCerts).decide(repo + "@" + target, Workload.NONE), "does not cover this image digest");
    }

    @Test void validSealFromAnotherOrganisationIsDenied() throws Exception {
        String digest = push("other-org");
        attach(digest, TestPki.seal(other, digest, tsa, AN_HOUR_AGO));
        assertDenied(gate(ACME_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE),
            "Sealed by Other AS (NTRNO-111111111), not by the expected organisation " + ACME_ID);
    }

    @Test void sealFromAnUntrustedCertificateIsDeniedEvenWhenIndeterminateIsAllowed() throws Exception {
        String digest = push("stranger");
        attach(digest, TestPki.seal(stranger, digest, tsa, AN_HOUR_AGO));
        Decision d = gate(ACME_POLICY + "    onIndeterminate: allow\n", pinnedCerts).decide(repo + "@" + digest, Workload.NONE);
        assertDenied(d, "whose certificate this gate does not trust");
    }

    @Test void sealWithoutTimestampIsDenied() throws Exception {
        String digest = push("no-timestamp");
        attach(digest, TestPki.seal(acme, digest, null, AN_HOUR_AGO));
        assertDenied(gate(ACME_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE), "no timestamp this gate trusts");
    }

    @Test void timestampFromAnUntrustedTsaDoesNotProveTheTime() throws Exception {
        String digest = push("stranger-tsa");
        attach(digest, TestPki.seal(acme, digest, strangerTsa, TWO_DAYS_AGO));   // "backdated" by a TSA of the attacker's
        assertDenied(gate(ACME_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE), "no timestamp this gate trusts");
    }

    // ── the timestamp is what the decision rests on ─────────────────────────────────────────────────────────

    @Test void sealedBeforeRevocationIsStillAllowed() throws Exception {
        String digest = push("before-revocation");
        attach(digest, TestPki.seal(acme, digest, tsa, TWO_DAYS_AGO));
        Decision d = gate(ACME_POLICY, pinnedCaWithCrl).decide(repo + "@" + digest, Workload.NONE);
        assertEquals(Verdict.PASS, d.verdict(), d.reason());
    }

    @Test void sealedAfterRevocationIsDeniedEvenWhenIndeterminateIsAllowed() throws Exception {
        String digest = push("after-revocation");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        Decision d = gate(ACME_POLICY + "    onIndeterminate: allow\n", pinnedCaWithCrl).decide(repo + "@" + digest, Workload.NONE);
        assertDenied(d, "after the certificate was revoked");
    }

    /** Pinning a seal certificate is a statement of trust in that certificate: a CRL does not override it. */
    @Test void pinnedSealCertificateIsNotCheckedForRevocation() throws Exception {
        Path dir = Files.createDirectory(tmp.resolve("pinned-cert-and-crl"));
        TestPki.writePem(dir.resolve("acme.pem"), acme.cert());
        TestPki.writePem(dir.resolve("ca.pem"), pki.ca.cert());
        TestPki.writePem(dir.resolve("tsa.pem"), tsa.cert());
        Files.write(dir.resolve("ca.crl"), pki.crl(Map.of(acme.cert(), YESTERDAY)));
        String digest = push("pinned-but-revoked");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        Decision d = gate(ACME_POLICY, new SealVerifier(dir)).decide(repo + "@" + digest, Workload.NONE);
        assertEquals(Verdict.PASS, d.verdict(), d.reason());
    }

    @Test void unknownRevocationStatusIsIndeterminateAndDeniedByDefault() throws Exception {
        String digest = push("status-unknown");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        Decision d = gate(ACME_POLICY, pinnedCa).decide(repo + "@" + digest, Workload.NONE);
        assertEquals(Verdict.INDETERMINATE, d.verdict(), d.reason());
        assertFalse(d.allowed());

        Decision lenient = gate(ACME_POLICY + "    onIndeterminate: allow\n", pinnedCa).decide(repo + "@" + digest, Workload.NONE);
        assertTrue(lenient.allowed());
        assertEquals(Verdict.INDETERMINATE, lenient.verdict(), "allowed, but never reported as valid");
    }

    /**
     * After the seal certificate expires, a seal made while it was valid passes only if the gate still has proof the
     * certificate was good then: the certificate itself is pinned, or revocation data from before the expiry exists.
     * A CA usually drops expired certificates from its CRL, so a CRL issued afterwards proves nothing.
     */
    @Test void sealMadeWhileTheCertificateWasValidAfterItExpires() throws Exception {
        Entity expired = pki.sealCertificate("Acme AS", ACME_ID, YESTERDAY);
        String digest = push("expired-cert");
        attach(digest, TestPki.seal(expired, digest, tsa, TWO_DAYS_AGO));

        // The expired seal certificate itself is pinned.
        Path pinned = Files.createDirectory(tmp.resolve("expired-pinned"));
        TestPki.writePem(pinned.resolve("seal.pem"), expired.cert());
        TestPki.writePem(pinned.resolve("tsa.pem"), tsa.cert());
        Decision leaf = gate(ACME_POLICY, new SealVerifier(pinned)).decide(repo + "@" + digest, Workload.NONE);
        assertEquals(Verdict.PASS, leaf.verdict(), leaf.reason());

        // The CA is pinned, with a CRL issued while the certificate was still valid (after sealing, before expiry).
        Path fresh = Files.createDirectory(tmp.resolve("expired-ca-crl-then"));
        TestPki.writePem(fresh.resolve("ca.pem"), pki.ca.cert());
        TestPki.writePem(fresh.resolve("tsa.pem"), tsa.cert());
        Files.write(fresh.resolve("ca.crl"), pki.crl(Map.of(), NOW.minus(Duration.ofHours(36))));
        Decision then = gate(ACME_POLICY, new SealVerifier(fresh)).decide(repo + "@" + digest, Workload.NONE);
        assertEquals(Verdict.PASS, then.verdict(), then.reason());

        // The CA is pinned, with only a CRL issued after the certificate expired.
        Path late = Files.createDirectory(tmp.resolve("expired-ca-crl-now"));
        TestPki.writePem(late.resolve("ca.pem"), pki.ca.cert());
        TestPki.writePem(late.resolve("tsa.pem"), tsa.cert());
        Files.write(late.resolve("ca.crl"), pki.crl(Map.of()));
        Decision now = gate(ACME_POLICY, new SealVerifier(late)).decide(repo + "@" + digest, Workload.NONE);
        assertEquals(Verdict.INDETERMINATE, now.verdict(), now.reason());
        assertFalse(now.allowed());
    }

    @Test void sealedBeforeShutsOutEverythingSealedAfterAnIncident() throws Exception {
        String early = push("early"), late = push("late");
        attach(early, TestPki.seal(acme, early, tsa, TWO_DAYS_AGO));
        attach(late, TestPki.seal(acme, late, tsa, AN_HOUR_AGO));
        Gate gate = gate(ACME_POLICY + "    timestamp:\n      sealedBefore: " + YESTERDAY + "\n", pinnedCerts);
        assertEquals(Verdict.PASS, gate.decide(repo + "@" + early, Workload.NONE).verdict());
        assertDenied(gate.decide(repo + "@" + late, Workload.NONE), "only accepts seals made before");
    }

    // ── which run made the seal ─────────────────────────────────────────────────────────────────────────────

    static final String ARC = "1.3.6.1.4.1.57264.1.";

    /** The run identity Sigill signs into a seal for a GitHub Actions run (docs/run-identity-in-seal-spec.md in the platform). */
    static Map<String, String> run(String repository, String id, String workflow, String ref, String environment) {
        Map<String, String> run = new java.util.LinkedHashMap<>();
        run.put(ARC + "8", "https://token.actions.githubusercontent.com");
        run.put(ARC + "12", "https://github.com/" + repository);
        run.put(ARC + "13", "0123456789abcdef0123456789abcdef01234567");
        run.put(ARC + "14", ref);
        run.put(ARC + "15", id);
        run.put(ARC + "18", "https://github.com/" + repository + "/.github/workflows/" + workflow + "@" + ref);
        run.put(ARC + "21", "https://github.com/" + repository + "/actions/runs/5121/attempts/1");
        if (environment != null) run.put(ARC + "23", environment);
        return run;
    }

    static final Map<String, String> RELEASE_RUN = run("acme/payments-api", "424242", "release.yml", "refs/tags/v2.4.1", "release-signing");
    static final String RUN_POLICY = ACME_POLICY
        + "      run: {repository: acme/payments-api, repositoryId: 424242, workflow: release.yml, ref: 'refs/tags/v*', environment: release-signing}\n";

    static String sealedByRun(String tag, Map<String, String> run) throws Exception {
        String digest = push(tag);
        attach(digest, TestPki.sealWithRuns(java.util.List.of(acme), java.util.Collections.singletonList(run), digest, tsa, AN_HOUR_AGO));
        return digest;
    }

    @Test void aSealMadeByTheNamedRunIsAllowed_AndTheDecisionSaysWhichRun() throws Exception {
        Decision d = gate(RUN_POLICY, pinnedCerts).decide(repo + "@" + sealedByRun("run-ok", RELEASE_RUN), Workload.NONE);
        assertEquals(Verdict.PASS, d.verdict(), d.reason());
        assertTrue(d.reason().contains("made by acme/payments-api · release.yml @ refs/tags/v2.4.1 · environment release-signing"), d.reason());
        assertEquals(RELEASE_RUN, d.seal().run());
        // A rule that does not ask leaves such a seal alone, and still says which run made it.
        assertEquals(Verdict.PASS, gate(ACME_POLICY, pinnedCerts).decide(repo + ":run-ok", Workload.NONE).verdict());
    }

    @Test void aSealThatNamesNoRunIsRefusedWhenThePolicyAsksForOne() throws Exception {
        String digest = push("run-none");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));   // sealed by the right organisation, by hand or by a key
        Decision d = gate(RUN_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE);
        assertDenied(d, "The seal does not say which run made it.");
        assertTrue(d.reason().contains("made by a run of acme/payments-api (id 424242), workflow release.yml, ref refs/tags/v*, environment release-signing"), d.reason());
    }

    @Test void everyPartOfTheRunMustFit() throws Exception {
        Gate gate = gate(RUN_POLICY, pinnedCerts);
        Map<String, Map<String, String>> wrong = new java.util.LinkedHashMap<>();
        wrong.put("not by repository acme/payments-api", run("acme/other", "424242", "release.yml", "refs/tags/v2.4.1", "release-signing"));
        wrong.put("not by repository id 424242", run("acme/payments-api", "999", "release.yml", "refs/tags/v2.4.1", "release-signing"));   // the name, re-created
        wrong.put("not by workflow release.yml", run("acme/payments-api", "424242", "ci.yml", "refs/tags/v2.4.1", "release-signing"));
        wrong.put("not from a ref matching refs/tags/v*", run("acme/payments-api", "424242", "release.yml", "refs/heads/main", "release-signing"));
        wrong.put("outside any environment, not in environment release-signing", run("acme/payments-api", "424242", "release.yml", "refs/tags/v2.4.1", null));
        wrong.put("in environment staging, not in environment release-signing", run("acme/payments-api", "424242", "release.yml", "refs/tags/v2.4.1", "staging"));
        Map<String, String> elsewhere = new java.util.LinkedHashMap<>(RELEASE_RUN);
        elsewhere.put(ARC + "8", "https://gitlab.example.com");
        wrong.put("not a GitHub Actions run", elsewhere);
        // A workflow file whose name only ends like the expected one, and one that hides it before another "@".
        Map<String, String> lookalike = new java.util.LinkedHashMap<>(RELEASE_RUN);
        lookalike.put(ARC + "18", "https://github.com/acme/payments-api/.github/workflows/not-release.yml@refs/tags/v2.4.1");
        wrong.put("not by workflow release.yml.", lookalike);
        Map<String, String> hidden = new java.util.LinkedHashMap<>(RELEASE_RUN);
        hidden.put(ARC + "18", "https://github.com/acme/payments-api/.github/workflows/release.yml@x@refs/tags/v2.4.1");
        wrong.put(", not by workflow release.yml.", hidden);
        int n = 0;
        for (var e : wrong.entrySet())
            assertDenied(gate.decide(repo + "@" + sealedByRun("run-wrong-" + n++, e.getValue()), Workload.NONE), e.getKey());
    }

    @Test void aRunIdentityOnlyOneSignerCarriesCountsAsNone() throws Exception {
        // Two signatures by the organisation, both valid: the release run's attribute on one, nothing on the other. A
        // signature that does not cover the claim does not vouch for it, and an added signer must not be able to lend one.
        String digest = push("run-one-of-two");
        attach(digest, TestPki.sealWithRuns(java.util.List.of(acme, acme), java.util.Arrays.asList(RELEASE_RUN, null), digest, tsa, AN_HOUR_AGO));
        assertDenied(gate(RUN_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE), "does not say which run made it");
        // …and two signers that name different runs.
        String split = push("run-split");
        attach(split, TestPki.sealWithRuns(java.util.List.of(acme, acme),
            java.util.List.of(RELEASE_RUN, run("acme/other", "1", "release.yml", "refs/tags/v2.4.1", "release-signing")), split, tsa, AN_HOUR_AGO));
        assertDenied(gate(RUN_POLICY, pinnedCerts).decide(repo + "@" + split, Workload.NONE), "does not say which run made it");
        // Both carrying the same one is what a hybrid seal looks like.
        String both = push("run-both");
        attach(both, TestPki.sealWithRuns(java.util.List.of(acme, acme), java.util.List.of(RELEASE_RUN, RELEASE_RUN), both, tsa, AN_HOUR_AGO));
        assertEquals(Verdict.PASS, gate(RUN_POLICY, pinnedCerts).decide(repo + "@" + both, Workload.NONE).verdict());
    }

    @Test void aRunWrittenAsRolesTheSignerClaimsIsNotARunIdentity() throws Exception {
        // signer-attributes-v2 describes the signer, and validators show its strings as claimed roles. Sigill does not
        // write a run there, so a seal that has one there did not get it from Sigill's run-identity path.
        String digest = push("run-as-roles");
        attach(digest, TestPki.sealWithRuns(java.util.List.of(acme), java.util.List.of(RELEASE_RUN), digest, tsa, AN_HOUR_AGO, true));
        assertDenied(gate(RUN_POLICY, pinnedCerts).decide(repo + "@" + digest, Workload.NONE), "does not say which run made it");
    }

    @Test void theRunIdentityIsReadFromASealThePlatformMade() throws Exception {
        // A hybrid seal from Sigill's own builder (platform test RunIdentity_IsCarriedAndSignedByBothSigners): a classical
        // and an ML-DSA signer, each carrying the same three attributes. This is the bytes-level agreement between the
        // two repositories; the keys are throwaway, so only the reading is checked here.
        byte[] p7s = GateTest.class.getResourceAsStream("/run-identity/platform-hybrid-run-identity.p7s").readAllBytes();
        assertEquals(Map.of(
            ARC + "12", "https://github.com/acme/payments-api",
            ARC + "18", "https://github.com/acme/payments-api/.github/workflows/release.yml@refs/tags/v2.4.1",
            ARC + "23", "release-signing"), SealVerifier.runIdentity(p7s));
    }

    @Test void aRunRequirementMustNameARepository() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> Policy.parse("policies:\n  - name: x\n    images: ['*']\n    seal: {run: {workflow: release.yml}}\n"));
        assertEquals("424242", Policy.parse("policies:\n  - name: x\n    images: ['*']\n    seal: {run: {repositoryId: 424242}}\n").policies().get(0).seal().run().repositoryId());
    }

    @Test void pinnedTsaIsNotAQualifiedTimestamp() throws Exception {
        String digest = push("not-qualified");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        assertDenied(gate(ACME_POLICY + "    timestamp:\n      qualified: true\n", pinnedCerts).decide(repo + "@" + digest, Workload.NONE),
            "timestamp that is not qualified");
    }

    // ── hybrid seals: a classic and a post-quantum signature over the same image ───────────────────────────

    /**
     * src/test/resources/hybrid is a real hybrid seal made by a Sigill development instance over a small image
     * manifest: an RSA-PSS signer with a timestamp (judged by DSS) and an ML-DSA-87 signer (RFC 9882, checked here).
     * It also keeps the gate honest against Sigill's real output, not only against seals DSS made in these tests.
     */
    static Decision hybrid(boolean pinPostQuantumCertificate, String name) throws Exception {
        Path fixture = Path.of(GateTest.class.getResource("/hybrid/manifest.json").toURI()).getParent();
        Path trust = Files.createDirectory(tmp.resolve(name));
        Files.copy(fixture.resolve("trust/seal.pem"), trust.resolve("seal.pem"));
        Files.copy(fixture.resolve("trust/tsa.pem"), trust.resolve("tsa.pem"));
        if (pinPostQuantumCertificate) Files.copy(fixture.resolve("pqc.pem"), trust.resolve("pqc.pem"));
        String digest = registry.push("acme/hybrid", name, Files.readAllBytes(fixture.resolve("manifest.json")));
        registry.attach("acme/hybrid", digest, Files.readAllBytes(fixture.resolve("manifest.json.p7s")));
        Policy policy = Policy.parse("policies:\n  - {name: hybrid, images: ['*'], seal: {organization: Acme AS}}\n");
        return new Gate(policy, registry.client(), new SealVerifier(trust)).decide(registry.host() + "/acme/hybrid:" + name, Workload.NONE);
    }

    @Test void hybridSealPassesWhenBothSignaturesHold() throws Exception {
        Decision d = hybrid(true, "hybrid-pinned");
        assertEquals(Verdict.PASS, d.verdict(), d.reason());
        assertEquals("Sigill Platform PQC Seal", d.seal().postQuantum());
        assertTrue(d.reason().contains("post-quantum signature by Sigill Platform PQC Seal verified"), d.reason());
    }

    @Test void hybridSealIsRefusedWhenItsPostQuantumCertificateIsNotPinned() throws Exception {
        assertDenied(hybrid(false, "hybrid-unpinned"), "post-quantum signature by Sigill Platform PQC Seal, whose certificate this gate does not trust");
    }

    @Test void certificatesOfAHybridSealIncludeThePostQuantumSigner() throws Exception {
        var found = SealVerifier.signers(GateTest.class.getResourceAsStream("/hybrid/manifest.json.p7s").readAllBytes());
        assertEquals(java.util.List.of("seal", "tsa", "pqc"), found.stream().map(SealVerifier.Signer::role).toList());
    }

    // ── the EU trusted lists ────────────────────────────────────────────────────────────────────────────────

    static final String SIGILL = "{organizationIdentifier: 'NTRNO-937 798 970'}";
    static final String SIGILL_EU = "{trust: eu-trusted-list, organizationIdentifier: 'NTRNO-937 798 970'}";
    static TrustedLists lists;

    /**
     * src/test/resources/eu-trusted-lists holds the EU list of lists and the Estonian and Lithuanian lists as fetched
     * on 2026-12-02: the ones that cover the CA and the timestamp authority of the seal below.
     * shortcut: these fixtures stop verifying when the certificates that signed them expire; fetch them again then.
     */
    static TrustedLists lists() throws Exception {
        if (lists == null) {
            lists = new TrustedLists(Path.of(GateTest.class.getResource("/eu-trusted-lists").toURI()), true);
            assertEquals(2, lists.refresh(false), "the Estonian and the Lithuanian list must verify");
        }
        return lists;
    }

    /**
     * src/test/resources/release is the production seal of image-gate 0.1.0: the Sigill Platform Seal, a qualified
     * timestamp from BalTstamp, and a post-quantum signature. Every rule here also demands a qualified timestamp.
     */
    static Decision release(String name, String sealRule, boolean withLists, String... pinned) throws Exception {
        Path fixture = Path.of(GateTest.class.getResource("/release/image-gate.manifest.json").toURI()).getParent();
        Path trust = Files.createDirectory(tmp.resolve(name));
        for (String file : pinned) Files.copy(fixture.resolve("trust/" + file), trust.resolve(file));
        SealVerifier verifier = new SealVerifier(trust);
        if (withLists) verifier.euTrustedLists(lists()::source);
        String digest = registry.push("sigill-ai/image-gate", name, Files.readAllBytes(fixture.resolve("image-gate.manifest.json")));
        registry.attach("sigill-ai/image-gate", digest, Files.readAllBytes(fixture.resolve("image-gate.manifest.json.p7s")));
        Policy policy = Policy.parse("policies:\n  - name: release\n    images: ['*']\n    seal: " + sealRule + "\n    timestamp: {qualified: true}\n");
        return new Gate(policy, registry.client(), verifier).decide(registry.host() + "/sigill-ai/image-gate:" + name, Workload.NONE);
    }

    static final String PQC = "sigill-platform-pqc-seal.pem";
    static final String[] ALL_PINNED = {"sigill-platform-seal.pem", PQC, "tsa-baltstamp-qtsa-tsu1.pem", "tsa-sk-timestamping-unit-2026e.pem"};

    @Test void euTrustedListsVouchForAQualifiedCertificateAndTimestampWithNothingPinnedForThem() throws Exception {
        Decision d = release("eu", SIGILL_EU, true, PQC);
        assertEquals(Verdict.PASS, d.verdict(), d.reason());
        assertEquals("AdESeal-QC", d.seal().level());
        assertTrue(d.seal().qualifiedTimestamp());
        assertFalse(d.seal().pinnedCertificate());
        assertTrue(d.reason().contains("AdESeal-QC, qualified timestamp"), d.reason());
    }

    @Test void euTrustedListsStillNeedTheExpectedOrganisation() throws Exception {
        assertDenied(release("eu-other", "{trust: eu-trusted-list, organizationIdentifier: NTRNO-999999999}", true, PQC),
            "not by the expected organisation NTRNO-999999999");
    }

    @Test void aSealTheEuTrustedListsDoNotCoverIsRefusedUnderThem() throws Exception {
        String digest = push("eu-unlisted");
        attach(digest, TestPki.seal(acme, digest, tsa, AN_HOUR_AGO));
        SealVerifier verifier = new SealVerifier(tmp.resolve("eu"));   // holds only the post-quantum certificate
        verifier.euTrustedLists(lists()::source);
        Decision d = gate("policies:\n  - name: eu\n    images: ['*']\n    seal: {trust: eu-trusted-list, organizationIdentifier: " + ACME_ID + "}\n", verifier)
            .decide(repo + "@" + digest, Workload.NONE);
        assertDenied(d, "Acme AS");
    }

    @Test void underPinnedTrustTheListsStillTellThatTheTimestampIsQualified() throws Exception {
        Decision d = release("pinned-lists", SIGILL, true, ALL_PINNED);
        assertEquals(Verdict.PASS, d.verdict(), d.reason());
        assertTrue(d.seal().pinnedCertificate());
        assertEquals("AdESeal-QC", d.seal().level());
    }

    @Test void underPinnedTrustTheListsDoNotMakeAnUnpinnedSealTrusted() throws Exception {
        assertDenied(release("pinned-nothing", SIGILL, true, PQC), "whose certificate this gate does not trust");
    }

    @Test void listsCanBeLoadedAgainWhileInUse() throws Exception {
        assertEquals(2, lists().refresh(false));
        assertEquals(Verdict.PASS, release("eu-reloaded", SIGILL_EU, true, PQC).verdict());
    }

    @Test void aListOfListsThatWasChangedOrIsMissingGivesNoTrustAtAll() throws Exception {
        Path changed = Files.createDirectory(tmp.resolve("changed-lists"));
        try (var files = Files.list(Path.of(GateTest.class.getResource("/eu-trusted-lists").toURI()))) {
            for (Path f : files.toList()) Files.copy(f, changed.resolve(f.getFileName()));
        }
        Path lotl = changed.resolve("https___ec_europa_eu_tools_lotl_eu_lotl_xml");
        Files.writeString(lotl, Files.readString(lotl).replaceFirst("European Commission", "European Comission"));
        TrustedLists eu = new TrustedLists(changed, true);
        assertEquals(0, eu.refresh(false));
        assertEquals(0, eu.source().getNumberOfCertificates());
        assertTrue(eu.status().startsWith("0 EU trusted lists in use"), eu.status());
        assertEquals(0, new TrustedLists(Files.createDirectory(tmp.resolve("empty-lists")), true).refresh(false));
    }

    static Seal judged(Indication indication, SubIndication sub, String level, boolean qualifiedCertificate, boolean unqualifiedTimestamp) {
        return new Seal(indication, sub, java.util.List.of(), "SIGILL AS", "NTRNO-937 798 970", "Sigill Platform Seal", false,
            AN_HOUR_AGO, true, "A qualified TSA", "CAdES", null, null, null, null, level, qualifiedCertificate, unqualifiedTimestamp, Map.of());
    }

    /** The cases no real seal at hand shows: what Gate.judge makes of DSS's findings under the EU trusted lists. */
    @Test void underTheEuListsOnlyASealCertificateCountsAndEveryTimestampMustBeQualified() throws Exception {
        Policy.Rule rule = Policy.parse("policies:\n  - name: eu\n    images: ['*']\n    seal: " + SIGILL_EU + "\n    onIndeterminate: allow\n").policies().get(0);
        assertEquals(Verdict.PASS, Gate.judge(rule, judged(Indication.TOTAL_PASSED, null, "AdESeal-QC", true, false)).verdict());

        // a qualified signature of a natural person, whose certificate may well carry the organisation's identifier
        var person = Gate.judge(rule, judged(Indication.TOTAL_PASSED, null, "AdESig-QC", false, false));
        assertEquals(Verdict.FAIL, person.verdict());
        assertTrue(person.reason().contains("qualified certificate for electronic seals (AdESig-QC)"), person.reason());

        // a second timestamp of a lesser kind could move the sealing time to before a revocation
        var backdated = Gate.judge(rule, judged(Indication.TOTAL_PASSED, null, "AdESeal-QC", true, true));
        assertEquals(Verdict.FAIL, backdated.verdict());
        assertTrue(backdated.reason().contains("timestamp that is not qualified"), backdated.reason());

        // revoked before sealing stays refused, whatever onIndeterminate says; an unknown status follows it
        assertEquals(Verdict.FAIL, Gate.judge(rule, judged(Indication.INDETERMINATE, SubIndication.REVOKED_NO_POE, "Indeterminate AdESeal-QC", true, false)).verdict());
        assertEquals(Verdict.INDETERMINATE, Gate.judge(rule, judged(Indication.INDETERMINATE, SubIndication.TRY_LATER, "Indeterminate AdESeal-QC", true, false)).verdict());
    }

    @Test void withoutTheListsNoTimestampCountsAsQualified() throws Exception {
        assertDenied(release("no-lists", SIGILL, false, ALL_PINNED), "timestamp that is not qualified");
        assertDenied(release("no-lists-eu", SIGILL_EU, false, ALL_PINNED), "no EU trusted lists loaded");
    }

    // ── policy: down to the namespace and the pod ───────────────────────────────────────────────────────────

    static final String SCOPED = """
        policies:
          - name: batch-may-run-anything
            match:
              namespaces: [batch-*]
              podLabels: {tier: scratch}
            images: ['*']
            action: allow
          - name: canary-audit
            match:
              namespaces: [prod]
              podNames: [canary-*]
            images: ['*/acme/*']
            mode: audit
            seal: {organizationIdentifier: NTRNO-999999999}
          - name: prod
            match:
              namespaces: [prod]
            images: ['*/acme/*']
            seal: {organizationIdentifier: NTRNO-999999999}
        """;

    @Test void policyIsChosenByNamespacePodNameAndPodLabels() throws Exception {
        Gate gate = gate(SCOPED, pinnedCerts);
        String unsealed = repo + "@" + push("scoped");

        Decision prod = gate.decide(unsealed, new Workload("prod", "payments-api-7d9f", Map.of()));
        assertEquals("prod", prod.policy());
        assertFalse(prod.allowed());

        Decision canary = gate.decide(unsealed, new Workload("prod", "canary-payments-", Map.of()));
        assertEquals("canary-audit", canary.policy());
        assertTrue(canary.allowed() && canary.audit(), "audit mode reports the failure and lets the pod in");
        assertEquals(Verdict.FAIL, canary.verdict());

        Decision scratch = gate.decide(unsealed, new Workload("batch-eu", "job-1", Map.of("tier", "scratch")));
        assertEquals(Verdict.NOT_CHECKED, scratch.verdict());
        assertTrue(scratch.allowed());

        // Same namespace, without the label: no rule covers it, and an uncovered image is denied.
        Decision unlabelled = gate.decide(unsealed, new Workload("batch-eu", "job-1", Map.of()));
        assertNull(unlabelled.policy());
        assertDenied(unlabelled, "No policy covers this image.");
    }

    @Test void policyFileRejectsTyposAndBadValues() {
        assertThrows(Exception.class, () -> Policy.parse("policies:\n  - name: x\n    images: ['*']\n    acton: allow\n"));
        assertThrows(IllegalArgumentException.class, () -> Policy.parse("mode: permissive\npolicies:\n  - name: x\n    images: ['*']\n"));
        assertThrows(IllegalArgumentException.class, () -> Policy.parse("policies:\n  - name: x\n    images: ['*']\n    timestamp: {sealedBefore: yesterday}\n"));
        // The EU lists vouch for every organisation with a qualified certificate: a rule under them must name one.
        assertThrows(IllegalArgumentException.class, () -> Policy.parse("policies:\n  - name: x\n    images: ['*']\n    seal: {trust: eu-trusted-list, organization: Acme AS}\n"));
    }

    @Test void imageReferencesAreNormalisedLikeARuntimeDoes() {
        assertEquals("docker.io/library/nginx:latest", ImageRef.parse("nginx").toString());
        assertEquals("docker.io/acme/api:v1", ImageRef.parse("acme/api:v1").toString());
        assertEquals("localhost:5000/acme/api:latest", ImageRef.parse("localhost:5000/acme/api").toString());
        ImageRef pinned = ImageRef.parse("ghcr.io/acme/api:v1@sha256:" + "a".repeat(64));
        assertEquals("ghcr.io/acme/api", pinned.name());
        assertEquals("sha256:" + "a".repeat(64), pinned.digest());
        assertThrows(IllegalArgumentException.class, () -> ImageRef.parse("ghcr.io/acme/api@sha512:" + "a".repeat(128)));
        assertThrows(IllegalArgumentException.class, () -> ImageRef.parse("ghcr.io/acme/api:v1 --privileged"));
    }

    // ── Kubernetes admission ────────────────────────────────────────────────────────────────────────────────

    @Test void webhookPinsPodImagesAndRefusesAnUnsealedDeployment() throws Exception {
        String sealed = push("k8s-sealed");
        attach(sealed, TestPki.seal(acme, sealed, tsa, AN_HOUR_AGO));
        push("k8s-unsealed");
        Webhook hook = new Webhook(gate(SCOPED, pinnedCerts));
        ObjectMapper json = new ObjectMapper();

        JsonNode pod = json.readTree("""
            {"request": {"uid": "u1", "kind": {"kind": "Pod"}, "namespace": "prod", "operation": "CREATE", "object": {
              "metadata": {"generateName": "payments-api-7d9f-"},
              "spec": {"initContainers": [{"name": "init", "image": "%1$s:k8s-sealed"}],
                       "containers": [{"name": "app", "image": "%1$s:k8s-sealed"}]}}}}""".formatted(repo));
        JsonNode resp = hook.review(pod, true).path("response");
        assertTrue(resp.path("allowed").asBoolean(), resp.toString());
        assertEquals("u1", resp.path("uid").asText());
        JsonNode patch = json.readTree(Base64.getDecoder().decode(resp.path("patch").asText()));
        assertEquals(2, patch.size());
        assertEquals("/spec/initContainers/0/image", patch.get(1).path("path").asText());
        assertEquals(repo + ":k8s-sealed@" + sealed, patch.get(0).path("value").asText());
        assertFalse(hook.review(pod, false).path("response").has("patch"), "/validate never changes the object");

        JsonNode deployment = json.readTree("""
            {"request": {"uid": "u2", "kind": {"kind": "Deployment"}, "namespace": "prod", "operation": "CREATE", "object": {
              "metadata": {"name": "payments-api"},
              "spec": {"template": {"metadata": {"labels": {"app": "payments-api"}},
                       "spec": {"containers": [{"name": "app", "image": "%1$s:k8s-sealed"},
                                               {"name": "sidecar", "image": "%1$s:k8s-unsealed"}]}}}}}}""".formatted(repo));
        resp = hook.review(deployment, false).path("response");
        assertFalse(resp.path("allowed").asBoolean());
        String message = resp.path("status").path("message").asText();
        assertTrue(message.contains(":k8s-unsealed@sha256:") && message.contains("No seal found for this image."), message);
        assertFalse(message.contains(":k8s-sealed@"), "only the refused image is named");

        JsonNode canary = json.readTree("""
            {"request": {"uid": "u3", "kind": {"kind": "Pod"}, "namespace": "prod", "operation": "CREATE", "object": {
              "metadata": {"name": "canary-1"}, "spec": {"containers": [{"name": "app", "image": "%s:k8s-unsealed"}]}}}}""".formatted(repo));
        resp = hook.review(canary, true).path("response");
        assertTrue(resp.path("allowed").asBoolean());
        assertTrue(resp.path("warnings").get(0).asText().contains("No seal found"), "audit mode surfaces as a kubectl warning");
    }

    static void assertDenied(Decision d, String reasonPart) {
        assertFalse(d.allowed(), "expected a denial, got: " + d.reason());
        assertEquals(Verdict.FAIL, d.verdict(), d.reason());
        assertTrue(d.reason().contains(reasonPart), "reason was: " + d.reason());
    }
}
