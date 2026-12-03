package ai.sigill.gate;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The policy file. Rules are tried top to bottom; the first rule whose {@code images} and {@code match} both fit
 * decides. An image no rule covers is denied.
 */
public record Policy(String mode, Map<String, String> registries, List<Rule> policies) {

    public record Rule(String name, Match match, List<String> images, String action, String mode,
                       SealRule seal, TimestampRule timestamp, String onIndeterminate) {
        boolean audit(Policy p) { return "audit".equals(mode != null ? mode : p.mode()); }
        boolean allowIndeterminate() { return "allow".equals(onIndeterminate); }
        String trust() { return seal != null && seal.trust() != null ? seal.trust() : "pinned"; }
        Instant sealedBefore() {
            return timestamp != null && timestamp.sealedBefore() != null ? Instant.parse(timestamp.sealedBefore()) : null;
        }
        boolean qualified() { return timestamp != null && Boolean.TRUE.equals(timestamp.qualified()); }
    }

    /** Where the rule applies. Every field that is set must fit; an unset field fits everything. */
    public record Match(List<String> namespaces, List<String> podNames, Map<String, String> podLabels) {}

    public record SealRule(String organizationIdentifier, String organization, String trust, RunRule run) {}

    /**
     * The GitHub Actions run a seal must say it was made by. A seal made with Sigill's {@code runIdentity} carries
     * that as signed attributes (the identifiers Sigstore's Fulcio uses for the same facts); the certificate says
     * which organisation sealed, this says which release process asked. Every field that is set must fit.
     *
     * @param repository   owner/name, as GitHub writes it; names can be renamed and reused
     * @param repositoryId GitHub's numeric repository id, which cannot
     * @param workflow     the workflow file under .github/workflows/, e.g. release.yml
     * @param ref          the ref the run was for, with {@code *} wildcards, e.g. refs/tags/v*
     * @param environment  the GitHub environment of the sealing job
     */
    public record RunRule(String repository, String repositoryId, String workflow, String ref, String environment) {
        static final String ARC = "1.3.6.1.4.1.57264.1.";
        static final String ISSUER = ARC + "8", REPOSITORY = ARC + "12", COMMIT = ARC + "13", REF = ARC + "14",
            REPOSITORY_ID = ARC + "15", WORKFLOW = ARC + "18", RUN = ARC + "21", ENVIRONMENT = ARC + "23";
        static final String GITHUB_ISSUER = "https://token.actions.githubusercontent.com", GITHUB = "https://github.com/";

        /** Null when the run a seal names fits this rule; otherwise what does not, as a sentence. */
        String mismatch(Map<String, String> run) {
            if (run == null || run.isEmpty()) return "The seal does not say which run made it.";
            if (!GITHUB_ISSUER.equals(run.get(ISSUER))) return "The seal names a run that is not a GitHub Actions run.";
            String by = "Made by " + describe(run);
            if (repository != null && !(GITHUB + repository).equalsIgnoreCase(run.get(REPOSITORY)))
                return by + ", not by repository " + repository + ".";
            if (repositoryId != null && !repositoryId.equals(run.get(REPOSITORY_ID)))
                return by + " (repository id " + run.get(REPOSITORY_ID) + "), not by repository id " + repositoryId + ".";
            if (workflow != null && !workflow.equals(workflowFile(run)))
                return by + ", not by workflow " + workflow + ".";
            if (ref != null && !glob(ref, run.getOrDefault(REF, "")))
                return by + ", not from a ref matching " + ref + ".";
            if (environment != null && !environment.equals(run.get(ENVIRONMENT)))
                return by + (run.get(ENVIRONMENT) == null ? " outside any environment" : " in environment " + run.get(ENVIRONMENT))
                    + ", not in environment " + environment + ".";
            return null;
        }

        /** What a seal must name, for the sentence that says what a policy requires. */
        String requirement() {
            return (repository != null ? repository : "repository id " + repositoryId)
                + (repository != null && repositoryId != null ? " (id " + repositoryId + ")" : "")
                + (workflow == null ? "" : ", workflow " + workflow) + (ref == null ? "" : ", ref " + ref)
                + (environment == null ? "" : ", environment " + environment);
        }

        /** The workflow file from the Build Config URI: what lies between the repository's workflows directory and "@ref". */
        static String workflowFile(Map<String, String> run) {
            String uri = run.getOrDefault(WORKFLOW, ""), prefix = run.getOrDefault(REPOSITORY, "\0") + "/.github/workflows/",
                suffix = "@" + run.getOrDefault(REF, "\0");
            return uri.startsWith(prefix) && uri.endsWith(suffix) && uri.length() > prefix.length() + suffix.length()
                ? uri.substring(prefix.length(), uri.length() - suffix.length()) : null;
        }

        /** One line naming the run: repository, workflow and ref, and the environment when there is one. */
        static String describe(Map<String, String> run) {
            String repo = run.getOrDefault(REPOSITORY, "an unnamed repository");
            String file = workflowFile(run);
            return (repo.startsWith(GITHUB) ? repo.substring(GITHUB.length()) : repo)
                + (file == null ? "" : " · " + file) + (run.get(REF) == null ? "" : " @ " + run.get(REF))
                + (run.get(ENVIRONMENT) == null ? "" : " · environment " + run.get(ENVIRONMENT));
        }
    }

    public record TimestampRule(Boolean qualified, String sealedBefore) {}

    /** What is being deployed. Kubernetes: namespace, pod name (or generateName) and pod labels. All may be null. */
    public record Workload(String namespace, String name, Map<String, String> labels) {
        public static final Workload NONE = new Workload(null, null, Map.of());
    }

    /** A policy for `verify` without a policy file: any image needs a valid seal under the pinned trust. */
    static Policy requireSeal() {
        return new Policy("enforce", Map.of(),
            List.of(new Rule("default", null, List.of("*"), null, null, null, null, null)));
    }

    public static Policy load(Path file) throws IOException {
        return parse(Files.readString(file));
    }

    public static Policy parse(String yaml) throws IOException {
        // Unknown keys fail the load: a typo in a security policy must not be silently ignored.
        Policy p = new ObjectMapper(new YAMLFactory()).readValue(yaml, Policy.class);
        if (p == null) throw new IllegalArgumentException("policy is empty");
        p = new Policy(p.mode == null ? "enforce" : p.mode, p.registries == null ? Map.of() : p.registries, p.policies);
        oneOf("mode", p.mode, "enforce", "audit");
        if (p.policies == null || p.policies.isEmpty()) throw new IllegalArgumentException("policy has no `policies`");
        for (Rule r : p.policies) {
            if (r.name == null || r.name.isBlank()) throw new IllegalArgumentException("a policy has no `name`");
            String at = "policy \"" + r.name + "\": ";
            if (r.images == null || r.images.isEmpty()) throw new IllegalArgumentException(at + "`images` is empty");
            if (r.action != null) oneOf(at + "action", r.action, "verify", "allow", "deny");
            if (r.mode != null) oneOf(at + "mode", r.mode, "enforce", "audit");
            if (r.onIndeterminate != null) oneOf(at + "onIndeterminate", r.onIndeterminate, "deny", "allow");
            oneOf(at + "seal.trust", r.trust(), "pinned", "eu-trusted-list");
            // The EU lists vouch for every organisation with a qualified certificate, so the rule has to name one.
            if ("eu-trusted-list".equals(r.trust()) && (r.seal.organizationIdentifier() == null || r.seal.organizationIdentifier().isBlank()))
                throw new IllegalArgumentException(at + "`seal.trust: eu-trusted-list` needs `seal.organizationIdentifier`");
            // A run requirement that names no repository would take any repository's release workflow.
            if (r.seal != null && r.seal.run() != null && blank(r.seal.run().repository()) && blank(r.seal.run().repositoryId()))
                throw new IllegalArgumentException(at + "`seal.run` needs `repository` or `repositoryId`");
            try { r.sealedBefore(); }
            catch (RuntimeException e) { throw new IllegalArgumentException(at + "timestamp.sealedBefore is not an ISO-8601 instant"); }
        }
        return p;
    }

    private static boolean blank(String s) { return s == null || s.isBlank(); }

    private static void oneOf(String what, String value, String... allowed) {
        if (!List.of(allowed).contains(value))
            throw new IllegalArgumentException(what + " is \"" + value + "\"; expected one of " + List.of(allowed));
    }

    /** The first rule covering this image (as registry/repository, no tag or digest) for this workload, or null. */
    public Rule ruleFor(String imageName, Workload w) {
        for (Rule r : policies)
            if (anyGlob(r.images, imageName) && fits(r.match, w)) return r;
        return null;
    }

    private static boolean fits(Match m, Workload w) {
        if (m == null) return true;
        if (m.namespaces != null && !anyGlob(m.namespaces, w.namespace())) return false;
        if (m.podNames != null && !anyGlob(m.podNames, w.name())) return false;
        if (m.podLabels != null)
            for (var e : m.podLabels.entrySet())
                if (w.labels() == null || !e.getValue().equals(w.labels().get(e.getKey()))) return false;
        return true;
    }

    private static boolean anyGlob(List<String> globs, String value) {
        if (value == null) return false;
        for (String g : globs) if (glob(g, value)) return true;
        return false;
    }

    /** {@code *} matches any run of characters, including "/". Everything else is literal. */
    static boolean glob(String glob, String value) {
        StringBuilder re = new StringBuilder();
        for (String part : glob.split("\\*", -1)) re.append(Pattern.quote(part)).append(".*");
        re.setLength(re.length() - 2);
        return Pattern.matches(re.toString(), value);
    }
}
