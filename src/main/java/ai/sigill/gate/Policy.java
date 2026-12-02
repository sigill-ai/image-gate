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

    public record SealRule(String organizationIdentifier, String organization, String trust) {}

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
            try { r.sealedBefore(); }
            catch (RuntimeException e) { throw new IllegalArgumentException(at + "timestamp.sealedBefore is not an ISO-8601 instant"); }
        }
        return p;
    }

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
