package ai.sigill.gate;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A parsed image reference, normalised the way container runtimes read it ({@code nginx} is docker.io/library/nginx:latest). */
public record ImageRef(String registry, String repository, String tag, String digest) {

    private static final Pattern REF = Pattern.compile(
        "(?<name>[a-zA-Z0-9][a-zA-Z0-9._:/-]*?)(?::(?<tag>[\\w][\\w.-]{0,127}))?(?:@(?<digest>sha256:[0-9a-f]{64}))?");

    public static ImageRef parse(String image) {
        Matcher m = image == null ? null : REF.matcher(image);
        if (m == null || !m.matches()) throw new IllegalArgumentException("not an image reference (only sha256 digests are accepted): " + image);
        String name = m.group("name"), tag = m.group("tag");
        int slash = name.indexOf('/');
        String first = slash < 0 ? "" : name.substring(0, slash);
        String registry, repo;
        if (first.contains(".") || first.contains(":") || first.equals("localhost")) {
            registry = first.toLowerCase();
            repo = name.substring(slash + 1);
        } else {
            registry = "docker.io";
            repo = slash < 0 ? "library/" + name : name;
        }
        if (!repo.matches("[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"))
            throw new IllegalArgumentException("not an image reference: " + image);
        String digest = m.group("digest");
        return new ImageRef(registry, repo, tag == null && digest == null ? "latest" : tag, digest);
    }

    /** registry/repository — what policy {@code images} globs are matched against. */
    public String name() { return registry + "/" + repository; }

    /** The reference pinned to a digest. The tag is kept for readability; runtimes ignore it once a digest is present. */
    public String pinned(String digest) { return name() + (tag == null ? "" : ":" + tag) + "@" + digest; }

    @Override public String toString() {
        return name() + (tag == null ? "" : ":" + tag) + (digest == null ? "" : "@" + digest);
    }
}
