package ai.sigill.gate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The little of the OCI distribution API the gate needs: resolve a tag to a digest, and read the seals attached to
 * an image as referrers (with the {@code sha256-<hex>} tag fallback for registries without the referrers API).
 * Everything fetched by digest is re-hashed here; the registry is never trusted for content.
 */
public class Registry {
    public static final String SEAL_ARTIFACT_TYPE = "application/vnd.sigill.seal.cades.v1";
    public static final String SEAL_LAYER_TYPE = "application/pkcs7-signature";
    private static final String MANIFEST_TYPES = String.join(", ",
        "application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.docker.distribution.manifest.v2+json");
    private static final int MAX_SEALS = 10;            // an attacker with push access can attach any number of junk seals
    private static final int MAX_SEAL_BYTES = 1 << 20;
    private static final ObjectMapper JSON = new ObjectMapper();

    private final HttpClient http = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NORMAL).build();
    private final Map<String, String> endpoints;        // registry host -> base URL the gate uses (mirror, or plain http)
    private final Map<String, String> basicAuth = new ConcurrentHashMap<>();   // registry host -> base64(user:password)
    private final Map<String, String> authHeaders = new ConcurrentHashMap<>(); // host/repo -> Authorization header

    /** @param dockerConfig a docker config.json with {@code auths}, or null for anonymous access */
    public Registry(Map<String, String> endpoints, Path dockerConfig) throws IOException {
        this.endpoints = endpoints == null ? Map.of() : endpoints;
        if (dockerConfig != null)
            JSON.readTree(Files.readAllBytes(dockerConfig)).path("auths").fields().forEachRemaining(e -> {
                String host = e.getKey().replaceFirst("^https?://", "").replaceFirst("/.*$", "");
                if (e.getValue().hasNonNull("auth")) basicAuth.put(host, e.getValue().get("auth").asText());
            });
    }

    /** The digest a tag points at right now: SHA-256 of the manifest bytes the registry serves. */
    public String resolve(ImageRef ref) throws IOException {
        if (ref.digest() != null) return ref.digest();
        HttpResponse<byte[]> r = get(ref, "manifests/" + ref.tag(), MANIFEST_TYPES);
        if (r.statusCode() == 404) throw new IOException("image not found in the registry: " + ref);
        ok(r, ref);
        return sha256(r.body());
    }

    /** The manifest bytes behind a digest, checked against it. */
    public byte[] manifest(ImageRef ref, String digest) throws IOException {
        return byDigest(ref, "manifests/", digest, MANIFEST_TYPES);
    }

    /** Every seal (.p7s bytes) attached to this image digest. Empty when there is none. */
    public List<byte[]> seals(ImageRef ref, String digest) throws IOException {
        HttpResponse<byte[]> r = get(ref, "referrers/" + digest + "?artifactType="
            + URLEncoder.encode(SEAL_ARTIFACT_TYPE, StandardCharsets.UTF_8), "application/vnd.oci.image.index.v1+json");
        if (r.statusCode() == 404 || r.statusCode() == 405 || r.statusCode() == 400)
            // No referrers API (OCI distribution 1.1 "referrers tag schema"): the index lives under a tag.
            r = get(ref, "manifests/" + digest.replace(':', '-'), "application/vnd.oci.image.index.v1+json");
        if (r.statusCode() == 404) return List.of();
        ok(r, ref);
        List<byte[]> seals = new ArrayList<>();
        for (JsonNode d : JSON.readTree(r.body()).path("manifests")) {
            if (!SEAL_ARTIFACT_TYPE.equals(d.path("artifactType").asText()) || seals.size() >= MAX_SEALS) continue;
            JsonNode manifest = JSON.readTree(byDigest(ref, "manifests/", d.path("digest").asText(), "application/vnd.oci.image.manifest.v1+json"));
            for (JsonNode layer : manifest.path("layers"))
                if (SEAL_LAYER_TYPE.equals(layer.path("mediaType").asText()) && layer.path("size").asLong() <= MAX_SEAL_BYTES)
                    seals.add(byDigest(ref, "blobs/", layer.path("digest").asText(), "application/octet-stream"));
        }
        return seals;
    }

    private byte[] byDigest(ImageRef ref, String kind, String digest, String accept) throws IOException {
        if (!digest.matches("sha256:[0-9a-f]{64}")) throw new IOException("registry returned an unusable digest: " + digest);
        HttpResponse<byte[]> r = get(ref, kind + digest, accept);
        ok(r, ref);
        if (r.body().length > MAX_SEAL_BYTES || !sha256(r.body()).equals(digest))
            throw new IOException("registry content does not match its digest " + digest);
        return r.body();
    }

    private static void ok(HttpResponse<byte[]> r, ImageRef ref) throws IOException {
        if (r.statusCode() != 200)
            throw new IOException("registry " + ref.registry() + " answered HTTP " + r.statusCode() + " for " + r.uri().getPath());
    }

    private HttpResponse<byte[]> get(ImageRef ref, String path, String accept) throws IOException {
        String base = endpoints.getOrDefault(ref.registry(),
            "https://" + (ref.registry().equals("docker.io") ? "registry-1.docker.io" : ref.registry()));
        URI uri = URI.create(base.replaceFirst("/+$", "") + "/v2/" + ref.repository() + "/" + path);
        String scope = ref.registry() + "/" + ref.repository();
        HttpResponse<byte[]> r = send(uri, accept, authHeaders.get(scope));
        if (r.statusCode() == 401) {   // unauthenticated, or the bearer token expired: authenticate once and retry
            String auth = authenticate(ref, r.headers().firstValue("WWW-Authenticate").orElse(""));
            if (auth != null) {
                authHeaders.put(scope, auth);
                r = send(uri, accept, auth);
            }
        }
        return r;
    }

    private HttpResponse<byte[]> send(URI uri, String accept, String auth) throws IOException {
        HttpRequest.Builder b = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).header("Accept", accept);
        if (auth != null) b.header("Authorization", auth);
        try {
            return http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        } catch (IOException e) {
            throw new IOException("registry " + uri.getAuthority() + " is unreachable: " + e, e);
        }
    }

    /** Answers a 401 challenge: Basic with the configured credential, or the docker token flow for Bearer. */
    private String authenticate(ImageRef ref, String challenge) throws IOException {
        String basic = basicAuth.get(ref.registry());
        if (challenge.regionMatches(true, 0, "Basic", 0, 5)) return basic == null ? null : "Basic " + basic;
        if (!challenge.regionMatches(true, 0, "Bearer", 0, 6)) return null;
        Map<String, String> p = new ConcurrentHashMap<>();
        Matcher m = Pattern.compile("(\\w+)=\"([^\"]*)\"").matcher(challenge);
        while (m.find()) p.put(m.group(1), m.group(2));
        if (!p.containsKey("realm")) return null;
        String url = p.get("realm") + "?service=" + URLEncoder.encode(p.getOrDefault("service", ""), StandardCharsets.UTF_8)
            + "&scope=" + URLEncoder.encode(p.getOrDefault("scope", "repository:" + ref.repository() + ":pull"), StandardCharsets.UTF_8);
        HttpResponse<byte[]> r = send(URI.create(url), "application/json", basic == null ? null : "Basic " + basic);
        if (r.statusCode() != 200) return null;
        JsonNode t = JSON.readTree(r.body());
        String token = t.hasNonNull("token") ? t.get("token").asText() : t.path("access_token").asText(null);
        return token == null ? null : "Bearer " + token;
    }

    static String sha256(byte[] bytes) {
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String base64(String hex) { return Base64.getEncoder().encodeToString(HexFormat.of().parseHex(hex)); }
}
