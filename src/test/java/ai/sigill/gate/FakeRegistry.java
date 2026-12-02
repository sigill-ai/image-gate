package ai.sigill.gate;

import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** An in-process OCI registry: just manifests, blobs and referrers, with or without the referrers API. */
class FakeRegistry implements AutoCloseable {
    private final HttpServer server;
    private final Map<String, byte[]> manifests = new ConcurrentHashMap<>();   // "repo:tag-or-digest" -> bytes
    private final Map<String, byte[]> blobs = new ConcurrentHashMap<>();
    private final Map<String, List<String>> referrers = new ConcurrentHashMap<>();   // "repo@digest" -> descriptors
    boolean referrersApi = true;

    FakeRegistry() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v2/", x -> {
            String[] p = x.getRequestURI().getPath().substring(4).split("/(?=(manifests|blobs|referrers)/)", 2);
            String repo = p[0], kind = p[1].substring(0, p[1].indexOf('/')), id = p[1].substring(kind.length() + 1);
            byte[] body = switch (kind) {
                case "manifests" -> manifests.containsKey(repo + ":" + id) ? manifests.get(repo + ":" + id)
                    : !referrersApi && id.startsWith("sha256-") && referrers.containsKey(repo + "@" + id.replace('-', ':'))
                        ? index(repo + "@" + id.replace('-', ':')) : null;
                case "blobs" -> blobs.get(id);
                default -> referrersApi ? index(repo + "@" + id) : null;
            };
            x.sendResponseHeaders(body == null ? 404 : 200, body == null ? -1 : body.length);
            if (body != null) x.getResponseBody().write(body);
            x.close();
        });
        server.start();
    }

    String host() { return "localhost:" + server.getAddress().getPort(); }

    Registry client() throws Exception { return new Registry(Map.of(host(), "http://" + host()), null); }

    private byte[] index(String key) {
        return ("{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":["
            + String.join(",", referrers.getOrDefault(key, List.of())) + "]}").getBytes(StandardCharsets.UTF_8);
    }

    /** Pushes an "image" (a manifest unique to {@code content}) under a tag and returns its digest. */
    String push(String repo, String tag, String content) {
        return push(repo, tag, ("{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"content\":\"" + content + "\"}")
            .getBytes(StandardCharsets.UTF_8));
    }

    /** Pushes these exact manifest bytes under a tag and returns their digest. */
    String push(String repo, String tag, byte[] m) {
        String digest = Registry.sha256(m);
        manifests.put(repo + ":" + tag, m);
        manifests.put(repo + ":" + digest, m);
        return digest;
    }

    /** Attaches a seal to an image digest as an OCI referrer, the way `oras attach` does. */
    void attach(String repo, String subjectDigest, byte[] p7s) {
        String blob = Registry.sha256(p7s);
        blobs.put(blob, p7s);
        byte[] m = ("{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"artifactType\":\""
            + Registry.SEAL_ARTIFACT_TYPE + "\",\"layers\":[{\"mediaType\":\"" + Registry.SEAL_LAYER_TYPE + "\",\"digest\":\"" + blob
            + "\",\"size\":" + p7s.length + "}],\"subject\":{\"digest\":\"" + subjectDigest + "\"}}").getBytes(StandardCharsets.UTF_8);
        String digest = Registry.sha256(m);
        manifests.put(repo + ":" + digest, m);
        referrers.computeIfAbsent(repo + "@" + subjectDigest, k -> new ArrayList<>()).add(
            "{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"" + digest + "\",\"size\":" + m.length
                + ",\"artifactType\":\"" + Registry.SEAL_ARTIFACT_TYPE + "\"}");
    }

    @Override public void close() { server.stop(0); }
}
