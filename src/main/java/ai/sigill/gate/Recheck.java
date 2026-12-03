package ai.sigill.gate;

import ai.sigill.gate.Gate.Decision;
import ai.sigill.gate.Policy.Workload;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Looks at what is running. Admission decides when a pod is created; this asks the same question again, later, of
 * every running container in the gated namespaces: would the gate admit the image this container actually runs,
 * under the policy and the trust it has now?
 * <p>
 * It finds pods that never passed the gate (created before it, while it was away, in a namespace that was not gated
 * yet), images that no longer qualify (a {@code sealedBefore} limit, a removed seal, changed trust), and containers
 * whose node reports another image than their pod names. It reports and stops nothing. It reads the digest the node
 * reports, so it is only as honest as the node; and it cannot see what happens inside a running container.
 */
final class Recheck {
    record Finding(String namespace, String pod, String uid, String container, String image, String policy,
                   String verdict, boolean audit, String reason) {}

    record Result(Instant at, int namespaces, int pods, int containers, List<Finding> findings) {}

    /** The Kubernetes API, as far as this needs it: read namespaces and pods, write an event. */
    interface Kube {
        JsonNode get(String path) throws IOException;
        /** @return the HTTP status */
        int post(String path, JsonNode body) throws IOException;
    }

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Pattern DIGEST = Pattern.compile("@(sha256:[0-9a-f]{64})");   // name@digest: a manifest, not an image id
    private static final String[][] LISTS = {
        {"containers", "containerStatuses"}, {"initContainers", "initContainerStatuses"},
        {"ephemeralContainers", "ephemeralContainerStatuses"}};

    private final Gate gate;
    private final Kube kube;
    private final String namespaceSelector;
    private final Set<String> exempt;
    private final boolean events;
    private final Set<String> same = new java.util.HashSet<>();

    /**
     * @param namespaceSelector label selector for the gated namespaces ({@code k=v,k2=v2}); empty for all
     * @param exempt            namespaces never looked at (the gate's own, kube-system)
     * @param events            also put a Warning event on each pod with a finding
     */
    Recheck(Gate gate, Kube kube, String namespaceSelector, Set<String> exempt, boolean events) {
        this.gate = gate;
        this.kube = kube;
        this.namespaceSelector = namespaceSelector == null ? "" : namespaceSelector;
        this.exempt = exempt;
        this.events = events;
    }

    Result run() throws IOException {
        List<Finding> findings = new ArrayList<>();
        int namespaces = 0, pods = 0, containers = 0;
        String selector = namespaceSelector.isEmpty() ? "" : "labelSelector=" + URLEncoder.encode(namespaceSelector, StandardCharsets.UTF_8);
        for (JsonNode ns : list("/api/v1/namespaces", selector)) {
            String namespace = ns.path("metadata").path("name").asText();
            if (exempt.contains(namespace)) continue;
            namespaces++;
            for (JsonNode pod : list("/api/v1/namespaces/" + namespace + "/pods", "")) {
                String phase = pod.path("status").path("phase").asText();
                if (phase.equals("Succeeded") || phase.equals("Failed")) continue;
                pods++;
                JsonNode meta = pod.path("metadata");
                Map<String, String> labels = new HashMap<>();
                meta.path("labels").fields().forEachRemaining(e -> labels.put(e.getKey(), e.getValue().asText()));
                Workload w = new Workload(namespace, meta.path("name").asText(), labels);
                for (String[] list : LISTS) {
                    Map<String, String> named = new HashMap<>();
                    for (JsonNode c : pod.path("spec").path(list[0])) named.put(c.path("name").asText(), c.path("image").asText());
                    for (JsonNode status : pod.path("status").path(list[1])) {
                        // Running, or between two runs of a crash loop. Not: never started, or an init container that is done.
                        JsonNode state = status.path("state");
                        if (!state.has("running") && !(state.has("waiting") && status.path("lastState").has("terminated"))) continue;
                        containers++;
                        String name = status.path("name").asText();
                        Finding f = check(w, meta.path("uid").asText(), name, named.getOrDefault(name, status.path("image").asText()),
                            status.path("imageID").asText());
                        if (f == null) continue;
                        findings.add(f);
                        if (events && !f.audit()) event(f);
                    }
                }
            }
        }
        return new Result(Instant.now(), namespaces, pods, containers, findings);
    }

    /**
     * Null when the gate would admit, today, the image this container runs. Every answer is the policy's: a rule that
     * allows without a seal allows here too, and an audit rule's finding is an audit finding.
     */
    private Finding check(Workload w, String uid, String container, String image, String imageId) {
        ImageRef ref = null;
        try {
            ref = ImageRef.parse(image);
        } catch (IllegalArgumentException e) {
            // The gate says so itself, below.
        }
        Matcher m = DIGEST.matcher(imageId);
        String subject = image, note = "";
        Decision d;
        if (ref == null) d = gate.decide(image, w);
        else if (!m.find())
            // A bare image id (an image loaded onto the node, not pulled) says nothing about a manifest.
            d = gate.decideUnchecked(image, w, "The node reports no registry digest for this container, so what it runs cannot be checked.");
        else {
            String running = m.group(1), named = ref.digest();
            subject = ref.name() + "@" + running;
            d = gate.decide(subject, w);
            // A runtime may report another digest of the same image than the one the pod names: the platform's
            // manifest for an index, or the index for a platform's manifest. Then the seal may be on what the pod
            // names. Only asked after the gate looked for a seal and found none that passes (pinned is set): a rule
            // that decides without the registry must not make the recheck contact one either.
            if (!(d.allowed() && !d.audit()) && d.pinned() != null && named != null && !named.equals(running)) {
                if (sameImage(ref, running)) d = gate.decide(subject = ref.name() + "@" + named, w);
                else note = "\nThe node reports " + running + " for this container; the pod names " + named + ".";
            }
        }
        if (d.allowed() && !d.audit()) return null;
        return new Finding(w.namespace(), w.name(), uid, container, subject, d.policy(), d.verdict().name(), d.audit(), d.reason() + note);
    }

    /** One of the two is an image index and the other one of its platform manifests. A manifest named by digest never changes, so a yes is kept. */
    private boolean sameImage(ImageRef named, String running) {
        String pair = named.digest() + " " + running;
        if (same.contains(pair)) return true;
        if (!gate.indexContains(named, running) && !gate.indexContains(ImageRef.parse(named.name() + "@" + running), named.digest())) return false;
        if (same.size() > 10_000) same.clear();
        same.add(pair);
        return true;
    }

    /** One Warning event per finding; its name is fixed by what it says, so a repeat sweep does not pile them up. */
    private void event(Finding f) {
        String now = Instant.now().toString();
        String name = "image-gate." + Registry.sha256((f.uid() + f.container() + f.image() + f.reason()).getBytes(StandardCharsets.UTF_8)).substring(7, 23);
        ObjectNode event = JSON.createObjectNode().put("apiVersion", "v1").put("kind", "Event")
            .put("type", "Warning").put("reason", "ImageGateRecheck")
            .put("message", truncate("The image gate would refuse container " + f.container() + " (" + f.image() + ") now: " + f.reason(), 1000))
            .put("firstTimestamp", now).put("lastTimestamp", now).put("count", 1);
        event.putObject("metadata").put("name", name).put("namespace", f.namespace());
        event.putObject("involvedObject").put("apiVersion", "v1").put("kind", "Pod").put("namespace", f.namespace())
            .put("name", f.pod()).put("uid", f.uid());
        event.putObject("source").put("component", "image-gate");
        try {
            int status = kube.post("/api/v1/namespaces/" + f.namespace() + "/events", event);
            if (status != 201 && status != 409)   // 409: this very event is already there
                System.err.println("image-gate: could not write an event for " + f.namespace() + "/" + f.pod() + " (HTTP " + status + ")");
        } catch (IOException e) {
            System.err.println("image-gate: could not write an event for " + f.namespace() + "/" + f.pod() + ": " + e.getMessage());
        }
    }

    private static String truncate(String s, int max) { return s.length() <= max ? s : s.substring(0, max - 1) + "…"; }

    private List<JsonNode> list(String path, String query) throws IOException {
        List<JsonNode> items = new ArrayList<>();
        String next = "";
        do {
            String q = "limit=500" + (query.isEmpty() ? "" : "&" + query) + (next.isEmpty() ? "" : "&continue=" + URLEncoder.encode(next, StandardCharsets.UTF_8));
            JsonNode page = kube.get(path + "?" + q);
            page.path("items").forEach(items::add);
            next = page.path("metadata").path("continue").asText("");
        } while (!next.isEmpty());
        return items;
    }

    /** One JSON line per finding and one for the sweep, on stdout: the same shape the gate logs its decisions in. */
    static void log(Result r) {
        for (Finding f : r.findings())
            System.out.println(JSON.createObjectNode().put("time", r.at().toString()).put("recheck", "finding")
                .put("namespace", f.namespace()).put("pod", f.pod()).put("container", f.container()).put("image", f.image())
                .put("policy", f.policy()).put("verdict", f.verdict()).put("audit", f.audit()).put("reason", f.reason()));
        long enforced = r.findings().stream().filter(f -> !f.audit()).count();
        System.out.println(JSON.createObjectNode().put("time", r.at().toString()).put("recheck", "sweep")
            .put("namespaces", r.namespaces()).put("pods", r.pods()).put("containers", r.containers())
            .put("wouldRefuse", enforced).put("wouldRefuseInAudit", r.findings().size() - enforced));
    }

    /**
     * The API of the cluster this runs in, with the pod's own service account; or another API at {@code url}
     * (plain http for tests, https with {@code ca}).
     */
    static Kube kube(String url, Path token, Path ca) throws Exception {
        Path sa = Path.of("/var/run/secrets/kubernetes.io/serviceaccount");
        if (url == null) {
            String host = System.getenv("KUBERNETES_SERVICE_HOST"), port = System.getenv("KUBERNETES_SERVICE_PORT");
            if (host == null) throw new IOException("not running in a cluster: give --kube-api, --kube-token and --kube-ca");
            url = "https://" + (host.contains(":") ? "[" + host + "]" : host) + ":" + (port == null ? "443" : port);
            if (token == null) token = sa.resolve("token");
            if (ca == null) ca = sa.resolve("ca.crt");
        }
        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
        if (ca != null) {
            KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
            trust.load(null, null);
            int i = 0;
            try (InputStream in = Files.newInputStream(ca)) {
                for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) trust.setCertificateEntry("ca" + i++, c);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(null, tmf.getTrustManagers(), null);
            b.sslContext(tls);
        }
        HttpClient http = b.build();
        String base = url.replaceAll("/+$", "");
        Path tokenFile = token;
        return new Kube() {
            private HttpRequest.Builder request(String path) throws IOException {
                HttpRequest.Builder r = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(30)).header("Accept", "application/json");
                // Read every time: a projected service account token is rotated on disk.
                if (tokenFile != null) r.header("Authorization", "Bearer " + Files.readString(tokenFile).trim());
                return r;
            }
            @Override public JsonNode get(String path) throws IOException {
                HttpResponse<byte[]> resp = send(request(path).GET().build());
                if (resp.statusCode() != 200) throw new IOException("Kubernetes API answered " + resp.statusCode() + " for " + path.replaceAll("\\?.*", ""));
                return JSON.readTree(resp.body());
            }
            @Override public int post(String path, JsonNode body) throws IOException {
                return send(request(path).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body))).build()).statusCode();
            }
            private HttpResponse<byte[]> send(HttpRequest r) throws IOException {
                try {
                    return http.send(r, HttpResponse.BodyHandlers.ofByteArray());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted");
                }
            }
        };
    }
}
