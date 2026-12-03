package ai.sigill.gate;

import ai.sigill.gate.Recheck.Finding;
import ai.sigill.gate.Recheck.Result;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The recheck of running pods against a stand-in for the Kubernetes API: it must judge the digest a container
 * actually runs, by the gate's present policy, and keep to the namespaces it was told to look at.
 */
class RecheckTest {
    static final ObjectMapper JSON = new ObjectMapper();

    @BeforeAll static void setUp() throws Exception { GateTest.tmp = Files.createTempDirectory("recheck"); GateTest.setUp(); }
    @AfterAll static void tearDown() { GateTest.tearDown(); }

    /** Namespaces (name → labels) and their pods, served the way the API serves lists; events written are kept. */
    static final class Cluster implements Recheck.Kube {
        final Map<String, Map<String, String>> namespaces = new LinkedHashMap<>();
        final Map<String, ArrayNode> pods = new LinkedHashMap<>();
        final List<JsonNode> events = new ArrayList<>();

        Cluster namespace(String name, String... labels) {
            Map<String, String> l = new LinkedHashMap<>();
            for (int i = 0; i + 1 < labels.length; i += 2) l.put(labels[i], labels[i + 1]);
            namespaces.put(name, l);
            pods.put(name, JSON.createArrayNode());
            return this;
        }

        /** A running pod with one container: what its spec names, and the imageID the node reports. */
        ObjectNode pod(String namespace, String name, String image, String imageId) {
            ObjectNode pod = pods.get(namespace).addObject();
            pod.putObject("metadata").put("name", name).put("namespace", namespace).put("uid", "uid-" + name).putObject("labels").put("app", name);
            pod.putObject("spec").putArray("containers").addObject().put("name", "app").put("image", image);
            ObjectNode status = pod.putObject("status").put("phase", "Running");
            status.putArray("containerStatuses").addObject().put("name", "app").put("image", image).put("imageID", imageId)
                .putObject("state").putObject("running");
            return pod;
        }

        @Override public JsonNode get(String path) {
            ObjectNode list = JSON.createObjectNode();
            ArrayNode items = list.putArray("items");
            if (path.startsWith("/api/v1/namespaces?")) {
                String selector = path.contains("labelSelector=") ? java.net.URLDecoder.decode(path.replaceAll(".*labelSelector=([^&]*).*", "$1"), StandardCharsets.UTF_8) : "";
                namespaces.forEach((name, labels) -> {
                    for (String want : selector.isEmpty() ? new String[0] : selector.split(","))
                        if (!want.substring(want.indexOf('=') + 1).equals(labels.get(want.substring(0, want.indexOf('='))))) return;
                    items.addObject().putObject("metadata").put("name", name);
                });
            } else {
                String ns = path.replaceAll("^/api/v1/namespaces/([^/]+)/pods\\?.*$", "$1");
                items.addAll(pods.get(ns));
            }
            return list;
        }

        @Override public int post(String path, JsonNode body) { events.add(body); return 201; }
    }

    static String sealed(String tag) throws Exception {
        String digest = GateTest.push(tag);
        GateTest.attach(digest, TestPki.seal(GateTest.acme, digest, GateTest.tsa, GateTest.AN_HOUR_AGO));
        return digest;
    }

    static Result recheck(Cluster cluster, String policy, String selector, boolean events) throws Exception {
        return new Recheck(GateTest.gate(policy, GateTest.pinnedCerts), cluster, selector, Set.of("kube-system"), events).run();
    }

    @Test void aPodRunningTheSealedImageItNamesIsLeftAlone() throws Exception {
        String digest = sealed("rc-ok");
        Cluster c = new Cluster().namespace("production");
        c.pod("production", "pay-1", GateTest.repo + ":rc-ok@" + digest, GateTest.repo + "@" + digest);
        Result r = recheck(c, GateTest.ACME_POLICY, "", true);
        assertEquals(List.of(), r.findings());
        assertEquals(List.of(1, 1, 1), List.of(r.namespaces(), r.pods(), r.containers()));
        assertTrue(c.events.isEmpty());
    }

    @Test void aPodThatNeverPassedTheGateIsFoundByTheDigestItRuns() throws Exception {
        String unsealed = GateTest.push("rc-unsealed");
        Cluster c = new Cluster().namespace("production");
        // Created by tag before the gate was there: the node says which digest it pulled.
        c.pod("production", "old-1", GateTest.repo + ":rc-unsealed", "docker-pullable://" + GateTest.repo + "@" + unsealed);
        Finding f = recheck(c, GateTest.ACME_POLICY, "", true).findings().get(0);
        assertEquals(List.of("production", "old-1", "app", GateTest.repo + "@" + unsealed), List.of(f.namespace(), f.pod(), f.container(), f.image()));
        assertTrue(f.reason().contains("No seal found"), f.reason());
        assertFalse(f.audit());
        JsonNode event = c.events.get(0);
        assertEquals("Warning", event.path("type").asText());
        assertEquals("old-1", event.path("involvedObject").path("name").asText());
        assertTrue(event.path("message").asText().contains("No seal found"));
    }

    @Test void aContainerRunningAnotherImageThanItsPodNamesIsFound() throws Exception {
        String named = sealed("rc-named"), running = sealed("rc-other");   // both sealed: what matters is that they differ
        Cluster c = new Cluster().namespace("production");
        c.pod("production", "swap-1", GateTest.repo + "@" + named, GateTest.repo + "@" + running);
        Finding f = recheck(c, GateTest.ACME_POLICY, "", false).findings().get(0);
        assertTrue(f.reason().contains("Runs " + running) && f.reason().contains("names " + named), f.reason());
    }

    @Test void aPlatformManifestOfTheSealedIndexCountsAsTheIndex() throws Exception {
        // The pod names the index, the seal covers the index, and this runtime reports the platform's own manifest.
        String child = GateTest.registry.push("acme/payments-api", "rc-amd64", "amd64 " + System.nanoTime());
        String index = GateTest.registry.push("acme/payments-api", "rc-multi",
            ("{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[{\"digest\":\"" + child + "\"}]}").getBytes(StandardCharsets.UTF_8));
        GateTest.attach(index, TestPki.seal(GateTest.acme, index, GateTest.tsa, GateTest.AN_HOUR_AGO));
        Cluster c = new Cluster().namespace("production");
        c.pod("production", "multi-1", GateTest.repo + "@" + index, GateTest.repo + "@" + child);
        assertEquals(List.of(), recheck(c, GateTest.ACME_POLICY, "", false).findings());
    }

    @Test void anImageThatNoLongerQualifiesIsFoundAfterThePolicyChanges() throws Exception {
        String digest = sealed("rc-incident");
        Cluster c = new Cluster().namespace("production");
        c.pod("production", "pay-2", GateTest.repo + "@" + digest, GateTest.repo + "@" + digest);
        assertEquals(List.of(), recheck(c, GateTest.ACME_POLICY, "", false).findings());
        // After an incident the owner shuts out everything sealed since yesterday: the running pod is now a finding.
        Finding f = recheck(c, GateTest.ACME_POLICY + "    timestamp:\n      sealedBefore: " + GateTest.YESTERDAY + "\n", "", false).findings().get(0);
        assertTrue(f.reason().contains("only accepts seals made before"), f.reason());
    }

    @Test void anAuditRuleGivesAFindingMarkedAudit_AndNoEvent() throws Exception {
        String unsealed = GateTest.push("rc-audit");
        Cluster c = new Cluster().namespace("production");
        c.pod("production", "batch-1", GateTest.repo + ":rc-audit", GateTest.repo + "@" + unsealed);
        Result r = recheck(c, "mode: audit\n" + GateTest.ACME_POLICY, "", true);
        assertTrue(r.findings().get(0).audit());
        assertTrue(c.events.isEmpty(), "audit findings are logged, not put on the pod");
    }

    @Test void onlyTheGatedNamespacesAreLookedAt_AndOnlyWhatRuns() throws Exception {
        String unsealed = GateTest.push("rc-scope");
        String image = GateTest.repo + ":rc-scope", id = GateTest.repo + "@" + unsealed;
        Cluster c = new Cluster().namespace("production", "gate.sigill.ai/enforce", "true").namespace("dev").namespace("kube-system", "gate.sigill.ai/enforce", "true");
        c.pod("production", "p", image, id);
        c.pod("dev", "d", image, id);
        c.pod("kube-system", "k", image, id);
        c.pod("production", "done", image, id).with("status").put("phase", "Succeeded");
        ObjectNode waiting = c.pod("production", "waiting", image, "");
        ((ObjectNode) waiting.path("status").path("containerStatuses").get(0)).putObject("state").putObject("waiting");

        Result labelled = recheck(c, GateTest.ACME_POLICY, "gate.sigill.ai/enforce=true", false);
        assertEquals(List.of("production/p"), labelled.findings().stream().map(f -> f.namespace() + "/" + f.pod()).toList());
        assertEquals(1, labelled.namespaces(), "kube-system is exempt, dev is not labelled");

        Result all = recheck(c, GateTest.ACME_POLICY, "", false);
        assertEquals(List.of("production/p", "dev/d"), all.findings().stream().map(f -> f.namespace() + "/" + f.pod()).toList());
    }

    @Test void aContainerWhoseDigestTheNodeDoesNotReportIsAFinding() throws Exception {
        Cluster c = new Cluster().namespace("production");
        c.pod("production", "odd-1", GateTest.repo + ":whatever", "");
        assertTrue(recheck(c, GateTest.ACME_POLICY, "", false).findings().get(0).reason().contains("does not report which image digest"));
    }

    @Test void theApiClientSendsTheTokenAndFollowsPages(@TempDir Path dir) throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer api = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        api.createContext("/", x -> {
            seen.add(x.getRequestHeaders().getFirst("Authorization") + " " + x.getRequestURI());
            String q = String.valueOf(x.getRequestURI().getQuery());
            String body = x.getRequestURI().getPath().endsWith("/pods") ? "{\"items\":[]}"
                : q.contains("continue=") ? "{\"items\":[{\"metadata\":{\"name\":\"b\"}}],\"metadata\":{}}"
                : "{\"items\":[{\"metadata\":{\"name\":\"a\"}}],\"metadata\":{\"continue\":\"next page\"}}";
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(200, bytes.length);
            x.getResponseBody().write(bytes);
            x.close();
        });
        api.start();
        try {
            Path token = Files.writeString(dir.resolve("token"), "s3cret\n");
            Recheck.Kube kube = Recheck.kube("http://127.0.0.1:" + api.getAddress().getPort(), token, null);
            Result r = new Recheck(GateTest.gate(GateTest.ACME_POLICY, GateTest.pinnedCerts), kube, "", Set.of(), false).run();
            assertEquals(2, r.namespaces(), "the second page was fetched");
            assertTrue(seen.stream().allMatch(s -> s.startsWith("Bearer s3cret ")), seen.toString());
            assertTrue(seen.get(1).contains("continue=next+page") || seen.get(1).contains("continue=next%20page"), seen.get(1));
        } finally {
            api.stop(0);
        }
    }
}
