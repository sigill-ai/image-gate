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

    @Test void whatRunsIsJudged_NotWhatThePodNames() throws Exception {
        String named = sealed("rc-named"), running = GateTest.push("rc-swapped-in");
        Cluster c = new Cluster().namespace("production");
        c.pod("production", "swap-1", GateTest.repo + "@" + named, GateTest.repo + "@" + running);
        Finding f = recheck(c, GateTest.ACME_POLICY, "", true).findings().get(0);
        assertEquals(GateTest.repo + "@" + running, f.image());
        assertTrue(f.reason().contains("No seal found") && f.reason().contains("node reports " + running) && f.reason().contains("pod names " + named), f.reason());
        assertTrue(c.events.get(0).path("message").asText().contains(running));
        // Another digest that the gate would admit is not a finding: runtimes report other digests of the same image.
        Cluster fine = new Cluster().namespace("production");
        fine.pod("production", "swap-2", GateTest.repo + "@" + named, GateTest.repo + "@" + sealed("rc-other"));
        assertEquals(List.of(), recheck(fine, GateTest.ACME_POLICY, "", false).findings());
    }

    static final String ALLOW_ANYTHING = "policies:\n  - name: anything\n    images: ['*']\n    action: allow\n";

    @Test void aRuleThatAllowsWithoutASealAllowsHereToo() throws Exception {
        Cluster c = new Cluster().namespace("dev");
        c.pod("dev", "a", GateTest.repo + "@" + sealed("rc-allow"), GateTest.repo + "@" + GateTest.push("rc-allow-other"));
        c.pod("dev", "b", GateTest.repo + ":loaded", "sha256:" + "a".repeat(64));
        c.pod("dev", "c", "not an image", "");
        Result r = recheck(c, ALLOW_ANYTHING, "", true);
        assertEquals(List.of("dev/c"), r.findings().stream().map(f -> f.namespace() + "/" + f.pod()).toList(), "only the name no rule can cover");
    }

    @Test void noRegistryIsAskedWhereAdmissionAsksNone() throws Exception {
        // A pod names one digest and the node reports another, on a host of the pod's choosing. A rule that decides
        // without looking (allow, deny, none) must not make the recheck fetch anything from that host.
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer probe = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        probe.createContext("/", x -> { seen.add(x.getRequestURI().toString()); x.sendResponseHeaders(404, -1); x.close(); });
        probe.start();
        try {
            Registry registry = new Registry(Map.of("internal.example", "http://127.0.0.1:" + probe.getAddress().getPort()), null);
            String a = "internal.example/team/app@sha256:" + "a".repeat(64), b = "internal.example/team/app@sha256:" + "b".repeat(64);
            for (String policy : List.of(ALLOW_ANYTHING, ALLOW_ANYTHING.replace("allow", "deny"), GateTest.ACME_POLICY)) {
                Cluster c = new Cluster().namespace("dev");
                c.pod("dev", "p", a, b);
                new Recheck(new Gate(Policy.parse(policy), registry, GateTest.pinnedCerts), c, "", Set.of(), false).run();
                assertEquals(List.of(), seen, policy);
            }
        } finally {
            probe.stop(0);
        }
    }

    @Test void initContainersAndCrashLoopsAreLookedAt() throws Exception {
        String id = GateTest.repo + "@" + GateTest.push("rc-states");
        Cluster c = new Cluster().namespace("production");
        ObjectNode pod = c.pod("production", "p", GateTest.repo + "@" + sealed("rc-states-ok"), "");
        ((ObjectNode) pod.path("status").path("containerStatuses").get(0)).put("imageID", pod.path("spec").path("containers").get(0).path("image").asText());
        ((ObjectNode) pod.path("spec")).putArray("initContainers").addObject().put("name", "sidecar").put("image", GateTest.repo + ":rc-states");
        ((ObjectNode) pod.path("status")).putArray("initContainerStatuses").addObject().put("name", "sidecar").put("imageID", id).putObject("state").putObject("running");
        ObjectNode crash = (ObjectNode) c.pod("production", "crash", GateTest.repo + ":rc-states", id).path("status").path("containerStatuses").get(0);
        crash.putObject("state").putObject("waiting").put("reason", "CrashLoopBackOff");
        crash.putObject("lastState").putObject("terminated");
        assertEquals(List.of("p/sidecar", "crash/app"), recheck(c, GateTest.ACME_POLICY, "", false).findings().stream().map(f -> f.pod() + "/" + f.container()).toList());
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
        // …and the other way round: the pod names a sealed platform manifest, the runtime reports the index it came with.
        GateTest.attach(child, TestPki.seal(GateTest.acme, child, GateTest.tsa, GateTest.AN_HOUR_AGO));
        String unsealedIndex = GateTest.registry.push("acme/payments-api", "rc-multi-2",
            ("{\"schemaVersion\":2,\"manifests\":[{\"digest\":\"" + child + "\"}]}").getBytes(StandardCharsets.UTF_8));
        Cluster other = new Cluster().namespace("production");
        other.pod("production", "multi-2", GateTest.repo + "@" + child, GateTest.repo + "@" + unsealedIndex);
        assertEquals(List.of(), recheck(other, GateTest.ACME_POLICY, "", false).findings());
        // A sealed index reported for a pod that names one of its (unsealed) platform manifests: what is reported passes.
        String plain = GateTest.registry.push("acme/payments-api", "rc-arm64", "arm64 " + System.nanoTime());
        String sealedIndex = GateTest.registry.push("acme/payments-api", "rc-multi-3",
            ("{\"schemaVersion\":2,\"manifests\":[{\"digest\":\"" + plain + "\"}]}").getBytes(StandardCharsets.UTF_8));
        GateTest.attach(sealedIndex, TestPki.seal(GateTest.acme, sealedIndex, GateTest.tsa, GateTest.AN_HOUR_AGO));
        Cluster third = new Cluster().namespace("production");
        third.pod("production", "multi-3", GateTest.repo + "@" + plain, GateTest.repo + "@" + sealedIndex);
        assertEquals(List.of(), recheck(third, GateTest.ACME_POLICY, "", false).findings());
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
        c.pod("production", "loaded-1", GateTest.repo + ":whatever", "sha256:" + "a".repeat(64));   // an image id, not a manifest
        List<Finding> found = recheck(c, GateTest.ACME_POLICY, "", false).findings();
        assertEquals(2, found.size());
        for (Finding f : found) {
            assertTrue(f.reason().contains("reports no registry digest"), f.reason());
            assertNotNull(f.policy());
        }
        // Under an audit rule it is an audit finding, like any other.
        Result audit = recheck(c, "mode: audit\n" + GateTest.ACME_POLICY, "", true);
        assertTrue(audit.findings().stream().allMatch(Finding::audit) && c.events.isEmpty());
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
