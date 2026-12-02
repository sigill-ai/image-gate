package ai.sigill.gate;

import ai.sigill.gate.Gate.Decision;
import ai.sigill.gate.Policy.Workload;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;

/**
 * Kubernetes admission webhook (admission.k8s.io/v1).
 * <ul>
 *   <li>{@code /mutate}: checks every image of a Pod and pins tags to the digest that was checked, so the tag
 *       cannot move between the check and the pull.</li>
 *   <li>{@code /validate}: the same check without changes — for Pods (after other mutating webhooks have run)
 *       and for workload objects, so {@code kubectl apply} of a Deployment is refused up front.</li>
 * </ul>
 */
public class Webhook {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String[] CONTAINER_LISTS = {"containers", "initContainers", "ephemeralContainers"};

    private final Gate gate;

    public Webhook(Gate gate) { this.gate = gate; }

    /** @param cert PEM certificate chain, or null to serve plain HTTP (tests, or TLS terminated elsewhere) */
    public HttpServer start(int port, Path cert, Path key) throws Exception {
        HttpServer server;
        if (cert == null) server = HttpServer.create(new InetSocketAddress(port), 0);
        else {
            HttpsServer https = HttpsServer.create(new InetSocketAddress(port), 0);
            https.setHttpsConfigurator(new HttpsConfigurator(tls(cert, key)));
            server = https;
        }
        server.createContext("/mutate", x -> review(x, true));
        server.createContext("/validate", x -> review(x, false));
        server.createContext("/healthz", x -> respond(x, 200, "ok".getBytes(StandardCharsets.UTF_8)));
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        return server;
    }

    private void review(HttpExchange x, boolean mutate) throws IOException {
        byte[] out;
        try (InputStream in = x.getRequestBody()) {
            out = JSON.writeValueAsBytes(review(JSON.readTree(in), mutate));
        } catch (RuntimeException | IOException e) {
            respond(x, 400, ("bad AdmissionReview: " + e).getBytes(StandardCharsets.UTF_8));
            return;
        }
        respond(x, 200, out);
    }

    private static void respond(HttpExchange x, int status, byte[] body) throws IOException {
        x.getResponseHeaders().set("Content-Type", status == 200 ? "application/json" : "text/plain");
        x.sendResponseHeaders(status, body.length);
        try (var os = x.getResponseBody()) { os.write(body); }
    }

    /** AdmissionReview in, AdmissionReview out. */
    ObjectNode review(JsonNode review, boolean mutate) {
        JsonNode req = review.path("request");
        JsonNode obj = req.path("object");
        String kind = req.path("kind").path("kind").asText();

        // Where the pod spec sits: the Pod itself, a workload's template, or a CronJob's job template.
        String specPath = switch (kind) {
            case "Pod" -> "/spec";
            case "CronJob" -> "/spec/jobTemplate/spec/template/spec";
            default -> "/spec/template/spec";
        };
        JsonNode spec = obj.at(specPath);
        // "Down to the pod": a workload is matched by the labels its pods will carry and by its own name.
        JsonNode meta = obj.path("metadata");
        JsonNode podMeta = kind.equals("Pod") ? meta : obj.at(specPath.replaceFirst("/spec$", "/metadata"));
        Map<String, String> labels = new HashMap<>();
        podMeta.path("labels").fields().forEachRemaining(e -> labels.put(e.getKey(), e.getValue().asText()));
        String name = meta.hasNonNull("name") ? meta.get("name").asText() : meta.path("generateName").asText(null);
        Workload w = new Workload(req.path("namespace").asText(null), name, labels);

        ArrayNode patch = JSON.createArrayNode();
        List<String> denied = new ArrayList<>(), warnings = new ArrayList<>();
        for (String list : CONTAINER_LISTS) {
            int i = 0;
            for (JsonNode c : spec.path(list)) {
                String image = c.path("image").asText();
                Decision d = gate.decide(image, w);
                String text = (d.pinned() != null ? d.pinned() : image) + "\n  " + d.reason().replace("\n", "\n  ");
                if (!d.allowed()) denied.add(text);
                else if (d.audit()) warnings.add("image-gate (audit, not enforced): " + text.replace("\n  ", " "));
                else if (mutate && d.pinned() != null && !d.pinned().equals(image))
                    patch.addObject().put("op", "replace").put("path", specPath + "/" + list + "/" + i + "/image").put("value", d.pinned());
                i++;
            }
        }

        ObjectNode out = JSON.createObjectNode().put("apiVersion", "admission.k8s.io/v1").put("kind", "AdmissionReview");
        ObjectNode resp = out.putObject("response").put("uid", req.path("uid").asText()).put("allowed", denied.isEmpty());
        if (!denied.isEmpty())
            resp.putObject("status").put("code", 403).put("reason", "Forbidden").put("message", "\n" + String.join("\n", denied));
        else if (!patch.isEmpty())
            resp.put("patchType", "JSONPatch").put("patch", Base64.getEncoder().encodeToString(patch.toString().getBytes(StandardCharsets.UTF_8)));
        if (!warnings.isEmpty()) {
            ArrayNode ws = resp.putArray("warnings");
            warnings.forEach(ws::add);
        }
        return out;
    }

    /** Helm writes PKCS#1 keys, cert-manager PKCS#8; BouncyCastle's PEM parser reads both. */
    private static SSLContext tls(Path cert, Path key) throws Exception {
        Certificate[] chain;
        try (InputStream in = Files.newInputStream(cert)) {
            chain = CertificateFactory.getInstance("X.509").generateCertificates(in).toArray(new Certificate[0]);
        }
        PrivateKey pk;
        try (PEMParser p = new PEMParser(Files.newBufferedReader(key))) {
            Object o = p.readObject();
            JcaPEMKeyConverter conv = new JcaPEMKeyConverter();
            pk = o instanceof PEMKeyPair kp ? conv.getPrivateKey(kp.getPrivateKeyInfo()) : conv.getPrivateKey((PrivateKeyInfo) o);
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("tls", pk, new char[0], chain);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, new char[0]);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        return ctx;
    }
}
