package ai.sigill.gate;

import ai.sigill.gate.Gate.Decision;
import ai.sigill.gate.Gate.Verdict;
import ai.sigill.gate.Policy.Workload;
import ai.sigill.gate.SealVerifier.Seal;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class Main {
    static final String USAGE = """
        image-gate — verifies the eIDAS seal on a container image with EU DSS. Never calls Sigill.

          image-gate verify <image>... [options]     check images; exit 0 = all allowed, 1 = denied, 2 = usage/error
          image-gate serve [options]                 Kubernetes admission webhook (/mutate, /validate, /healthz)
          image-gate certs <seal.p7s>... --out DIR   write the seal and TSA certificates a seal carries, to review and pin

        Options
          --trust-dir DIR       pinned trust material: *.pem|*.crt|*.cer are trust anchors (seal certificates, CAs,
                                TSA certificates), *.crl is revocation data for certificates below a pinned CA
          --policy FILE         policy YAML; without it every image needs a valid seal under the pinned trust
          --docker-config FILE  registry credentials (docker config.json); default: anonymous
          --report PATH         verify: write the ETSI TS 119 102-2 validation report here (a directory when
                                several images are given). serve: directory that keeps one report per digest
          --namespace NS, --pod NAME, --label K=V     verify: evaluate the policy as for this Kubernetes pod
          --port N              serve: default 8443
          --tls-cert FILE, --tls-key FILE             serve: PEM certificate chain and key (plain HTTP without)
        """;

    public static void main(String[] args) throws Exception {
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", System.getProperty("org.slf4j.simpleLogger.defaultLogLevel", "error"));
        System.exit(run(args));
    }

    static int run(String[] args) throws Exception {
        Map<String, String> opt = new HashMap<>();
        Map<String, String> labels = new HashMap<>();
        List<String> images = new ArrayList<>();
        String cmd = args.length == 0 ? "" : args[0];
        for (int i = 1; i < args.length; i++) {
            if (!args[i].startsWith("--")) { images.add(args[i]); continue; }
            String name = args[i].substring(2), value;   // --name value, or --name=value
            int eq = name.indexOf('=');
            if (eq > 0) { value = name.substring(eq + 1); name = name.substring(0, eq); }
            else if (i + 1 < args.length) value = args[++i];
            else { System.err.println("missing value for " + args[i]); return 2; }
            if (name.equals("label")) {
                String[] kv = value.split("=", 2);
                labels.put(kv[0], kv.length > 1 ? kv[1] : "");
            } else opt.put(name, value);
        }
        if (cmd.equals("certs") && !images.isEmpty() && opt.containsKey("out")) return certs(images, Path.of(opt.get("out")));
        Path report = path(opt, "report");
        boolean serve = cmd.equals("serve");
        if (!(serve && images.isEmpty()) && !(cmd.equals("verify") && !images.isEmpty())) {
            System.err.print(USAGE);
            return 2;
        }
        SealVerifier verifier = new SealVerifier(path(opt, "trust-dir"));
        Gate gate = new Gate(path(opt, "policy"), verifier, path(opt, "docker-config"), serve ? report : null);

        if (serve) {
            gate.logDecisions = true;
            int port = Integer.parseInt(opt.getOrDefault("port", "8443"));
            new Webhook(gate).start(port, path(opt, "tls-cert"), path(opt, "tls-key"));
            System.err.println("image-gate: serving on :" + port + " with " + verifier.anchors() + " pinned trust anchor(s)");
            Thread.currentThread().join();
        }

        Workload w = new Workload(opt.get("namespace"), opt.get("pod"), labels);
        boolean allAllowed = true;
        for (String image : images) {
            Decision d = gate.decide(image, w);
            allAllowed &= d.allowed();
            Seal s = d.seal();
            line("image", d.pinned() != null ? d.pinned() : image);
            if (d.policy() != null) line("policy", d.policy());
            if (s != null) {
                line("seal", s.algorithm());
                line("sealed by", s.sealer() + (s.pinnedCertificate() ? " · pinned certificate" : ""));
                if (s.sealedAt() != null)
                    line("time", Gate.utc(s.sealedAt()) + " · " + (s.qualifiedTimestamp() ? "qualified timestamp, TSA on the EU trusted list"
                        : "timestamp by " + s.tsa() + " (pinned, not qualified)"));
                if (s.revokedAt() != null) line("revocation", "certificate revoked " + Gate.utc(s.revokedAt()));
                if (s.postQuantum() != null && s.postQuantumFailure() == null)
                    line("post-quantum", "ML-DSA signature by " + s.postQuantum() + " verified (pinned certificate; checked outside EU DSS)");
            }
            line("verdict", d.verdict() + (d.audit() ? " (audit mode: allowed anyway)" : d.allowed() && d.verdict() != Verdict.PASS ? " (allowed)" : ""));
            line("reason", d.reason().replace("\n", "\n              "));
            if (report != null && s != null && s.etsiReport() != null) {
                Path file = images.size() == 1 && !Files.isDirectory(report) ? report
                    : Files.createDirectories(report).resolve(d.pinned().substring(d.pinned().indexOf('@') + 1).replace(':', '-') + ".xml");
                Files.writeString(file, s.etsiReport());
                line("report", file + " (ETSI TS 119 102-2)");
            }
            System.out.println();
        }
        return allAllowed ? 0 : 1;
    }

    /** Writes the seal and TSA certificates found in .p7s files as PEM, named by role and fingerprint. */
    private static int certs(List<String> files, Path out) throws Exception {
        Files.createDirectories(out);
        for (String f : files)
            for (SealVerifier.Signer s : SealVerifier.signers(Files.readAllBytes(Path.of(f)))) {
                String fingerprint = Registry.sha256(s.der()).substring(7);
                Path pem = out.resolve(s.role() + "-" + fingerprint.substring(0, 16) + ".pem");
                Files.writeString(pem, "-----BEGIN CERTIFICATE-----\n"
                    + java.util.Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(s.der()) + "\n-----END CERTIFICATE-----\n");
                System.out.printf("%-5s %s%n      sha256 %s%n      %s%n", s.role(), s.subject(), fingerprint, pem);
            }
        System.out.println("These certificates are what the seal claims. Check them against another source before pinning them.");
        return 0;
    }

    private static Path path(Map<String, String> opt, String name) {
        return opt.containsKey(name) ? Path.of(opt.get(name)) : null;
    }

    private static void line(String label, String value) {
        System.out.printf("%-13s %s%n", label, value);
    }
}
