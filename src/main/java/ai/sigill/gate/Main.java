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
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class Main {
    static final String USAGE = """
        image-gate — verifies the eIDAS seal on a container image with EU DSS. Never calls Sigill.

          image-gate verify <image>... [options]     check images; exit 0 = all allowed, 1 = denied, 2 = usage/error
          image-gate serve [options]                 Kubernetes admission webhook (/mutate, /validate, /healthz)
          image-gate certs <seal.p7s>... --out DIR   write the seal and TSA certificates a seal carries, to review and pin
          image-gate trusted-lists DIR               fetch the EU trusted lists into DIR and check their signatures
          image-gate recheck [options]               ask again for every running container in the cluster: would its image
                                                     be admitted now? exit 0 = all would, 1 = some would not, 2 = error

        Options
          --trust-dir DIR       pinned trust material: *.pem|*.crt|*.cer are trust anchors (seal certificates, CAs,
                                TSA certificates), *.crl is revocation data for certificates below a pinned CA
          --eu-trusted-lists DIR   the EU trusted lists, as `image-gate trusted-lists` leaves them: needed for
                                `trust: eu-trusted-list`, and to tell that a seal or a timestamp is qualified
          --eu-trusted-lists-refresh HOURS   also fetch the lists into DIR at start, and again every HOURS;
                                without it the gate only reads DIR, and never the network
          --policy FILE         policy YAML; without it every image needs a valid seal under the pinned trust
          --docker-config FILE  registry credentials (docker config.json); default: anonymous
          --report PATH         verify: write the ETSI TS 119 102-2 validation report here (a directory when
                                several images are given). serve: directory that keeps one report per digest
          --namespace NS, --pod NAME, --label K=V     verify: evaluate the policy as for this Kubernetes pod
          --port N              serve: default 8443
          --tls-cert FILE, --tls-key FILE             serve: PEM certificate chain and key (plain HTTP without)
          --every MINUTES       recheck: keep running and ask again every MINUTES (without it: once)
          --namespace-labels K=V[,K=V]   recheck: only namespaces with these labels (the ones the webhook gates)
          --exempt-namespaces A[,B]      recheck: namespaces to leave out; default kube-system
          --events true         recheck: also put a Warning event on each pod that would be refused
          --kube-api URL, --kube-token FILE, --kube-ca FILE   recheck: another Kubernetes API than the cluster it runs in
        """;

    public static void main(String[] args) throws Exception {
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", System.getProperty("org.slf4j.simpleLogger.defaultLogLevel", "error"));
        int code;
        try {
            code = run(args);
        } catch (Exception e) {   // a missing policy or trust directory, a bad option value: an error, not a refusal
            System.err.println("image-gate: " + e);
            code = 2;
        }
        System.exit(code);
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
        if (cmd.equals("trusted-lists") && images.size() == 1) {
            TrustedLists eu = new TrustedLists(Path.of(images.get(0)), false);
            int lists = eu.refresh(true);
            // What is on disk afterwards may be older than this run: say what could not be downloaded, and do not
            // call a directory fresh whose list of lists is not.
            boolean stale = eu.notFetched().contains("the list of lists");
            if (!eu.notFetched().isEmpty()) System.out.println("Could not download: " + String.join(", ", eu.notFetched()) + ".");
            System.out.println((stale ? "Not fetched; " : "Fetched; ") + images.get(0) + " now holds: " + eu.status() + ".");
            return lists > 0 && !stale ? 0 : 1;
        }
        Path report = path(opt, "report");
        boolean serve = cmd.equals("serve"), recheck = cmd.equals("recheck");
        if (!((serve || recheck) && images.isEmpty()) && !(cmd.equals("verify") && !images.isEmpty())) {
            System.err.print(USAGE);
            return 2;
        }
        SealVerifier verifier = new SealVerifier(path(opt, "trust-dir"));
        Gate gate = new Gate(path(opt, "policy"), verifier, path(opt, "docker-config"), serve ? report : null);

        if (opt.containsKey("eu-trusted-lists")) {
            long fetchEvery = Long.parseLong(opt.getOrDefault("eu-trusted-lists-refresh", "0"));   // hours; 0 = never fetch
            TrustedLists eu = new TrustedLists(path(opt, "eu-trusted-lists"), false);
            // verify is a one-off, so it fetches first. serve reads the directory before it answers, and fetches before
            // answering only when the directory gave it nothing to go on; later fetches run in the background.
            // recheck with --every runs as long as serve does, and keeps its lists the same way.
            boolean keepsRunning = serve || (recheck && opt.containsKey("every"));
            int lists = eu.refresh(fetchEvery > 0 && !keepsRunning);
            if (keepsRunning && lists == 0 && fetchEvery > 0) lists = eu.refresh(true);
            verifier.euTrustedLists(eu::source);
            System.err.println("image-gate: " + eu.status() + (lists > 0 ? "" : " — until some are, `trust: eu-trusted-list` refuses everything"
                + (fetchEvery > 0 ? "" : "; fill the directory with `image-gate trusted-lists`")));
            if (keepsRunning) {
                // Every hour: read the directory again, and fetch when it is time or while there is nothing to go on.
                var timer = Executors.newSingleThreadScheduledExecutor(r -> {
                    Thread t = new Thread(r, "eu-trusted-lists");
                    t.setDaemon(true);
                    return t;
                });
                long[] hour = {0};
                String[] said = {eu.status()};
                timer.scheduleWithFixedDelay(() -> {
                    try {
                        boolean fetch = fetchEvery > 0 && (++hour[0] % fetchEvery == 0 || eu.valid() == 0);
                        eu.refresh(fetch);
                        if (fetch && !eu.notFetched().isEmpty())
                            System.err.println("image-gate: could not download: " + String.join(", ", eu.notFetched()));
                        String now = eu.status();   // a list that expired or went missing must not pass unnoticed
                        if (!now.equals(said[0])) System.err.println("image-gate: " + (said[0] = now));
                    } catch (Throwable e) {   // also an Error: an exception that escapes would end the schedule for good
                        System.err.println("image-gate: reloading the EU trusted lists failed: " + e);
                    }
                }, 1, 1, TimeUnit.HOURS);
            }
        }

        if (serve) {
            gate.logDecisions = true;
            int port = Integer.parseInt(opt.getOrDefault("port", "8443"));
            new Webhook(gate).start(port, path(opt, "tls-cert"), path(opt, "tls-key"));
            System.err.println("image-gate: serving on :" + port + " with " + verifier.anchors() + " pinned trust anchor(s)");
            Thread.currentThread().join();
        }

        if (recheck) {
            long minutes = 0;
            if (opt.containsKey("every") && (!opt.get("every").matches("\\d{1,6}") || (minutes = Long.parseLong(opt.get("every"))) == 0)) {
                System.err.println("--every needs a number of minutes above 0");
                return 2;
            }
            Recheck sweep;
            Recheck.Result once = null;
            try {
                sweep = new Recheck(gate, Recheck.kube(opt.get("kube-api"), path(opt, "kube-token"), path(opt, "kube-ca")),
                    opt.get("namespace-labels"), new java.util.HashSet<>(List.of(opt.getOrDefault("exempt-namespaces", "kube-system").split(","))),
                    Boolean.parseBoolean(opt.getOrDefault("events", "false")));
                if (minutes == 0) once = sweep.run();
            } catch (Exception e) {   // not a finding: a pipeline must be able to tell the two apart
                System.err.println("image-gate: recheck failed: " + e);
                return 2;
            }
            if (once != null) {
                Recheck.Result r = once;
                for (Recheck.Finding f : r.findings()) {
                    // Names and reasons come from pod specs and registries: no control characters onto a terminal.
                    line("pod", printable(f.namespace() + "/" + f.pod() + " · container " + f.container()).replace('\n', '?'));
                    line("image", printable(f.image()).replace('\n', '?'));
                    if (f.policy() != null) line("policy", f.policy());
                    line("verdict", f.verdict() + (f.audit() ? " (audit mode: would be allowed anyway)" : ""));
                    line("reason", printable(f.reason()).replace("\n", "\n              "));
                    System.out.println();
                }
                long refused = r.findings().stream().filter(f -> !f.audit()).count();
                System.out.println(r.containers() + " running container(s) in " + r.pods() + " pod(s), " + r.namespaces() + " namespace(s): "
                    + (refused == 0 ? "all would be admitted now" : refused + " would be refused now")
                    + (r.findings().size() > refused ? "; " + (r.findings().size() - refused) + " more under audit rules" : "") + ".");
                return refused == 0 ? 0 : 1;
            }
            System.err.println("image-gate: rechecking running pods every " + minutes + " minute(s)");
            while (true) {
                try {
                    Recheck.log(sweep.run());
                } catch (Exception e) {   // the API or the registry away for a moment: say so and ask again next time
                    System.err.println("image-gate: recheck failed: " + e);
                }
                Thread.sleep(minutes * 60_000);
            }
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
                line("sealed by", s.sealer() + (s.level() == null ? "" : " · " + s.level() + " (EU trusted lists)")
                    + (s.pinnedCertificate() ? " · pinned certificate" : ""));
                if (s.sealedAt() != null)
                    line("time", Gate.utc(s.sealedAt()) + " · " + (s.qualifiedTimestamp() ? "qualified timestamp by " + s.tsa() + " (EU trusted lists)"
                        : "timestamp by " + s.tsa()));
                if (!s.run().isEmpty() && d.verdict() != Verdict.FAIL) line("made by", Policy.RunRule.describe(s.run()) + " (run identity in the seal)");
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

    private static String printable(String s) { return s.replaceAll("[\\p{Cc}&&[^\n]]", "?"); }

    private static void line(String label, String value) {
        System.out.printf("%-13s %s%n", label, value);
    }
}
