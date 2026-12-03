# image-gate

Lets a container image run only when it carries a valid **eIDAS seal**: a detached CAdES signature over the
image digest, made with an organisation's certificate and carrying an RFC 3161 timestamp.

- **The verdict is EU DSS's**, the European Commission's validation library (ETSI EN 319 102-1) — not ours.
- **Trust comes from the EU trusted lists, or from certificates you pin.** With the lists, the gate reports how
  EU DSS classifies the seal — for a Sigill seal: `AdESeal-QC`, an advanced electronic seal supported by a
  qualified certificate, with a qualified timestamp.
- **It can require the release workflow, not just the organisation.** A seal can carry the GitHub Actions run
  that asked for it, and a policy can name the repository, workflow, ref and environment it must come from: see
  [Which run made the seal](#which-run-made-the-seal).
- **The gate never calls Sigill.** It reads the seal from the registry, next to the image, and checks it against
  trust material it holds locally. Sigill takes part once, when the image is sealed.
- **One verifier, two wrappers today:** a Kubernetes admission webhook and a command-line tool for pipelines.
- **No operator, no CRDs.** It reads a policy file and answers yes or no. The admission webhook has no
  Kubernetes API access at all; the optional recheck of running pods is a pod of its own that may list pods.
- **It can look again at what is running.** Admission decides once. The recheck asks the same question of every
  running container, later, by the digest it actually runs: see [What is running](#what-is-running).

| A seal proves | How |
|---|---|
| Which image, exactly | The seal covers the manifest digest (`sha256:…`) |
| Who issued it | The organisation's certificate in the seal |
| When it existed | The timestamp in the seal — from a timestamp authority, not from the signer |

It does not prove how the image was built or that it is free of vulnerabilities.

## Check an image by hand

```sh
docker run --rm -v "$PWD/trust:/trust" ghcr.io/sigill-ai/image-gate:0.3.0 \
  verify ghcr.io/acme/payments-api:v2.4.1 --trust-dir /trust --report /trust/report.xml
```

```
image         ghcr.io/acme/payments-api:v2.4.1@sha256:9b1f…c07a
seal          CAdES, RSASSA-PSS, SHA256
sealed by     Acme AS (NTRNO-999999999) · pinned certificate
time          2026-12-02 09:14:03 UTC · timestamp by Example TSA (pinned)
verdict       PASS
reason        Sealed by Acme AS (NTRNO-999999999) 2026-12-02 09:14:03 UTC.
report        /trust/report.xml (ETSI TS 119 102-2)
```

Exit code 0 means every image is allowed, 1 means at least one is refused. Use it as a pipeline step anywhere
containers are deployed (see [Other platforms](#other-platforms)).

### Trust material

`--trust-dir` is a directory of files:

| File | Meaning |
|---|---|
| `*.pem`, `*.crt`, `*.cer` | A trust anchor: a seal certificate, a CA, a timestamp authority's certificate, or the certificate of a post-quantum signer |
| `*.crl` | Revocation data for certificates issued by a pinned CA |

Pin a **seal certificate** itself and it is trusted as it stands. Pin a **CA** and the gate also needs to know the
seal certificate was not revoked when the image was sealed: from revocation data embedded in the seal, or from a
CRL in this directory. Without either the result is *indeterminate*, which is refused by default.

To see which certificates a seal carries before deciding what to pin:

```sh
image-gate certs seal.p7s --out ./candidates
```

That output is what the seal claims. Compare it with what the sealing organisation tells you through another
channel before pinning anything.

### EU trusted lists

The EU publishes which trust services are qualified: a list of trusted lists, and one list per country. With them
the gate needs no pinned certificate for a seal made with a qualified certificate, or for a qualified timestamp.

```sh
image-gate trusted-lists ./eu-lists      # fetch the lists (about 35 MB) and check their signatures
image-gate verify ghcr.io/sigill-ai/image-gate:0.3.0 --policy policy.yaml \
  --eu-trusted-lists ./eu-lists --trust-dir ./trust
```

```
sealed by     SIGILL AS (NTRNO-937 798 970) · AdESeal-QC (EU trusted lists)
time          2026-12-02 19:26:49 UTC · qualified timestamp by BalTstamp QTSA TSU1 (EU trusted lists)
verdict       PASS
```

```yaml
policies:
  - name: sigill-releases
    images: [ghcr.io/sigill-ai/*]
    seal: {trust: eu-trusted-list, organizationIdentifier: NTRNO-937 798 970}
    timestamp: {qualified: true}
```

- **`trust: eu-trusted-list`** admits a seal only when the lists confirm its certificate as a qualified
  certificate for electronic seals (`AdESeal-QC` or `QESeal`). A person's qualified signature does not count, even
  when their certificate carries the organisation's identifier. The lists vouch for every organisation that holds
  such a certificate, so the rule must name yours: `organizationIdentifier` is mandatory.
- **Every timestamp in the seal must be qualified** under that trust. The earliest timestamp decides when the seal
  was made, also for judging a revocation, so one of a lesser kind is refused.
- **Only qualified services count**, and only for the periods in which they were granted: CAs for qualified
  certificates, qualified timestamp authorities, and those CAs' OCSP responders. Withdrawn services and
  non-qualified ones on the lists are no trust anchors here.
- **`timestamp: {qualified: true}`** can be met under either kind of trust, once the lists are loaded.
- **Under `trust: pinned`** the lists only add what the seal and its timestamp are. They never make a certificate
  you have not pinned trusted.
- **How the lists are trusted.** The list of lists must be signed by one of the European Commission's signing
  certificates the gate carries ([`eu-lotl-signers.pem`](src/main/resources/eu-lotl-signers.pem): the six the
  current list names as its signers, taken from the EU DSS project); later changes of signer are followed from
  there. A list whose signature does not verify, or that has expired, is left out — seals that depend on it are
  then refused, and the gate logs which lists are left out and which expire within a week.
- **Revocation** is judged from what the seal itself carries, or from a `*.crl` in the trust directory. The gate
  fetches none.
- **Offline.** The gate reads the directory and never the network, unless you start it with
  `--eu-trusted-lists-refresh HOURS`. Fill the directory where there is a network path and carry it to the site,
  like the images. A list that cannot be downloaded stays in use from its last good copy until that expires;
  `image-gate trusted-lists` says which ones it could not download, and fails when that is the list of lists.
- A hybrid seal still needs its post-quantum certificate pinned: no trusted list covers those yet.

### Verify image-gate itself

Every release of this image and its Helm chart is sealed by Sigill (a hybrid seal with a qualified timestamp).
[`trust/sigill/`](trust/sigill) holds the certificates for checking that:

```sh
git clone https://github.com/sigill-ai/image-gate && cd image-gate
docker run --rm -v "$PWD/trust/sigill:/trust:ro" ghcr.io/sigill-ai/image-gate:0.3.0 \
  verify ghcr.io/sigill-ai/image-gate:0.3.0 ghcr.io/sigill-ai/charts/image-gate:0.3.0 --trust-dir /trust
```

| File | Certificate | SHA-256 fingerprint |
|---|---|---|
| `sigill-platform-seal.pem` | Sigill Platform Seal — SIGILL AS, NTRNO-937 798 970 | `39828640c66a5cfbbf16ab83c1d7b12ac35edf25dfbbe897526abb670e3a4df7` |
| `sigill-platform-pqc-seal.pem` | Sigill Platform PQC Seal (ML-DSA-87) | `5af74187675348019023b080f1538525e3508f9539f911301ecd6d1ece6733b3` |
| `tsa-baltstamp-qtsa-tsu1.pem` | BalTstamp QTSA TSU1 (qualified TSA) | `53c9935a6122d59fc3192d777ad8bfc76f281161a542c3b4c2b85ec86b07ddaf` |
| `tsa-sk-timestamping-unit-2026e.pem` | SK TIMESTAMPING UNIT 2026E — SK ID Solutions (qualified TSA) | `86d87d246453a3edce59be8e9c679d5fc0d30d247cb57666efb4ec59d31691eb` |

The same four files are what you pin to accept images sealed with the Sigill Platform Seal. **Every Sigill
organisation can seal with the Platform Seal**, so pinning it admits images sealed through any Sigill account —
and the check above shows that image-gate was sealed through Sigill, not by whom. To gate on who sealed, use
your own organisation's certificate and pin that instead of the first file; the two timestamp
authorities and the post-quantum certificate stay the same. Timestamp authorities replace their signing
certificates from time to time, so this set will grow; SK ID's RSA unit is not in it yet.

## Kubernetes

```sh
kubectl create namespace image-gate
kubectl -n image-gate create configmap image-gate-trust --from-file=trust/
helm -n image-gate install image-gate oci://ghcr.io/sigill-ai/charts/image-gate --version 0.3.0 -f values.yaml
```

- **Pods** are checked when created. A tag is rewritten to the digest that was checked
  (`repo:tag@sha256:…`), so the tag cannot move between the check and the pull.
- **Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs and CronJobs** are checked too, so `kubectl apply`
  is refused up front. They are not rewritten — that would look like drift to GitOps tools.
- **Audit mode** admits the pod and shows the refusal as a `kubectl` warning.
- `failurePolicy: Fail`, two replicas and a disruption budget. `kube-system` and the gate's own namespace are
  exempt. Updates to running pods reach the gate only when an image changes.
- With `networkPolicy.enabled`, the gate's namespace can reach DNS and what you list (the registry), nothing else.
- `euTrustedLists.enabled` loads the EU trusted lists: fetched by the gate every `refreshHours`, or only read,
  from a volume you fill (`existingClaim`, mounted read-only).

```
$ kubectl apply -f payments-api.yaml
Error from server (Forbidden): admission webhook "workloads.gate.sigill.ai" denied the request:
registry.example.com/acme/payments-api:v2-rc@sha256:80f8…3540
  No seal found for this image.
  Policy "acme-production" requires a seal by organisation NTRNO-999999999.
```

Changes to the policy reach the running gate within about a minute, without a restart. Changed trust material
(certificates, CRLs) is read at start: `kubectl rollout restart` the gate, and the recheck if you run it.

### Scoping

Two layers, both optional:

1. **Which namespaces the webhook sees at all** — chart values `namespaces.exempt` and `namespaces.matchLabels`
   (for an opt-in rollout: only namespaces carrying a label are gated).
2. **Which rule applies** — `match` in the policy: namespace globs, pod-name globs, pod labels.

### What is running

Admission decides when a pod is created, and never again. With `recheck.enabled` a separate pod asks, every
`recheck.minutes` (15 by default), for each running container in the gated namespaces: would the gate admit the
image this container actually runs, under the policy it has now? It reports what would be refused, as a log line
and as a Warning event on the pod. It stops and evicts nothing.

```
$ kubectl -n shop-legacy describe pod old-batch
  Warning  ImageGateRecheck  image-gate  The image gate would refuse container old-batch
           (registry.example.com/acme/payments-api@sha256:fc47…62de) now: No seal found for this image.
           Policy "acme-production" requires a seal by organisation NTRNO-999999999.

$ kubectl -n image-gate logs deploy/image-gate-recheck
{"time":"2026-12-03T09:32:58Z","recheck":"finding","namespace":"shop-legacy","pod":"old-batch","container":"old-batch",
 "image":"registry.example.com/acme/payments-api@sha256:fc47…62de","policy":"acme-production","verdict":"FAIL","audit":false,
 "reason":"No seal found for this image.\nPolicy \"acme-production\" requires a seal by organisation NTRNO-999999999."}
{"time":"2026-12-03T09:32:58Z","recheck":"sweep","namespaces":3,"pods":6,"containers":6,"wouldRefuse":1,"wouldRefuseInAudit":0}
```

It finds:

- **Pods that never passed the gate**: started before the gate was installed, while the webhook was away, or in
  a namespace that was not gated yet.
- **Images that no longer qualify**: you set `sealedBefore` after an incident, changed the policy or the trust
  material, or the seal was removed from the registry. A pass is remembered for an hour, so a removed seal can
  take that long to show.
- **A container running something the gate would not admit, whatever its pod names.** The digest judged is the
  one the node reports for the container (`imageID`). When it differs from the digest the pod names, the finding
  says so.

What it cannot do:

- **It trusts the node's report.** A node that lies about what it runs is not caught here, and a runtime may
  report another digest of the same image than the pod names; the finding then shows both.
- **It does not look inside a container.** Files changed or processes started in a running container leave the
  image digest as it was. That is the job of a runtime security tool.
- **It cannot check an image that was loaded onto a node instead of pulled.** The node has no registry digest
  for it, and that is the finding.
- **A swap to another image the gate would admit is not a finding.**

The recheck's service account may list namespaces and pods cluster-wide and create events (a ClusterRole the
chart adds only when `recheck.enabled`). It contacts the registries that running pods name, under the same rules
as admission, so give it the same `networkPolicy`. With `networkPolicy.enabled` it also needs a path to the API
server: an `ipBlock` for its address in `networkPolicy.egress` on most network plugins, or on Cilium (where an
`ipBlock` never matches the API server) a CiliumNetworkPolicy with `toEntities: [kube-apiserver]` for the recheck
pod. As a one-off: `image-gate recheck` (exit 1 when something would be refused, 2 on an error).

## Policy

Rules are tried top to bottom. The first rule whose `images` and `match` both fit decides.
**An image no rule covers is refused.**

```yaml
mode: enforce                # or audit: log and warn, admit everything
registries:                  # optional: where the gate reaches a registry (a mirror, or plain http)
  registry.example.com: http://registry.internal:5000
policies:
  - name: dev-anything-goes
    match:
      namespaces: [dev-*]            # globs
    images: ['*']
    action: allow                    # verify (default) | allow | deny

  - name: ledger
    match:                           # every field given must fit
      namespaces: [production]
      podNames: [ledger-*]           # the pod's name, or its generateName / the workload's name
      podLabels: {tier: regulated}
    images: [ghcr.io/acme/*]
    seal:
      organizationIdentifier: NTRNO-999999999   # from the certificate subject (2.5.4.97) …
      organization: Acme AS                     # … and/or its O attribute
      trust: pinned                             # default; or eu-trusted-list (see "EU trusted lists")
      run:                                      # optional: the GitHub Actions run that asked for the seal
        repository: acme/payments-api           #   (see "Which run made the seal"); one of these two is required
        repositoryId: 424242                    #   GitHub's numeric id: a re-created repository does not match
        workflow: release.yml                   #   the file under .github/workflows/
        ref: refs/tags/v*                       #   * is the only wildcard
        environment: release-signing            #   the GitHub environment of the sealing job
    timestamp:
      qualified: true                           # optional: needs the EU trusted lists
      sealedBefore: 2026-12-01T16:00:00Z        # optional: shut out everything sealed after an incident
    onIndeterminate: deny            # or allow: admit when revocation status cannot be established
    mode: audit                      # optional per rule

  - name: production
    match: {namespaces: [production]}
    images: [ghcr.io/acme/*]
    seal: {organizationIdentifier: NTRNO-999999999}

  - name: everything-else
    images: ['*']
    action: deny
```

Unknown keys fail the load, and a policy that fails to load never replaces the one in force.

## How a decision is made

Four checks in fixed order; the first "no" refuses.

1. **A seal exists** for the digest and is a valid signature over exactly that digest, by a trusted certificate.
2. **It names the expected organisation**, and the run that made it when the rule has `run`.
3. **A trusted timestamp proves when** it was sealed (and that this is before `sealedBefore`, if set).
4. **The certificate was good at that time.** Revoked *after* sealing: fine. Revoked *before* sealing: refused.
   Status unknown: *indeterminate*.

A pinned seal certificate is trusted as it stands, also after it expires, and its revocation is not checked: remove
it from the trust directory to stop trusting it. Below a pinned CA the gate knows of a revocation only from data in
the seal or a CRL you supply, and after the certificate expires it needs revocation data from *before* the expiry —
CAs drop expired certificates from their CRLs.

*Indeterminate* is refused unless the rule says `onIndeterminate: allow`, and even then it is reported as
indeterminate, never as valid. An untrusted or revoked certificate is always refused, whatever that setting says.

### Which run made the seal

The certificate says which organisation sealed. It does not say which of that organisation's pipelines, people or
keys asked for the seal. A seal made from GitHub Actions with Sigill's `runIdentity` (`run-identity: true` in
`sigill-ai/evidence-action`) carries that inside the signature: the repository and its numeric id, the workflow
file and ref, the commit, the run and the job's environment. Sigill takes them from the identity token GitHub signs
for the run, never from the workflow itself, and writes them as signed attributes with the identifiers Sigstore's
Fulcio uses for the same facts.

```
made by       acme/payments-api · release.yml @ refs/tags/v2.4.1 · environment release-signing (run identity in the seal)
```

A rule with `seal.run` admits only a seal that names such a run:

```
  The seal does not say which run made it.
  Policy "production" requires a seal by organisation NTRNO-999999999, made by a run of acme/payments-api
  (id 424242), workflow release.yml, ref refs/tags/v*, environment release-signing.
```

- **Who can change what counts as a release is then whoever owns this policy**, not whoever administers the
  sealing account: a seal made by hand, with an API key, by another repository or by another workflow carries no
  such run, or another one, and is refused.
- **Sigill writes it, under the seal's key.** It is not GitHub's signature. It is as trustworthy as the seal: pin
  the certificate you expect, and it counts only once the signature does. In a hybrid seal both signatures must
  carry the same run.
- **`repository` can be renamed and re-created; `repositoryId` cannot.** Name the id where that matters.
- **`ref` is only as strict as GitHub makes it.** Whoever can push a tag or branch that fits the pattern runs
  their own version of the workflow file. Protect those refs in GitHub.
- **`environment` is the environment's name.** Whether it has required reviewers is a setting in GitHub.
- **It does not say what the workflow built.** Keep build provenance for that.

### Hybrid seals (post-quantum)

A hybrid seal carries two signatures over the same image: the classic one, and an ML-DSA signature (RFC 9882).
When the second is present, **both must hold**:

- the classic signature is judged by EU DSS, as above;
- the ML-DSA signature is checked with BouncyCastle — EU DSS cannot read it yet — against a certificate you
  have pinned. Its certificate must be in the trust directory and valid at the sealing time, and its signature
  must verify against the image manifest.

The ETSI validation report covers the classic signature only. `image-gate certs` lists the post-quantum
certificate of a seal as `pqc`.

Every decision is logged as one JSON line, and the ETSI TS 119 102-2 validation report behind it is kept
(`--report`).

## Where seals live

A seal is an OCI artifact with the image as its `subject`:

- artifact type `application/vnd.sigill.seal.cades.v1`
- one layer of type `application/pkcs7-signature` (the `.p7s`)

The gate finds it through the registry's referrers API, or through the `sha256-<hex>` tag on registries
without one. Attach one with any OCI tool:

```sh
oras attach --artifact-type application/vnd.sigill.seal.cades.v1 \
  ghcr.io/acme/payments-api@sha256:9b1f… seal.p7s:application/pkcs7-signature
```

Seals travel with the image: `oras cp -r` copies both, also into and out of an OCI layout on disk for sites
without a network path to the source registry.

## Other platforms

The decision (`Gate.decide(image, workload)`) knows nothing about Kubernetes; the webhook is a thin wrapper.
For ECS, Nomad, plain Docker hosts and CI, run `image-gate verify` as a step before the deploy.

## Not built yet

- **Fetching revocation data online.** The gate uses what is in the seal or the trust directory.
- **Cloud registry identities** (ECR, ACR, Artifact Registry). The gate authenticates with a docker
  `config.json` (`--docker-config`, chart value `dockerConfigSecret`) or anonymously; it does not read pod
  pull secrets.
- **An ECS deployment-hook wrapper.**
- **Requiring a post-quantum signature.** A hybrid seal is verified in full when it has one (see below), but a
  policy cannot yet demand that one is present.

## Develop

```sh
mvn test                      # the gate against a fake registry and a throwaway CA, TSA and CRL
docker build -t image-gate .
```

Java 21, EU DSS 6.5.1. Licensed under [Apache-2.0](LICENSE).
