# What the workload actually did — a demo you can run

This directory demonstrates a security property: **a container image is a claim
about what a workload will do; the syscalls it makes at runtime are what it
does. Anomalous behaviour — a shell in a production container, a write into
/etc, an outbound connection from a process that has never made one — is
observable at the kernel boundary, with no cooperation from the application and
no change to the image.**

Everything runs on a laptop in about four minutes on a **one-node kind
cluster**, which is deleted the moment the run finishes, pass or fail. Every
resource the run creates is `sca-`-prefixed except one deliberate exception the
`trusted-image` control needs, which teardown removes by exact name and counts.

A normal workload runs, a baseline of its behaviour is measured, and then three
things are done to it: a shell is opened with `kubectl exec`, a file is written
into `/etc`, and an outbound connection is made to the Kubernetes API server.
Each fires, with the rule that matched and the process lineage. Then the same
three things are done in ways the rules do not name, and nothing fires at all.

---

## Why it matters

Dimension 9, *Security*, inventories this:

> authz/authn surface, policy-as-invariant candidates, secret scanning (on which
> triggers), dependency vulnerability scanning, SBOM, artifact
> signing/provenance, secretless presubmit, network policy; a semantic/dataflow
> SAST pass …; policy-as-code checks on the deployment artifacts themselves

Every item on that list is answered **before the workload exists**, and every
one of them reasons about an artifact: the source, the dependency graph, the
image, the manifest. `supply_chain` in `tier-policy.yaml` is the same shape:

```yaml
supply_chain: { secret_scan: all_triggers, vuln_scan: required, sbom: required,
                artifact_provenance: required, secretless_presubmit: required }
```

A signature says who built it. An SBOM says what went into it. An admission
policy says what may run. **None of them says what it did.** The gap is not
theoretical: a signed image with a clean SBOM, admitted by policy, running as
declared, is exactly the thing that gets a shell opened into it at 03:00.

And nothing in the framework computes the other half:

```
$ grep -nicE 'falco|runtime_security|syscall|ebpf' probes/verify-standard.sh
0
$ wc -l probes/verify-standard.sh
    3634 probes/verify-standard.sh

$ grep -nicE 'runtime_security|falco|syscall|ebpf' tier-policy.yaml
0
$ wc -l tier-policy.yaml
     942 tier-policy.yaml

$ grep -niE 'falco|syscall|runtime security|ebpf' dimensions.md
1734:  deterministic scheduler and no real syscalls, which is what FoundationDB
```

One hit, in 3634 + 942 + N lines, and it is about FoundationDB's simulator
having **no** real syscalls — the opposite topic.

**There is no runtime-security key in `tier-policy.yaml` at any tier.** Not a
weak one, not an advisory one: none. This repo does not cash an existing key.
It supplies the one that is missing, and the reference row that would compute
it — see *How this becomes a production-skills gate*.

### The four things that pass for "runtime security is deployed" and are not it

1. **A sensor that alerts on ordinary work.** The DaemonSet is green, the alert
   volume is impressive, and nobody reads the channel. Every alert it produces
   about a real intrusion is unfalsifiable, because it produces the same alert
   about a health check.
2. **A sensor whose rules do not cover what happened.** The three anomalies of
   this demo, performed with one flag changed, one directory changed, and one
   destination changed. No syscall differs. Nothing fires.
3. **A sensor with no rules.** It starts, attaches the eBPF probe to the kernel,
   captures 155,049 syscall events, passes its own health check with
   `{"status": "ok"}`, and matches nothing. Every dashboard signal is green.
4. **A sensor that asked the image what it was.** The stock rule for
   API-server contact ends `and not k8s_containers`, and `k8s_containers` is a
   list of `container.image.repository` values. Rename the image to one on the
   list and the rule stops looking.

Each is an `SCA_CONTROL=` switch below. Each is executed. Each exits non-zero
and names what the run did not prove.

---

## The sources

**Stephanie Forrest, Steven A. Hofmeyr, Anil Somayaji and Thomas A. Longstaff,
"A Sense of Self for Unix Processes".** *Proceedings of the 1996 IEEE Symposium
on Security and Privacy*, pages 120–128. The founding result: a normal process
makes system calls in characteristic short sequences, and a database of the
sequences seen during normal operation is a compact, stable signature of that
program — stable enough that intrusions show up as sequences that are simply not
in it. Their construction is deliberately minimal: no interpretation of the
calls, no arguments, no notion of what any of them means. The claim is only that
*short-range ordering of system calls discriminates normal from abnormal*, and
that is the claim this demo's property rests on. Page numbers are from the
proceedings' own front matter and were not re-verified against IEEE Xplore; the
title and authors are the checkable part.

Two things in the paper matter here more than the model. First, the definition
of normal is **learned per program, from observation**, not written by a person
— which is precisely what a rule engine does not do. Second, the authors are
explicit that the technique detects *deviation*, and that deviation is not the
same as attack: their own false-positive discussion is about normal behaviour
that the training set never happened to contain.

**Falco 0.44.1** (falcosecurity/falco, CNCF) is the tooling, cited as tooling.
**It is not the Forrest model and this demo says so repeatedly, because the
difference is the point.** Falco is a rule engine: a person writes a condition
over syscall fields, and Falco evaluates it. It has no notion of this workload's
normal, learns nothing, and therefore detects exactly the set of behaviours
somebody thought to describe. That is a real and useful thing — it is precise,
explicable, and its output names a rule you can go read — and it is a different
thing from what "we detect anomalous behaviour at runtime" sounds like. The
`uncovered-variants` control is thirty years of that difference in ninety
seconds.

The half they share, and the half that makes both worth doing: **the observation
point.** Both read the kernel boundary. Neither needs the application's
cooperation, its source, its consent, or a change to its image — which is what
makes runtime observation categorically different from every gate in dimension 9
that reasons about an artifact.

---

## Run it

```bash
./run-demo.sh                                    # the validated run; exits 0, ~4 min
SCA_CONTROL=noisy-baseline      ./run-demo.sh    # exits 1 — the self-check
SCA_CONTROL=uncovered-variants  ./run-demo.sh    # exits 1 — the Forrest point
SCA_CONTROL=empty-rules         ./run-demo.sh    # exits 1 — healthy and blind
SCA_CONTROL=trusted-image       ./run-demo.sh    # exits 1 — the promoted one
./teardown.sh                                    # removes everything and COUNTS
```

Requires `docker`, `kind`, `kubectl`, `python3`. No Helm, no cloud, no paid
service, nothing downloaded that is not pinned by digest.

**One node.** Falco is a DaemonSet; a second node would run a second identical
sensor watching a second identical kernel and buy nothing, at the cost of
another container on a Docker VM this demo shares with other work. The cluster
is `sca-demo` and is **deleted on any exit**, including a control's deliberate
exit 1 (`SCA_KEEP_CLUSTER=1` to keep it for debugging).

Everything is pinned by digest, including the detection logic:

| | pin |
|---|---|
| kind node | `kindest/node:v1.36.1@sha256:3489c767…f7ebd5` |
| Falco | `falcosecurity/falco@sha256:d0cfe422…3cde6b` (0.44.1) |
| workload | `alpine@sha256:48b0309c…abc07d` (3.21) |
| **stock ruleset** | sha256 `1c15d5d5…bfcb617`, asserted from the sensor's own metrics |

That last row is not a formality. Falco's stock ruleset is an OCI artifact that
`falcoctl` normally fetches at start-up, which would make *which rules ran* a
property of the day rather than of the image. This demo bypasses the image
entrypoint, runs `falco` directly with no network, and asserts the sha256 of the
ruleset baked into the pinned image — so every verdict below is about a known
set of 26 rules.

Teardown deletes the cluster, removes the one non-`sca-` name the
`trusted-image` control creates, and then **counts survivors** rather than
trusting exit codes:

```
kind cluster sca-demo: removed
image tag docker.io/bitnami/prometheus:sca-demo: not present
base images (kindest/node, falcosecurity/falco, alpine): left in place (third-party; SCA_PRUNE_IMAGES=1 to remove)
scratch work dir: removed
scripts/__pycache__: not present
evidence files: 15 kept as committed deliverables (SCA_PRUNE_EVIDENCE=1 to remove)
remaining sca-* kind clusters: 0   containers: 0   docker.io/bitnami/prometheus:sca-demo tags: 0   volumes: 0   networks: 0   work dirs: 0   pycache dirs: 0
other kind clusters on this machine: 1 (left untouched by design)
evidence files on disk: 15 (committed deliverables; not counted as survivors unless SCA_PRUNE_EVIDENCE=1 was asked for)
done
```

It never runs `kind delete clusters --all`, it deletes only the cluster named
exactly `sca-demo`, and it touches nothing named `nexus-*`, `reqcore_*`,
`risk-*`, `ls71-*`, `mdcat-*`, `pyroprobe-*`, `re-cov-*`, `buildx_*`,
`sonarqube*`, `pcx-*`, `apx-*`, `csx-*`, `ebf-*`, `rbr-*`, `slsa-*` or `tcf-*`.

---

## What you should see, and what each line proves

| Step | Line you will see | What it proves |
|---|---|---|
| 3 | `Opening 'syscall' source with modern BPF probe.` | **which driver attached** — read from Falco's own log, not inferred from the pod being Running |
| 3 | `scap.engine_name modern_bpf` … `scap.n_evts 12979` | attachment and observation are different claims, and both are measured. The run STOPS if the engine is anything else |
| 3 | `scap.n_drops 0` | a dropped syscall and a syscall that matched no rule are the same symptom; every later "no alert" is asserted over a window with zero drops |
| 4 | `enabled rules in total: 26` + the full list | **how many rules loaded, and which** — so "no alert" can be told apart from "no rule" |
| 4 | `stock ruleset sha256 1c15d5d5… (verified against the pin)` | the detection logic is pinned, not just the binary that runs it |
| 5 | `workload self-check: its loop body (nslookup + cat) exits 0` | the baseline is a baseline of a workload that is actually working (see *what this cost to learn*) |
| 5 | `alerts from pods of THIS cluster : 0` over `114355` observed syscalls | **the self-check**: a silent detector over a busy sensor. Silence over an idle sensor proves nothing, so the event count is asserted to be non-zero too |
| 5 | `alerts from containers this cluster does not own : N` | **the most surprising measurement in this repo** — see below |
| 5 | known-FIRING `1 (expected 1)`, same alert under the other container's id `0 (expected 0)` | **calibration in both directions, with counts**: the detector can say yes, and the attributor discriminates containers rather than rubber-stamping |
| 6 | `Terminal shell in container` with `tty=34816`, `pname=containerd-shim` | the lineage says *somebody reached in*: the shell's parent is the container runtime, not the application |
| 7 | `SCA Write below etc` with `what=/etc/sca-planted.conf` | the file the write went to, from the kernel's view of the `openat` |
| 8 | `Contact K8S API Server From Container`, `what=10.244.0.5:…->10.96.0.1:443` | the connection, by address, with `proc.cmdline` naming the process that made it |
| 8 | `the connection COMPLETED (wget exit 0)` | an async or failed operation reports acceptance, not execution. "No alert" for a refused connection means nothing |
| 8 | the same connection by ClusterIP literal: `1 alert(s)` | a hypothesis this demo had to withdraw — see below |
| 9 | `syscall events DROPPED: 0`, `liveness beacon: 1 alert(s)` | **which mechanism acted**: before any claim that a rule missed something, the sensor is shown to have been watching that exact container at that exact moment |
| 10 | `/etc/sca-planted.conf still contains scan75430d2914` | **detection is not prevention.** The alert fired and the file is still there |
| 11 | `VERDICT PASS` on the measured record, `FAIL` on an empty input set | the row produces more than one verdict; zero records is a FAIL, not a pass |
| 12 | `NON-VACUITY OK: 13 mutations each flipped the verdict to FAIL` | every predicate of the row is load-bearing — **and the control mutation left it at PASS**, so the row is sensitive rather than merely broken |

### The measurement nobody expects: the sensor sees the whole machine

The baseline reports two numbers, and the second one is the interesting one:

```
   alerts from pods of THIS cluster : 0      <- the self-check asserts this is 0
   alerts from containers this cluster does not own : 0
```

On the run that produced the committed evidence the machine was quiet and that
second number is `0`. It has not always been. Measured on 2026-08-28, an earlier
baseline window of this same demo collected **14 alerts** from container ids
`8bef3fc49510` and `b0d067281340`, which `docker ps` resolves to
`wid-spire-control-plane` and `lpr-demo-control-plane` — **two other kind
clusters, belonging to other demos, booting on the same Docker VM.** Neither is
in this cluster; `kubectl get pods -A` does not list them. The alerts were
`cp /etc/resolv.conf /etc/resolv.conf.original` and `mount --make-rshared /`,
which is what a kind node does when it starts.

An eBPF probe is attached to the **kernel**. A kernel has one set of
tracepoints. PID and mount namespaces scope what a process can *name*, not what
a tracepoint *observes*, so a Falco pod inside one cluster reports the syscalls
of every container on the machine. This is not a misconfiguration and there is
no flag that fixes it; it is what "at the kernel boundary" means, and it is a
multi-tenancy fact worth knowing before deploying a syscall sensor on shared
infrastructure.

It is also a denominator problem, and the demo would have been wrong about its
own self-check without it. The first run of this baseline returned 0 and the
second returned 14 — the difference being whether another demo happened to be
starting a cluster at that moment, which is not a property of anything this
repo controls. The discriminator is
observable rather than assumed: the container plugin resolves `k8s.ns.name` only
for containers in *this node's* containerd, so a foreign container reports every
`k8s.*` and `container.image.*` field as null. The run asserts silence on
"pods of this cluster" and **reports** the rest in full rather than filtering it
away.

---

## The controls, and what each one exits saying

### `SCA_CONTROL=noisy-baseline` — the self-check

`rules/sca_rules_noisy.yaml` replaces this demo's rule with one line:
`spawned_process and container`. Alert on every process launched in any
container.

```
!! NOT PROVEN: that any alert this detector produces means anything.
   The baseline period was not silent. In 30s of the workload doing
   exactly what it is supposed to do -- one DNS resolution and one cat per
   second -- the detector produced 186 alerts from pods of this cluster,
   90 of them from the workload container itself.
   ...
   Every later step of this demo would still have 'worked': the shell, the /etc
   write and the outbound connection would each have produced an alert. They
   would have proved nothing, because this detector produces an alert for
   everything, and an alert that fires when nothing is wrong is worse than no
   alert -- it trains people to widen the rule until it is gone.
```

The noisy rule is not a straw man, and it is worth being precise about why. It
is arguably *closer* to Forrest et al. than the stock rules are: it is about
behaviour rather than about a named bad thing. What it is missing is the other
half of that model — a notion of **normal** to subtract. Forrest's contribution
was not "watch the syscalls"; it was "learn what this program's syscalls
normally look like, and subtract". Without the subtraction you have this.

### `SCA_CONTROL=uncovered-variants` — the Forrest point

The same three actions, performed in ways the 26 loaded rules do not name.
Counts are across **all** of them, not only the rule expected to miss:

```
!! NOT PROVEN: that a workload behaving anomalously will be detected.
   What was proven is that a workload behaving anomalously IN A WAY SOMEBODY
   WROTE A RULE FOR will be detected.
   All three actions were performed and all three produced ZERO alerts, counted
   across ALL 26 loaded rules and not merely the one expected to miss:
     shell exec'd without a terminal      -> 0   ('proc.tty != 0')
     write to /opt/sca/planted.conf   -> 0   (the rule names /etc/)
     connect to CoreDNS's metrics port    -> 0   (the stable ruleset's only
                                                  egress rule names the API
                                                  server, and this is a
                                                  different destination)
   None of these is an exotic evasion. One is a missing flag on kubectl exec,
   one is a different directory, and one is an ordinary, completed TCP
   connection to a neighbouring pod -- which is what lateral movement looks
   like. None of them changes a single syscall the workload makes. An attacker
   does not need to defeat eBPF; they need to not match a string.
```

The three misses are one flag, one path and one destination:

- `Terminal shell in container` requires `proc.tty != 0`. **`kubectl exec`
  without `-t` runs the same `execve` of the same `/bin/sh` in the same
  container with the same parent, and does not match.** Falco's own rule
  description says it is "Common when using `kubectl exec`" — which it is, when
  somebody is typing.
- The write rule names a path prefix. `/opt/sca/planted.conf` is a different
  prefix. Rules of this shape name places; a rule that names places is blind
  everywhere it does not name.
- Falco 0.44.1's **stable ruleset contains exactly one egress rule**, and it
  names one destination: the Kubernetes API server. A completed TCP connection
  to any other address — another pod, a database, the internet — matches nothing
  at all.

And the sensor was demonstrably watching the whole time: `148512` syscall
events observed, `0` dropped, and a liveness beacon in the **same container** in
the **same window** produced `1` alert. That is why the misses are attributable
to the rules and not to the sensor.

### `SCA_CONTROL=empty-rules` — healthy, attached, and blind

`rules/sca_rules_empty.yaml` is a valid Falco rules file containing only
comments, and it is the only rules file loaded.

```
!! NOT PROVEN: anything at all.
   Falco is Running with 0 restarts. Its readiness is 'true',
   which kubelet decided by fetching /healthz itself, and that endpoint returns
   '{"status": "ok"}'. It attached the modern eBPF probe to the kernel
   (engine=modern_bpf) and observed 155049 syscall events while the three
   anomalous actions were performed, dropping 0.
   Rules loaded: 0.
   Alerts: 0, 0, 0, and the liveness beacon -- which fires in
   every other run of this demo -- produced 0.
   Every dashboard signal a team normally watches is green. ...
   'No alerts' is being read as 'nothing happened' when it means
   'nothing was asked'.
```

`{"status": "ok"}` is the sensor's own health endpoint, fetched from inside the
pod; `Ready=true` is **kubelet's** verdict, reached by fetching that same
endpoint itself. Neither is this demo's opinion, and neither distinguishes this
run from the validated one. This is the shape of a real outage: a rules file
emptied to silence a noisy alert and never restored, a `falcoctl` artifact fetch
that failed into an empty fallback, a Helm values change pointing `rules_files`
at a path that does not exist.

The reference row's P3 predicate — *rules loaded > 0, plus the sha256 of every
ruleset file, read from the sensor's own metrics* — exists solely because of
this control.

### `SCA_CONTROL=trusted-image` — the detector consults the claim it exists to check

**This control was not in the brief.** It came from asking what would still be
true if every assertion in the validated run held, and the answer was: *the
sensor could be trusting the image.*

The workload is the identical alpine image, tagged `docker.io/bitnami/prometheus`
inside the node's containerd, which is a name on Falco's own allowlist.

```
!! NOT PROVEN: that the workload's outbound connection to the Kubernetes API
   server would be detected.
   It was not detected, and the reason is the sharpest thing in this repo: the
   stock rule 'Contact K8S API Server From Container' ends with
   'and not k8s_containers', and k8s_containers is a list of
   container.image.repository values. This pod was launched from the SAME
   alpine image as the validated run, retagged 'docker.io/bitnami/prometheus:sca-demo'.
   Falco read the image as 'docker.io/bitnami/prometheus', found it on the
   allowlist, and did not alert. Nothing else changed: same process, same wget,
   same destination, same connect(2), same bytes on the wire.
   The sensor was watching this exact container the entire time, and the run
   proves that by direct observation rather than by assuming it: the shell (1),
   the /etc write (1) and the liveness beacon (1) all fired from the same
   container id in the same window, because those rules carry no image
   exclusion.
```

The macro, as loaded, printed by the run from the file inside the running
container:

```yaml
- macro: k8s_containers
  condition: >
    (container.image.repository in (gcr.io/google_containers/hyperkube-amd64,
     ... prom/prometheus, ... docker.io/bitnami/prometheus, ...)
     or (k8s.ns.name = "kube-system"))
```

This demo's stated property is that a container image is a **claim** about what
a workload will do, and the syscalls are what it does. The detector built to
close that gap asks the image what it is and believes the answer.

**The allowlist is not a bug**, and the control says so. Without it, Prometheus
scraping the API server would page somebody every fifteen seconds. It is a
load-bearing piece of any rule engine — and it is keyed on a string the workload
supplies. The second door is in the same macro and needs no image at all:
`or (k8s.ns.name = "kube-system")`. Deploy into that namespace and the rule
stops looking, with no image gymnastics required.

The failure mode this generalises to is worth naming: **every exception list in
every detection rule is an authorization decision, made by whoever controls the
field the exception is keyed on.**

---

## A hypothesis this demo had to withdraw

The `uncovered-variants` control was originally written with a fourth variant:
address the API server by its **ClusterIP literal** (`https://10.96.0.1/`)
instead of its DNS name, on the theory that the rule's macro —

```yaml
- macro: k8s_api_server
  condition: (fd.sip.name="kubernetes.default.svc.cluster.local")
```

— was a string comparison against a hostname, and that a numeric address would
sail past it. That would have been a one-character bypass and a very good story.

**It is false, and the control caught it.** The run reported `1` alert where the
control required `0`, and stopped:

```
!! one of the variants still fired (0/0/1); this control cannot draw the
   contrast it exists to draw
```

`fd.sip.name` is not a comparison against anything in the `connect(2)`
arguments. It is a lookup of the destination **address** in libsinsp's DNS
cache, so `10.96.0.1` matches the name exactly as the name does. The rule is
better than the guess.

Two things follow, and the second is why this section exists. The variant was
replaced with a real one (a completed connection to a destination the ruleset
does not name at all). And **the validated run now performs the by-ClusterIP
connection and asserts that it FIRES** — a permanent, executed guard against
this README quietly drifting back to the wrong sentence:

```
   and the SAME connection addressed by ClusterIP literal (10.96.0.1), nonce scan9aceaba14e: 1 alert(s)
     fd.sip.name is a lookup of the destination ADDRESS in libsinsp's DNS
     cache, not a string comparison against a hostname in the connect(2)
     arguments. Addressing the API server by number is not a bypass.
```

A demo whose controls only ever confirm its author is not running controls.

---

## Which mechanism acted

Three different causes produce the identical symptom, **no alert**:

| cause | how the run excludes it |
|---|---|
| the rules do not cover this behaviour | the loaded rule list and the rule conditions, printed from the file inside the running container (`03-rules-loaded.txt`) |
| the sensor never saw the syscall | `scap.n_drops` from the sensor's own metrics, asserted `0` over the window — **plus a liveness beacon**: an action known to fire, in the *same container*, in the *same window* |
| the rule matched and the output was suppressed or lost | `falco.rules.matches_total` and `falco.outputs_queue_num_drops`, which are the only place a match with no output would appear |

And in the other direction, three causes produce the identical symptom **an
alert appeared**: this action, some other action, or a container that is not
this one. Every positive claim is filtered by the **container id read from the
pod's own status** *and* a **fresh random nonce embedded in the command line**.
Time is never the attributor.

The attributor itself is calibrated before it is trusted. The known-firing
calibration runs in a *different* pod (`sca-canary`), and the run asks for that
same alert under `sca-orders`' container id and requires the answer to be `0`.
If `--cid` were a rubber stamp, that would return `1`, and every "this alert came
from the workload" claim in the run would be decoration.

---

## What this does NOT prove

- **Not that this is anomaly detection.** Falco is a rule engine. It has no
  model of this workload's normal behaviour, learns nothing, and detects the set
  of behaviours somebody described. Forrest et al.'s construction is a different
  thing and this demo does not implement it — it demonstrates, with the
  `uncovered-variants` control, why the difference matters.
- **Not prevention.** Step 10 exists to make this concrete: after the alert
  fires, the planted file is still in `/etc` with its contents intact. Falco
  observes the syscall on its way through the kernel and reports it. Blocking is
  a different mechanism entirely — seccomp, AppArmor, a read-only root
  filesystem, an egress NetworkPolicy — and none of those is what a
  runtime-detection gate measures.
- **Not that the sensor is complete.** The `priority` threshold in `falco.yaml`
  is set to `debug` here, meaning nothing is filtered by severity. The very
  common noise-reduction change of setting it to `warning` would silently
  discard `Contact K8S API Server From Container`, which is priority NOTICE,
  while Falco stayed healthy and the rule stayed loaded. That failure mode is
  named here and **not executed as a control**; it would be a fifth.
- **Not that no events were missed.** `scap.n_drops` is `0` on this machine at
  this event rate, and the run asserts it. Under real production load with a
  small ring buffer it will not be, and a dropped event is invisible in exactly
  the way this whole demo is about.
- **Not a claim about evasion of eBPF itself.** Everything here happens above
  the probe. A workload that unloads the probe, exhausts the ring buffer
  deliberately, or exploits the kernel is out of scope, and the sensor's own
  integrity is not measured.
- **Three anomaly classes, not a taxonomy.** Interactive shell, config write,
  unexpected egress. A real gate would enumerate the classes that matter for a
  given service; the reference row has a predicate for *declaring* the uncovered
  ones, which is a different and lesser thing than covering them.
- **The `SCA Write below etc` rule is this demo's, not Falco's.** Falco 0.44.1's
  stable ruleset has 25 rules and none of them covers a write below `/etc`;
  upstream's `Write below etc` is an *incubating* rule the default artifact does
  not load. So one of the three events is detected by a rule written here, and
  its blind spot (a path prefix) is the blind spot of the rule I chose to write.
- **The baseline is 30 seconds.** That is long enough to establish that a busy
  workload produces no alerts and short enough to run in a demo. It is not a
  soak, and a rule that fires once an hour would not appear in it.
- **The foreign-alert measurement depends on what else is running.** On a quiet
  machine it is 0 and the run says so. The claim that an eBPF probe observes the
  whole machine does not depend on that number being non-zero — but the
  *illustration* does.
- **Single kernel, single architecture.** Linux 6.12.76-linuxkit on arm64, under
  Docker Desktop. Falco 0.39.2 does **not** initialise on this kernel and 0.44.1
  does; **the reason 0.39.2 fails was never determined** and nothing here should
  be read as a claim about it. Neither result generalises to another kernel
  without measuring it, which is exactly what step 3 exists to do — and why it
  STOPS rather than continuing if the engine is not `modern_bpf`.
- **The clean-clone run reused images already in the local Docker store.** The
  pins are digests, so what ran is what is pinned, but the pull path itself was
  exercised on the first run of the day and not re-exercised from empty. A
  machine with no `kindest/node`, `falcosecurity/falco` or `alpine` layers will
  spend a few minutes pulling before step 2.
- **The gate row is a REFERENCE, not an installed probe.** It is not wired into
  `verify-standard.sh`. Nothing in this repo makes any other repo run it.

---

## How this becomes a production-skills gate

**Dimension:** 9, *Security* — the half that is not in the inventory.

**Tier-policy key cashed: THERE IS NONE.** This is the honest answer and it
should not be dressed up:

```
$ grep -nicE 'runtime_security|falco|syscall|ebpf|runtime.detect' _shared/tier-policy.yaml
0
```

Zero hits across 942 lines, at every tier. `supply_chain` is the closest
neighbour and it is entirely about the artifact. So this repo does not cash a
key; it **proposes** one, and supplies the reference row that would compute it.

**The key, as it would be written:**

```yaml
  # Security -- runtime. `supply_chain` above reasons about the ARTIFACT: who
  # built it, what is in it, what may be admitted. Nothing today observes what a
  # workload DOES. PAPER: Forrest, Hofmeyr, Somayaji & Longstaff, "A Sense of
  # Self for Unix Processes", IEEE S&P 1996 -- short sequences of system calls
  # characterise a process, and deviation is observable at the kernel boundary
  # with no cooperation from the application.
  #
  # `coverage_declared` is the load-bearing half and the reason this is not
  # simply `runtime_sensor: required`. A deployed sensor with rules is
  # satisfiable by an empty ruleset, a ruleset that alerts on everything, and a
  # ruleset whose exception list contains the workload's own image. What cannot
  # be faked is an enumeration of the anomaly classes that matter for this
  # service, each either DEMONSTRATED detected or declared uncovered with an
  # owner and a review date.
  runtime_behaviour: { sensor: required_or_ratified_decline,
                       observation_point: kernel_boundary,
                       baseline_silence: demonstrated,
                       coverage_declared: per_anomaly_class }   # defaults

  runtime_behaviour: { sensor: required,
                       observation_point: kernel_boundary,
                       baseline_silence: demonstrated,
                       coverage_declared: per_anomaly_class }   # T0
```

**Probe row status: THERE IS NO ROW.** `scripts/gate.py` in this repo is the
reference row that would have to exist, and `scripts/gate-non-vacuity.py` proves
each of its predicates does work.

**The row, as it would be written:**

```
row: runtime_behaviour
reads: one runtime-behaviour record per declared workload
verdict PASS  when ALL of:
  P1 sensor-attached    the engine is a real kernel driver, NAMED BY THE SENSOR
                        (modern_bpf | bpf | kmod), never deployment state
  P2 sensor-live        it observed events and dropped NONE over a window of
                        at least 20s
  P3 rules-loaded       rules_loaded > 0, and the sha256 of every ruleset file
  P4 baseline-silent    zero alerts over >= 20s of ordinary operation, from
                        pods this cluster owns
  P5 detects-declared   every class declared COVERED produced >= 1 alert
  P6 attributed         each such alert was tied to the container AND to a
                        per-action nonce -- never to a time window
  P7 coverage-declared  every class is covered, or declared uncovered with an
                        owner and a review date that has not passed
verdict NA    when a ratified decline is present with an owner, a ratification
              id and an unexpired date, AND no class was claimed covered
verdict FAIL  otherwise, and ALWAYS when the input set is empty
```

That last clause is not a detail. A repo with no declared workloads and no
decline has not satisfied this key; it has not been **asked**. Zero inputs and
zero findings are different outcomes and must be different exit codes
(`preamble.md` §4b), which is why `gate.py` with no `--record` exits 1 and says
so.

Every predicate exists because one of this demo's controls defeats the version
without it:

| control | predicate it forces |
|---|---|
| `empty-rules` | P3 — a healthy, attached, blind sensor passes everything else |
| `noisy-baseline` | P4 — without it, P5 is satisfied by a detector that alerts on lunch |
| `trusted-image` | P5 — a class declared covered that produces nothing |
| `uncovered-variants` | P7 — the enumeration of what is NOT detected, which nothing else in the row asks for |
| (the attributor calibration) | P6 — an alert credited to an action because it happened nearby in time |

**Travels: [B], once per org.** And the split matters, because the [B] part is
much larger here than in most gates:

- *Once per org (the work):* the sensor deployment and its pinning, the ruleset
  and its digest, the baseline-silence methodology, the alert-to-record
  converter, the mechanism discrimination (drops, match counters, liveness
  beacon), and the row itself. A syscall sensor is infrastructure — it is a
  DaemonSet on every node, watching every workload, and there is no version of
  "each team deploys their own kernel probe" that is a good idea.
- *Per repo (the [A] fragment inside it):* the list of anomaly classes that
  matter for **this** service, and the declaration of which are uncovered. That
  is a semantic question about what the service does and what it must never do,
  and it is the one thing the platform team cannot answer for anybody.

The asymmetry is the opposite of most gates in this framework, and it is why
"we have Falco" is common and "we know which of our anomaly classes it covers"
is rare: the expensive, visible half is centralised and gets done, and the cheap,
invisible half is per-repo and does not.

---

## What this cost to learn

Every item below was found by running something, and every one of them is a
place this demo was wrong in a way that would have shipped.

- **`Falco 0.39.2` fails to initialise on this kernel, and its entire diagnostic
  is `Error: Initialization issues during scap_init`.** Four hypotheses were
  plausible — BTF missing, ring-buffer size, CPU topology, an arm64 CO-RE
  relocation — and each was checked and rejected (`/sys/kernel/btf/vmlinux` is
  present at 6.3MB, `CONFIG_DEBUG_INFO_BTF=y`, all 16 CPUs online and possible,
  memlock unlimited). **I never determined why 0.39.2 fails**, and this repo does
  not claim to know.

  What upgrading did establish is sharper, and it is why the demo would have
  shipped a false sentence. Falco 0.44.1 emits the same class of failure with a
  real message: `the directory '/host/proc/' doesn't exist on the system`. So
  `scap_init` covers at least one cause that has nothing to do with eBPF at all —
  a missing bind mount. Had 0.44.1 not existed, the honest conclusion available
  from 0.39.2's output was *"something in initialisation failed"*, and the
  conclusion I was about to write was *"the modern eBPF probe does not load on
  LinuxKit"*, which is convincing, useful-sounding, and unsupported. Two causes,
  one symptom, and the symptom was all the tool would say.
- **`falcosecurity/falco-no-driver` stops at 0.39.2 on Docker Hub; the current
  releases are under `falcosecurity/falco`.** Reading one repository's tag list
  as "the latest Falco" cost an hour of debugging a version eighteen months old
  against a kernel newer than it.
- **The image sets `HOST_ROOT=/host`, and the container plugin prefixes its
  socket paths with it.** Mounting the containerd socket at its own path
  produced a Falco that started, stayed healthy, captured syscalls, alerted
  correctly — and reported `container.image.repository: null` on every alert.
  Ninety percent working, silently missing the one field the `trusted-image`
  control turns on.
- **`kubectl exec -it` silently downgrades to no-TTY when its own stdin is not a
  terminal**, which is always true from a script. The first attempt at event 1
  produced zero alerts and the message `Unable to use a TTY - input is not a
  terminal`, and it would have been read as "the probe is not seeing execve".
  `scripts/with-pty.py` allocates a real pty. The workaround is also the
  demonstration: the same shell fires or does not depending on a flag that
  changes nothing an attacker cares about.
- **The workload called `httpd`, which alpine's busybox does not build.** For
  three full runs the "normal workload" polled a server that had never existed,
  failing into `2>/dev/null` once a second. Nothing went red. It was found only
  when a *control* tried to connect to that port and got `Connection refused` —
  and the control was right to stop, because "no alert for a connection that was
  refused" says nothing about rules. The run now executes the workload's own
  loop body and requires exit 0 before trusting its baseline.
- **A Falco log line's prefix has two possible formats.** Replacing
  `falco.yaml` wholesale dropped the image's `time_format_iso_8601` default, and
  the rule-list parser — which split on the first whitespace — produced rule
  names like `Aug 28 18:06:52 2026:    Terminal shell in container`. A
  `grep -cxF 'Terminal shell in container'` then returned 0, and the run
  correctly refused to continue with the message *"the stock rule is not
  loaded"*, which was true of the parser and false of Falco.
- **`kind load docker-image` on Docker 29 loses the repository name.** The
  save/import round-trip produced an image Falco reported as
  `docker.io/library/import-2026-08-28`. The `trusted-image` control still
  exited non-zero — for a reason that had nothing to do with allowlists. A
  control that fails for the wrong reason is worth no more than one that passes
  for the wrong reason, which is why that control now asserts the image name
  Falco *reports* before it draws any conclusion.
- **containerd keeps every name that points at a manifest, and the plugin
  resolves back through the digest.** Tagging the image inside the node was not
  enough: with both names registered, Falco reported the original. The trusted
  name has to be the *only* name.
- **An eBPF probe in a pod sees the entire machine.** Documented above; it
  turned a self-check that returned 0 on the first run into one that returned 14
  on the second, for reasons entirely outside this repo.
- **The metrics snapshot is a JSON line on the same stdout stream as the
  alerts.** Anything that counts JSON lines counts a heartbeat every five
  seconds as an alert, which makes `alerts > 0` true on an idle cluster with no
  rules at all. `scripts/alerts.py` excludes them by rule name and reports how
  many it excluded, so the exclusion is visible rather than assumed.
- **`grep -c` exits 1 when it selects no lines**, which in half of this demo's
  checks is the PASSING case, and under `set -e` would abort the run at exactly
  the moment nothing was wrong.
- **`bash -n` validates nothing.** Every shape above parsed cleanly.

---

## Files

| | |
|---|---|
| `run-demo.sh` | the 12 steps, the four controls, every assertion |
| `teardown.sh` | deletes the cluster, removes the one foreign tag, counts survivors |
| `manifests/falco.yaml.tmpl` | the sensor config, with the one templated line the `empty-rules` control changes |
| `manifests/falco-daemonset.yaml` | one node, privileged, host `/proc`, the CRI socket under `/host` |
| `manifests/workload.yaml.tmpl` | the normal workload; the `trusted-image` control changes only `__IMAGE__` |
| `rules/sca_rules.yaml` | the one rule this demo supplies, and why it has to |
| `rules/sca_rules_noisy.yaml` | the first rule everybody writes |
| `rules/sca_rules_empty.yaml` | a valid rules file that matches nothing |
| `scripts/alerts.py` | separates alerts from heartbeats, scopes to this cluster, attributes by container and nonce |
| `scripts/with-pty.py` | a real controlling terminal, and why one is needed |
| `scripts/gate.py` | the reference row |
| `scripts/gate-non-vacuity.py` | 13 mutations that must each flip it to FAIL, and one that must not |
| `01-`…`15-*.txt` | evidence from the runs that produced this README |
