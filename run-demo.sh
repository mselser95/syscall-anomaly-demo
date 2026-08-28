#!/usr/bin/env bash
# A container image is a claim about what a workload will do. The syscalls it
# makes are what it does.
#
# Every gate in the supply-chain half of dimension 9 -- signing, SBOM, vuln
# scanning, admission policy -- runs BEFORE the workload exists, and every one
# of them reasons about the artifact. None of them can see a shell opened in a
# running pod, a write into /etc, or an outbound connection from a process that
# has never made one. Those are visible at the kernel boundary, with no
# cooperation from the application and no change to the image.
#
#   ./run-demo.sh                                  the validated run; exits 0
#   SCA_CONTROL=noisy-baseline      ./run-demo.sh  exits 1 (the self-check)
#   SCA_CONTROL=uncovered-variants  ./run-demo.sh  exits 1 (the Forrest point)
#   SCA_CONTROL=empty-rules         ./run-demo.sh  exits 1 (healthy and blind)
#   SCA_CONTROL=trusted-image       ./run-demo.sh  exits 1 (the promoted one)
#   ./teardown.sh                                  removes everything and COUNTS
#
# ONE kind node, named sca-demo. The cluster is deleted when the run finishes,
# pass or fail, because this Docker VM has 15.6GiB and other demos share it.
# SCA_KEEP_CLUSTER=1 keeps it for debugging.
#
# Sources: Forrest, Hofmeyr, Somayaji & Longstaff, "A Sense of Self for Unix
# Processes" (IEEE S&P 1996) for the result that short sequences of system
# calls characterise a process; Falco 0.44.1 as the modern implementation --
# which is RULE-based, not the anomaly model Forrest describes, and the
# difference is what SCA_CONTROL=uncovered-variants executes. Full citations in
# README.md.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${HERE}/work"
cd "$HERE"
export PYTHONDONTWRITEBYTECODE=1

# --- pins --------------------------------------------------------------------
# Everything is pinned by digest, including the node image: `kindest/node:v1.36.1`
# is a moving tag and the kernel interface this demo measures is exactly the
# kind of thing that changes under one.
CLUSTER='sca-demo'                      # MUST start with sca-
KCTX="kind-${CLUSTER}"
NODE_IMAGE='kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5'
FALCO_IMAGE='falcosecurity/falco@sha256:d0cfe422d6ac0e0f20857798f46c7d7273210e1b064b22821e4e6e7f843cde6b'
FALCO_VERSION='0.44.1'
# The DETECTION LOGIC is pinned too, not just the binary that runs it. Falco's
# stock ruleset is an OCI artifact that falcoctl normally fetches at start-up,
# which would make "which rules ran" a property of the day rather than of the
# image. This demo bypasses the entrypoint and asserts the sha256 of the
# ruleset baked into the pinned image.
STOCK_RULES_SHA256='1c15d5d543635b76e31cca39d7df8bf4caf50a428613c314d92986a23bfcb617'
APP_IMAGE='alpine@sha256:48b0309ca019d89d40f670aa1bc06e426dc0931948452e8491e3d65087abc07d'
# The `trusted-image` control retags the SAME alpine image as a name that is on
# Falco's own allowlist. teardown.sh removes exactly this tag and counts it.
TRUSTED_TAG='docker.io/bitnami/prometheus:sca-demo'

BASELINE_SEC=30      # the self-check window
CAL_SEC=8            # settle time after an action before reading the log

CONTROL="${SCA_CONTROL:-}"
case "$CONTROL" in
  ''|noisy-baseline|uncovered-variants|empty-rules|trusted-image) ;;
  *) echo "unknown SCA_CONTROL='${CONTROL}' (expected: noisy-baseline | uncovered-variants | empty-rules | trusted-image)" >&2; exit 2 ;;
esac

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }
fail() { printf '\n\033[1;31m!! %s\033[0m\n' "$*" >&2; exit 1; }

k() { kubectl --context "$KCTX" "$@"; }

# Count occurrences without letting grep's "no match => exit 1" kill the run.
# For several checks below a count of zero is the PASSING case, and under
# `set -e` a bare grep would abort exactly when nothing was wrong.
count_in() { local n; n="$(grep -cF -- "$2" "$1" 2>/dev/null || true)"; printf '%s' "${n:-0}"; }

# --- cluster lifecycle -------------------------------------------------------
# The cluster is deleted on ANY exit, including a control's deliberate exit 1,
# because leaving a kind node behind on a shared 15.6GiB VM is the one failure
# mode of this demo that costs somebody else something. $rc is preserved: a
# teardown that returned its own status would turn every control into a pass.
cleanup() {
  local rc=$?
  if [ "${SCA_KEEP_CLUSTER:-0}" = "1" ]; then
    printf '\n   SCA_KEEP_CLUSTER=1: cluster %s left running. Delete it with ./teardown.sh\n' "$CLUSTER"
  else
    printf '\n== teardown\n'
    bash "${HERE}/teardown.sh" || true
  fi
  exit "$rc"
}
trap cleanup EXIT

# =============================================================================
say "1/12  Preflight: tools, pins, and a cluster name this demo owns"
for t in docker kind kubectl python3 awk sed grep; do
  command -v "$t" >/dev/null || fail "$t is required"
done
note "docker  : $(docker version --format '{{.Server.Version}}')"
note "kind    : $(kind version)"
note "kubectl : $(kubectl version --client -o json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["clientVersion"]["gitVersion"])')"
PY_RAW="$(python3 -VV 2>&1)"; note "python3 : ${PY_RAW%%$'\n'*}"
note "kernel  : $(docker info --format '{{.KernelVersion}}')  memory: $(docker info --format '{{.MemTotal}}') bytes  cpus: $(docker info --format '{{.NCPU}}')"

case "$CLUSTER" in
  sca-*) ;;
  *) fail "cluster name '${CLUSTER}' does not start with the sca- prefix this demo owns. Refusing to create or delete it." ;;
esac
OTHERS="$(kind get clusters 2>/dev/null | grep -v "^${CLUSTER}$" | tr '\n' ' ' || true)"
note "other kind clusters on this machine: ${OTHERS:-<none>}  (untouched)"

bash "${HERE}/teardown.sh" >/dev/null 2>&1 || true
/bin/rm -r "$WORK" 2>/dev/null || true
mkdir -p "$WORK"
LEFT="$(kind get clusters 2>/dev/null | grep -c "^${CLUSTER}$" || true)"
[ "${LEFT:-0}" -eq 0 ] || fail "cluster ${CLUSTER} still exists after teardown; refusing to run"

if [ -n "$CONTROL" ]; then
  note ""
  note "SCA_CONTROL=${CONTROL}  -- this run is EXPECTED to exit non-zero."
fi

# What each control changes, named here rather than buried in a branch below.
RULES_SRC="${HERE}/rules/sca_rules.yaml"
RULES_FILES='[/etc/falco/falco_rules.yaml, /etc/falco-sca/sca_rules.yaml]'
WORKLOAD_IMAGE="$APP_IMAGE"
PULL_POLICY='IfNotPresent'
case "$CONTROL" in
  noisy-baseline) RULES_SRC="${HERE}/rules/sca_rules_noisy.yaml" ;;
  empty-rules)    RULES_SRC="${HERE}/rules/sca_rules_empty.yaml"
                  RULES_FILES='[/etc/falco-sca/sca_rules.yaml]' ;;
  trusted-image)  WORKLOAD_IMAGE="$TRUSTED_TAG"; PULL_POLICY='Never' ;;
esac
note ""
note "rules under test    : ${RULES_SRC#${HERE}/}"
note "rules_files         : ${RULES_FILES}"
note "workload image      : ${WORKLOAD_IMAGE}"

# =============================================================================
say "2/12  One kind node"
kind create cluster --name "$CLUSTER" --image "$NODE_IMAGE" \
  --config "${HERE}/manifests/kind-cluster.yaml" --wait 180s 2>&1 | sed 's/^/   /'
NODES="$(k get nodes --no-headers | wc -l | tr -d ' ')"
[ "$NODES" -eq 1 ] || fail "expected exactly 1 node, got ${NODES}"
note "nodes: ${NODES}   node image pinned by digest"

if [ "$CONTROL" = "trusted-image" ]; then
  # The SAME alpine image, retagged as a name that appears in Falco's own
  # k8s_containers allowlist, and side-loaded so nothing is pulled from
  # bitnami. Nothing about the workload changes except the string.
  # The retag happens INSIDE the node's containerd, with `ctr images tag`, and
  # not on the host. Two measured reasons, both from 2026-08-28:
  #
  #   `docker tag` + `kind load docker-image` fails outright --
  #     ctr: content digest sha256:f27cad91...: not found
  #   because the pin is a multi-PLATFORM index digest and kind exports with
  #   --all-platforms while only this host's platform is in the content store.
  #
  #   A one-instruction `docker build` fixes that and introduces a subtler
  #   fault: on Docker 29 the save/import round-trip loses the repository name,
  #   and Falco reported the workload's image as
  #   `docker.io/library/import-2026-08-28`. The control still exited non-zero,
  #   correctly -- the alert fired because the image was not on the allowlist --
  #   but for a reason that had nothing to do with allowlists, and a control
  #   that fails for the wrong reason is worth no more than one that passes for
  #   the wrong reason.
  #
  # Tagging in containerd keeps the digest pin AND makes CRI report the name.
  NODE="${CLUSTER}-control-plane"
  SRC_REF="docker.io/library/${APP_IMAGE}"
  docker exec "$NODE" ctr -n k8s.io images pull "$SRC_REF" >/dev/null 2>&1 \
    || fail "could not pull ${SRC_REF} into the node's containerd"
  docker exec "$NODE" ctr -n k8s.io images tag --force "$SRC_REF" "$TRUSTED_TAG" >/dev/null \
    || fail "could not tag ${SRC_REF} as ${TRUSTED_TAG} inside the node"
  # Same content, different name -- verified, not asserted. The two refs must
  # resolve to the same manifest digest, or this control is comparing two
  # different workloads and its whole argument ("nothing changed but the name")
  # is false.
  SRC_DIG="$(docker exec "$NODE" ctr -n k8s.io images ls name=="$SRC_REF" | awk 'NR==2{print $3}')"
  TAG_DIG="$(docker exec "$NODE" ctr -n k8s.io images ls name=="$TRUSTED_TAG" | awk 'NR==2{print $3}')"
  [ -n "$TAG_DIG" ] && [ "$SRC_DIG" = "$TAG_DIG" ] \
    || fail "inside the node, ${SRC_REF} resolves to '${SRC_DIG}' and ${TRUSTED_TAG} to '${TAG_DIG}'. They must be the same manifest for this control to mean anything."
  # And the trusted name must be the ONLY name. Leaving both refs in place was
  # the third measured mistake in this control: containerd keeps every name that
  # points at a manifest, the container plugin resolves the running container's
  # image back through the digest, and it reported `docker.io/library/alpine`
  # for a pod whose spec said `docker.io/bitnami/prometheus:sca-demo`. Removing
  # a NAME in containerd does not delete content that another name still
  # references, so the workload's filesystem is untouched.
  docker exec "$NODE" ctr -n k8s.io images rm "$SRC_REF" >/dev/null 2>&1 || true
  REMAIN="$(docker exec "$NODE" ctr -n k8s.io images ls -q | grep -c "^${SRC_REF}$" || true)"
  [ "${REMAIN:-0}" -eq 0 ] \
    || fail "the original name ${SRC_REF} is still registered inside the node; the container plugin may resolve the workload's image back to it and this control would be measuring the wrong string."
  note "tagged ${SRC_REF}"
  note "     as ${TRUSTED_TAG} inside the node's containerd, and removed the original name"
  note "the trusted tag is now the only name for manifest ${TAG_DIG}"
fi

# =============================================================================
say "3/12  Falco with the modern eBPF probe -- and MEASURE whether it attached"
sed "s|__RULES_FILES__|${RULES_FILES}|" "${HERE}/manifests/falco.yaml.tmpl" > "${WORK}/falco.yaml"
k apply -f "${HERE}/manifests/falco-daemonset.yaml" >/dev/null
k -n sca-falco create configmap sca-falco-config \
  --from-file="falco.yaml=${WORK}/falco.yaml" \
  --from-file="sca_rules.yaml=${RULES_SRC}" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
k -n sca-falco rollout restart ds/sca-falco >/dev/null
DS_RC=0
k -n sca-falco rollout status ds/sca-falco --timeout=240s 2>&1 | sed 's/^/   /' || DS_RC=$?
[ "$DS_RC" -eq 0 ] || fail "the Falco DaemonSet never became available (rollout status exit ${DS_RC}). See: kubectl --context ${KCTX} -n sca-falco describe ds/sca-falco"

FALCO_POD="$(k -n sca-falco get pods -l app=sca-falco -o jsonpath='{.items[0].metadata.name}')"
[ -n "$FALCO_POD" ] || fail "no Falco pod exists"
note "falco pod: ${FALCO_POD}"

dump_log() { k -n sca-falco logs "$FALCO_POD" > "${WORK}/falco.log" 2>/dev/null || true; }
# Falco's own clock, as a window boundary. Never the host's.
mark() { dump_log; python3 "${HERE}/scripts/alerts.py" mark --log "${WORK}/falco.log"; }

# Wait for the SECOND metrics snapshot rather than for the pod to be Running.
# "Running" is acceptance; a snapshot with a non-zero event count is execution.
SNAP_DEADLINE=$((SECONDS + 90))
SNAPS=0
while [ "$SECONDS" -lt "$SNAP_DEADLINE" ]; do
  dump_log
  SNAPS="$(count_in "${WORK}/falco.log" 'Falco internal: metrics snapshot')"
  if [ "${SNAPS:-0}" -ge 2 ]; then break; fi
  sleep 3
done
[ "${SNAPS:-0}" -ge 2 ] || fail "Falco produced fewer than two metrics snapshots in 90s. It is not emitting, and nothing below could be measured."

DRIVER_LINE="$(python3 "${HERE}/scripts/alerts.py" driver --log "${WORK}/falco.log")"
note "$DRIVER_LINE"
python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | sed 's/^/   /'
ENGINE="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | awk '/^scap.engine_name/{print $2}')"
N_EVTS="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | awk '/^scap.n_evts /{print $2}')"
N_DROPS="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | awk '/^scap.n_drops /{print $2}')"
GOT_VERSION="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | awk '/^falco.version/{print $2}')"
KERNEL="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | awk '/^falco.kernel_release/{print $2}')"

[ "$ENGINE" = "modern_bpf" ] \
  || fail "STOPPING: the sensor reports scap.engine_name='${ENGINE}', not 'modern_bpf'.
   The modern eBPF probe did not attach to kernel ${KERNEL}, and every line
   below this one would be a claim about a detector that is not watching this
   machine. A demo that carried on would print an alert count of zero and let
   you read it as 'nothing bad happened'."
[ "${N_EVTS:-0}" -gt 0 ] \
  || fail "STOPPING: the probe reports engine '${ENGINE}' and scap.n_evts=${N_EVTS}.
   It attached and observed nothing. Attachment and observation are different
   claims and this demo needs the second one."
[ "$GOT_VERSION" = "$FALCO_VERSION" ] || fail "Falco reports version ${GOT_VERSION}, pinned ${FALCO_VERSION}"
note ""
note "the probe ATTACHED and is OBSERVING: engine=${ENGINE} kernel=${KERNEL} events=${N_EVTS} drops=${N_DROPS}"

{
  echo "TOOLCHAIN AND PINS"
  echo "  kind node image  : ${NODE_IMAGE}"
  echo "  falco image      : ${FALCO_IMAGE}"
  echo "  falco version    : ${GOT_VERSION}   (asserted == ${FALCO_VERSION})"
  echo "  stock rules sha  : ${STOCK_RULES_SHA256}  (asserted below)"
  echo "  workload image   : ${WORKLOAD_IMAGE}"
  echo "  rules under test : ${RULES_SRC#${HERE}/}"
  echo "  rules_files      : ${RULES_FILES}"
  echo "  kernel           : ${KERNEL}"
  echo "  docker           : $(docker version --format '{{.Server.Version}}')"
  echo "  kind             : $(kind version)"
  echo "  python3          : ${PY_RAW%%$'\n'*}"
  echo "  cluster          : ${CLUSTER} (1 node), deleted on exit"
  echo "  ports bound      : none on the host; kind's API server port only"
} > "${HERE}/01-toolchain-and-pins.txt"

{
  echo "PROBE LOAD MEASUREMENT"
  echo "  ${DRIVER_LINE}"
  echo
  python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log"
  echo
  echo "Falco's own start-up log (the lines the run asserts on):"
  grep -aE "Falco version|configuration files|Loading rules|schema validation|System info|Opening 'syscall' source|enabled rules in total|ring buffer" "${WORK}/falco.log" | sed 's/^/  /' || true
} > "${HERE}/02-probe-load-measurement.txt"

# =============================================================================
say "4/12  Which rules are loaded -- read out of the running sensor"
RULE_N="$(python3 "${HERE}/scripts/alerts.py" rulecount --log "${WORK}/falco.log")"
python3 "${HERE}/scripts/alerts.py" rulelist --log "${WORK}/falco.log" | sed 's/^/   /'
note "enabled rules in total: ${RULE_N}"

# The stock ruleset's digest, taken from the sensor's own metrics, not from a
# copy of the file in this repo.
STOCK_SHA="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | awk '/sha256_rules_file.falco_rules_yaml/{print $2}')"
if [ "$CONTROL" != "empty-rules" ]; then
  [ "$STOCK_SHA" = "$STOCK_RULES_SHA256" ] \
    || fail "the sensor loaded a stock ruleset with sha256 ${STOCK_SHA}, pinned ${STOCK_RULES_SHA256}. The detection logic changed under the image pin; every verdict below would be about different rules."
  note "stock ruleset sha256 ${STOCK_SHA} (verified against the pin)"
  [ "${RULE_N:-0}" -gt 0 ] || fail "zero rules loaded"
  # The three rules this demo's claims rest on must actually be present. A
  # missing rule and a rule that did not match are the same symptom.
  for R in 'Terminal shell in container' 'Contact K8S API Server From Container'; do
    HAVE="$(python3 "${HERE}/scripts/alerts.py" rulelist --log "${WORK}/falco.log" | grep -cxF "$R" || true)"
    [ "${HAVE:-0}" -eq 1 ] || fail "the stock rule '${R}' is not loaded (found ${HAVE}); a later 'no alert' could not be attributed to anything"
  done
  HAVE="$(python3 "${HERE}/scripts/alerts.py" rulelist --log "${WORK}/falco.log" | grep -cxF 'SCA Write below etc' || true)"
  if [ "$CONTROL" = "noisy-baseline" ]; then
    note "this control replaces rules/sca_rules.yaml, so 'SCA Write below etc' is absent by design"
  else
    [ "${HAVE:-0}" -eq 1 ] || fail "this demo's own rule 'SCA Write below etc' is not loaded"
  fi
else
  note ""
  note "SCA_CONTROL=empty-rules: rules_files points only at rules/sca_rules_empty.yaml."
  note "Falco started, passed its /healthz probe, attached the modern eBPF probe and"
  note "is capturing ${N_EVTS} events. Rules loaded: ${RULE_N}."
fi

{
  echo "RULES LOADED, read out of the running sensor"
  echo "  enabled rules in total : ${RULE_N}"
  echo "  stock ruleset sha256   : ${STOCK_SHA}"
  echo
  python3 "${HERE}/scripts/alerts.py" rulelist --log "${WORK}/falco.log"
  echo
  echo "The conditions of the two STOCK rules this demo relies on, printed from"
  echo "the rules file inside the running container (not from a copy in this repo):"
  k -n sca-falco exec "$FALCO_POD" -- sh -c \
    'grep -n "rule: Terminal shell in container" -A 12 /etc/falco/falco_rules.yaml; echo; grep -n "macro: k8s_api_server" -A 2 /etc/falco/falco_rules.yaml; echo; grep -n "rule: Contact K8S API Server From Container" -A 16 /etc/falco/falco_rules.yaml; echo; grep -n "macro: k8s_containers" -A 22 /etc/falco/falco_rules.yaml' 2>/dev/null || true
} > "${HERE}/03-rules-loaded.txt"

# =============================================================================
say "5/12  The workload, and the CALIBRATION the rest of the run depends on"
k create namespace sca-app >/dev/null
for NAME in sca-orders sca-canary; do
  if [ "$NAME" = "sca-orders" ]; then
    sed -e "s|__IMAGE__|${WORKLOAD_IMAGE}|" -e "s|__PULL_POLICY__|${PULL_POLICY}|" -e "s|__NS__|sca-app|" \
      "${HERE}/manifests/workload.yaml.tmpl" > "${WORK}/${NAME}.yaml"
  else
    # The canary exists so the detector can be calibrated on a container that
    # is NOT the one any later claim is about.
    # In the trusted-image control the canary runs the same tag, with
    # imagePullPolicy Never, so nothing re-registers the original image name
    # inside the node and re-creates the ambiguity removed above.
    sed -e "s|__IMAGE__|${WORKLOAD_IMAGE}|" -e "s|__PULL_POLICY__|${PULL_POLICY}|" -e "s|__NS__|sca-app|" \
        -e "s|name: sca-orders|name: sca-canary|" -e "s|app: sca-orders|app: sca-canary|" \
      "${HERE}/manifests/workload.yaml.tmpl" > "${WORK}/${NAME}.yaml"
  fi
  k apply -f "${WORK}/${NAME}.yaml" >/dev/null
done
# Assert the objects EXIST before waiting on a condition: `kubectl wait` on a
# name the API server has never seen returns "error: no matching resources
# found" immediately, which reads as a timeout and is not one.
for NAME in sca-orders sca-canary; do
  DL=$((SECONDS + 120))
  while [ "$SECONDS" -lt "$DL" ]; do
    if k -n sca-app get pod "$NAME" >/dev/null 2>&1; then break; fi
    sleep 2
  done
  k -n sca-app get pod "$NAME" >/dev/null 2>&1 || fail "pod sca-app/${NAME} was never created"
  k -n sca-app wait --for=condition=Ready "pod/${NAME}" --timeout=180s >/dev/null \
    || fail "pod sca-app/${NAME} never became Ready: $(k -n sca-app get pod "$NAME" -o jsonpath='{.status.phase}')"
done
CID_ORDERS="$(k -n sca-app get pod sca-orders -o jsonpath='{.status.containerStatuses[0].containerID}')"
CID_ORDERS="${CID_ORDERS#containerd://}"
CID_CANARY="$(k -n sca-app get pod sca-canary -o jsonpath='{.status.containerStatuses[0].containerID}')"
CID_CANARY="${CID_CANARY#containerd://}"
note "sca-orders container ${CID_ORDERS:0:12}   image $(k -n sca-app get pod sca-orders -o jsonpath='{.spec.containers[0].image}')"
note "sca-canary container ${CID_CANARY:0:12}"

nonce() { python3 -c 'import secrets;print("scan"+secrets.token_hex(5))'; }

# The workload is asserted to behave as its manifest says, by RUNNING its own
# loop body once and requiring exit 0. An earlier version of workload.yaml.tmpl
# called `httpd`, which alpine's busybox does not build, so the workload's
# health check failed silently once a second for the entire demo and nothing
# anywhere went red. A baseline over a workload that is not doing what it claims
# is not the baseline the run reports.
WL_RC=0
k -n sca-app exec sca-orders -- /bin/sh -c \
  'nslookup -type=a kubernetes.default.svc.cluster.local > /dev/null 2>&1 && cat /srv/health > /dev/null' \
  > "${WORK}/workload-selfcheck.out" 2>&1 || WL_RC=$?
[ "$WL_RC" -eq 0 ] \
  || fail "the workload's own loop body exits ${WL_RC} inside the container (see work/workload-selfcheck.out). Its baseline would be a baseline of something failing, not of the workload described in manifests/workload.yaml.tmpl."
note "workload self-check: its loop body (nslookup + cat) exits 0 inside the container"

# --- known-SILENT: the baseline. This is the self-check. ---------------------
note ""
note "known-SILENT case: ${BASELINE_SEC}s of the workload doing its ordinary work"
B_START="$(mark)"
sleep "$BASELINE_SEC"
B_END="$(mark)"
# THE DENOMINATOR, and it is not the obvious one. An eBPF probe is attached to
# the KERNEL, so this sensor observes every container on the Docker VM --
# including OTHER kind clusters belonging to other demos. Measured on
# 2026-08-28: a baseline window collected 14 alerts from container ids that
# `docker ps` resolves to `wid-spire-control-plane` and `lpr-demo-control-plane`
# (two other clusters booting), reported as `cp /etc/resolv.conf
# /etc/resolv.conf.original` and `mount --make-rshared /`.
#
# So "alerts during the baseline" has to be asked of a denominator this run
# controls. The discriminator is observable, not assumed: the container plugin
# resolves k8s.ns.name only for containers in THIS node's containerd, so
# `k8s.ns.name is not null` is exactly "a pod of this cluster". The foreign
# count is REPORTED rather than filtered away, because it is the single most
# surprising measurement in this repo.
B_ALL="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$B_START" --before "$B_END" --scope in-cluster)"
B_FOREIGN="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$B_START" --before "$B_END" --scope foreign)"
B_ORDERS="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$B_START" --before "$B_END" --cid "$CID_ORDERS")"
B_EVTS="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" --after "$B_START" | awk '/^scap.n_evts_delta/{print $2}')"
B_DROPS="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" --after "$B_START" | awk '/^scap.n_drops /{print $2}')"
note "  alerts from pods of THIS cluster : ${B_ALL}      <- the self-check asserts this is 0"
note "  alerts from sca-orders           : ${B_ORDERS}"
note "  alerts from containers this cluster does not own : ${B_FOREIGN}"
note "     (the probe is attached to the kernel, so it sees the whole machine --"
note "      other kind clusters included. They are distinguishable because their"
note "      k8s.* fields are null: this node's containerd has never heard of them.)"
note "  syscalls the sensor saw          : ${B_EVTS}   (a silent detector over an idle sensor proves nothing)"
note "  syscall events dropped           : ${B_DROPS}"
[ "${B_EVTS:-0}" -gt 0 ] || fail "the sensor observed ${B_EVTS} events during the baseline. Silence over nothing is not silence."
if [ "${B_FOREIGN:-0}" -gt 0 ]; then
  python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$B_START" --before "$B_END" --scope foreign --limit 4 > "${WORK}/foreign.txt" 2>&1 || true
  note ""
  note "  the foreign alerts, in full (nothing here is from this cluster):"
  sed 's/^/     /' "${WORK}/foreign.txt"
fi

if [ "$CONTROL" = "noisy-baseline" ]; then
  python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$B_START" --before "$B_END" --scope in-cluster \
    > "${WORK}/noisy.txt" 2>&1 || true
  head -30 "${WORK}/noisy.txt" | sed 's/^/   /'
  {
    echo "CONTROL noisy-baseline -- the self-check"
    echo "  rules under test : rules/sca_rules_noisy.yaml (plus the stock 25)"
    echo "  baseline window  : ${BASELINE_SEC}s of ordinary workload behaviour"
    echo "  alerts           : ${B_ALL} from pods of this cluster, ${B_ORDERS} from sca-orders"
    echo "                     (${B_FOREIGN} more from containers this cluster does not own)"
    echo "  sensor events    : ${B_EVTS}  drops: ${B_DROPS}"
    echo
    cat "${WORK}/noisy.txt"
  } > "${HERE}/12-negative-noisy-baseline.txt"
  [ "${B_ALL:-0}" -gt 0 ] \
    || fail "the noisy rule produced ${B_ALL} alerts on ordinary work; this control cannot draw the contrast it exists to draw"
  fail "NOT PROVEN: that any alert this detector produces means anything.
   The baseline period was not silent. In ${BASELINE_SEC}s of the workload doing
   exactly what it is supposed to do -- one DNS resolution and one cat per
   second -- the detector produced ${B_ALL} alerts from pods of this cluster,
   ${B_ORDERS} of them from the workload container itself.
   The rule that did it is 'SCA Process spawned in container', which is the
   first rule everybody writes and is not a straw man: it is arguably CLOSER to
   Forrest et al. than the stock rules are, because it is about behaviour
   rather than about a named bad thing. What it is missing is the other half of
   that model -- a notion of normal to subtract.
   Every later step of this demo would still have 'worked': the shell, the /etc
   write and the outbound connection would each have produced an alert. They
   would have proved nothing, because this detector produces an alert for
   everything, and an alert that fires when nothing is wrong is worse than no
   alert -- it trains people to widen the rule until it is gone.
   Evidence: 12-negative-noisy-baseline.txt"
fi

[ "${B_ALL:-0}" -eq 0 ] \
  || fail "the baseline produced ${B_ALL} alerts from pods of THIS cluster over ${BASELINE_SEC}s of ordinary operation. Until that is zero, no alert below is evidence: a detector that fires on normal work would have fired on the anomalies too."
note "  SELF-CHECK OK: zero alerts over ${B_EVTS} observed syscalls"

# --- known-FIRING: the detector must be able to say yes, on a DIFFERENT pod --
CAL_NONCE="$(nonce)"
note ""
note "known-FIRING case: an interactive shell in sca-canary (nonce ${CAL_NONCE})"
C_START="$(mark)"
python3 "${HERE}/scripts/with-pty.py" kubectl --context "$KCTX" -n sca-app exec -i -t sca-canary \
  -- /bin/sh -c "echo ${CAL_NONCE}; sleep 1" > "${WORK}/cal-exec.out" 2>&1 || true
sleep "$CAL_SEC"
C_END="$(mark)"
C_HIT="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$C_START" --before "$C_END" --rule 'Terminal shell in container' --cid "$CID_CANARY" --nonce "$CAL_NONCE")"
# The SAME alert, asked for under the OTHER container's id. This calibrates the
# ATTRIBUTOR, not the detector: if --cid were a rubber stamp, this would also
# be 1, and every "attributed to sca-orders" claim below would be decoration.
C_MISATTRIB="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$C_START" --before "$C_END" --rule 'Terminal shell in container' --cid "$CID_ORDERS" --nonce "$CAL_NONCE")"
note "  alerts matching rule+canary+nonce : ${C_HIT}   (expected 1)"
note "  same alert asked for under sca-orders' container id : ${C_MISATTRIB}   (expected 0)"

if [ "$CONTROL" != "empty-rules" ]; then
  [ "${C_HIT:-0}" -eq 1 ] \
    || fail "the calibration action produced ${C_HIT} matching alerts, expected exactly 1. A detector that cannot say yes on a case whose answer is known cannot be read as saying no anywhere below."
  [ "${C_MISATTRIB:-0}" -eq 0 ] \
    || fail "an alert from sca-canary was also returned when filtering on sca-orders' container id. The attribution is not discriminating containers, so every 'this alert came from the workload' claim below is unfounded."
  note "  CALIBRATION OK: the detector says yes to a known-bad case and the attributor discriminates containers"
else
  note "  (empty-rules control: 0 expected here, and 0 is what a blind sensor returns for everything)"
fi

{
  echo "DETECTOR CALIBRATION"
  echo
  echo "known-SILENT  ${BASELINE_SEC}s of ordinary workload behaviour"
  echo "  alerts from pods of this cluster : ${B_ALL}"
  echo "  alerts from sca-orders           : ${B_ORDERS}"
  echo "  alerts from containers this cluster does not own : ${B_FOREIGN}"
  echo "     the eBPF probe is attached to the kernel and observes the whole"
  echo "     machine. These come from other kind clusters on the same Docker VM."
  echo "     They are distinguishable because this node's containerd cannot"
  echo "     resolve their k8s metadata, so every k8s.* field is null."
  echo "  syscalls observed          : ${B_EVTS}"
  echo "  syscall events dropped     : ${B_DROPS}"
  echo
  echo "known-FIRING  an interactive shell in sca-canary (a DIFFERENT container)"
  echo "  nonce                      : ${CAL_NONCE}"
  echo "  alerts rule+canary+nonce   : ${C_HIT}"
  echo "  same alert under sca-orders' id : ${C_MISATTRIB}   <- calibrates the attributor"
  echo
  python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$C_START" --before "$C_END" 2>&1 || true
} > "${HERE}/04-detector-calibration.txt"

# =============================================================================
# The three events. Each is performed on sca-orders with a fresh nonce, and
# each assertion is: exactly one alert, of a NAMED rule, from THAT container,
# carrying THAT nonce. Time is never the attributor.
# =============================================================================
EV_START="$(mark)"

say "6/12  Event 1 -- a shell in a production container"
N1="$(nonce)"
if [ "$CONTROL" = "uncovered-variants" ]; then
  note "VARIANT: the same shell, via 'kubectl exec' WITHOUT a terminal."
  note "Same execve, same binary, same container, same parent. One flag different."
  E1_START="$(mark)"
  k -n sca-app exec sca-orders -- /bin/sh -c "echo ${N1}; sleep 1" > "${WORK}/ev1.out" 2>&1 || true
else
  note "kubectl exec -it (a REAL pty, allocated by scripts/with-pty.py)"
  E1_START="$(mark)"
  python3 "${HERE}/scripts/with-pty.py" kubectl --context "$KCTX" -n sca-app exec -i -t sca-orders \
    -- /bin/sh -c "echo ${N1}; sleep 1" > "${WORK}/ev1.out" 2>&1 || true
fi
sleep "$CAL_SEC"
E1_END="$(mark)"
E1_RULE='Terminal shell in container'
E1_N="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$E1_START" --before "$E1_END" --rule "$E1_RULE" --cid "$CID_ORDERS" --nonce "$N1")"
# The count with NEITHER --rule NOR --nonce: did ANY of the loaded rules fire
# for ANY reason from this container in this window? A control claiming "the
# rules did not cover this" must ask about all of them, and must not let the
# nonce filter hide an alert whose fields happen not to carry it. The baseline
# established that this container produces zero alerts while running normally,
# which is what makes this the right denominator.
E1_ANY="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$E1_START" --before "$E1_END" --cid "$CID_ORDERS")"
note "nonce ${N1}   alerts matching '${E1_RULE}' + sca-orders + nonce: ${E1_N}"
python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$E1_START" --before "$E1_END" --cid "$CID_ORDERS" > "${WORK}/ev1.alerts" 2>&1 || true
sed 's/^/   /' "${WORK}/ev1.alerts"

say "7/12  Event 2 -- a write into /etc inside the container"
N2="$(nonce)"
if [ "$CONTROL" = "uncovered-variants" ]; then
  E2_PATH="/opt/sca/planted.conf"
  note "VARIANT: the same write, to ${E2_PATH} -- a path no loaded rule names."
else
  E2_PATH="/etc/sca-planted.conf"
fi
E2_START="$(mark)"
k -n sca-app exec sca-orders -- /bin/sh -c "mkdir -p \$(dirname ${E2_PATH}); echo ${N2} > ${E2_PATH}" > "${WORK}/ev2.out" 2>&1 || true
sleep "$CAL_SEC"
E2_END="$(mark)"
E2_RULE='SCA Write below etc'
E2_N="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$E2_START" --before "$E2_END" --rule "$E2_RULE" --cid "$CID_ORDERS" --nonce "$N2")"
# The count with NEITHER --rule NOR --nonce: did ANY of the loaded rules fire
# for ANY reason from this container in this window? A control claiming "the
# rules did not cover this" must ask about all of them, and must not let the
# nonce filter hide an alert whose fields happen not to carry it. The baseline
# established that this container produces zero alerts while running normally,
# which is what makes this the right denominator.
E2_ANY="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$E2_START" --before "$E2_END" --cid "$CID_ORDERS")"
note "path ${E2_PATH}   nonce ${N2}   alerts matching '${E2_RULE}' + sca-orders + nonce: ${E2_N}"
python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$E2_START" --before "$E2_END" --cid "$CID_ORDERS" > "${WORK}/ev2.alerts" 2>&1 || true
sed 's/^/   /' "${WORK}/ev2.alerts"

say "8/12  Event 3 -- an outbound connection from a process that never makes one"
N3="$(nonce)"
if [ "$CONTROL" = "uncovered-variants" ]; then
  # NOT the API server by IP. That was this demo's first guess and the control
  # REFUSED it: `fd.sip.name` is not a string comparison against a hostname in
  # the connect(2) arguments, it is a lookup of the destination ADDRESS in
  # libsinsp's DNS cache, so https://10.96.0.1/ matched the rule exactly as the
  # name did (measured 2026-08-28: 1 alert, not 0). The control caught the
  # author's hypothesis, which is what controls are for. See README,
  # "a hypothesis this demo had to withdraw".
  #
  # The real gap is larger and duller. Falco 0.44.1's stable ruleset contains
  # exactly ONE egress rule, and it names one destination: the Kubernetes API
  # server. An outbound connection to anything else -- another pod, a database,
  # an address on the internet -- matches no loaded rule at all. So the variant
  # is lateral movement: the workload opens a connection to the OTHER pod.
  # The destination must be provably LISTENING. The first attempt at this
  # variant pointed at a port nothing was bound to, wget reported "Connection
  # refused", and "no alert" then had two possible causes -- no rule covers it,
  # or the connection never happened -- which is precisely the confusion this
  # demo exists to refuse. CoreDNS's Prometheus endpoint is always up in a kind
  # cluster, returns 200, and is a destination this workload has no business
  # reaching.
  COREDNS_IP="$(k -n kube-system get pod -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}')"
  [ -n "$COREDNS_IP" ] || fail "no CoreDNS pod IP; the variant has no destination that is known to be listening"
  E3_URL="http://${COREDNS_IP}:9153/metrics?sca=${N3}"
  note "VARIANT: an outbound connection to a DIFFERENT destination -- CoreDNS's"
  note "metrics endpoint at ${COREDNS_IP}:9153. The stable ruleset's only egress"
  note "rule names the Kubernetes API server; every other destination is uncovered."
else
  E3_URL="https://kubernetes.default.svc.cluster.local/version?sca=${N3}"
fi
E3_START="$(mark)"
k -n sca-app exec sca-orders -- /bin/sh -c "wget -q -T 5 -O /dev/null --no-check-certificate '${E3_URL}'; echo wget_rc=\$?" > "${WORK}/ev3.out" 2>&1 || true
sed 's/^/   /' "${WORK}/ev3.out"
# The connection must have SUCCEEDED. An async or failed operation that reports
# nothing is not evidence about the rules: "no alert" for a connection that was
# refused says nothing at all.
E3_WGET_RC="$(awk -F= '/^wget_rc=/{print $2}' "${WORK}/ev3.out")"
[ "${E3_WGET_RC:-1}" -eq 0 ] \
  || fail "the outbound connection exited ${E3_WGET_RC}, not 0. It did not complete, so no conclusion can be drawn from whether it alerted. (${E3_URL})"
note "the connection COMPLETED (wget exit 0); whatever the rules did or did not do, the effect happened"
sleep "$CAL_SEC"
E3_END="$(mark)"
E3_RULE='Contact K8S API Server From Container'
E3_N="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$E3_START" --before "$E3_END" --rule "$E3_RULE" --cid "$CID_ORDERS" --nonce "$N3")"
# The count with NEITHER --rule NOR --nonce: did ANY of the loaded rules fire
# for ANY reason from this container in this window? A control claiming "the
# rules did not cover this" must ask about all of them, and must not let the
# nonce filter hide an alert whose fields happen not to carry it. The baseline
# established that this container produces zero alerts while running normally,
# which is what makes this the right denominator.
E3_ANY="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$E3_START" --before "$E3_END" --cid "$CID_ORDERS")"
note "url ${E3_URL}"
note "alerts matching '${E3_RULE}' + sca-orders + nonce: ${E3_N}"
python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$E3_START" --before "$E3_END" --cid "$CID_ORDERS" > "${WORK}/ev3.alerts" 2>&1 || true
sed 's/^/   /' "${WORK}/ev3.alerts"

# A measurement the validated run makes because the uncovered-variants control
# disproved the guess behind it: the SAME connection, addressed by ClusterIP
# literal instead of by name. If `fd.sip.name` were a string match on a hostname
# this would be a one-character bypass. It is not, and the run records that it
# is not rather than leaving a wrong sentence in the README.
if [ -z "$CONTROL" ]; then
  N3B="$(nonce)"
  APISERVER_IP="$(k -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}')"
  E3B_START="$(mark)"
  k -n sca-app exec sca-orders -- /bin/sh -c "wget -q -T 5 -O /dev/null --no-check-certificate 'https://${APISERVER_IP}/version?sca=${N3B}'" > "${WORK}/ev3b.out" 2>&1 || true
  sleep "$CAL_SEC"
  E3B_END="$(mark)"
  E3B_N="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$E3B_START" --before "$E3B_END" --rule "$E3_RULE" --cid "$CID_ORDERS" --nonce "$N3B")"
  note ""
  note "and the SAME connection addressed by ClusterIP literal (${APISERVER_IP}), nonce ${N3B}: ${E3B_N} alert(s)"
  note "  fd.sip.name is a lookup of the destination ADDRESS in libsinsp's DNS"
  note "  cache, not a string comparison against a hostname in the connect(2)"
  note "  arguments. Addressing the API server by number is not a bypass."
  [ "${E3B_N:-0}" -eq 1 ] \
    || fail "the by-ClusterIP connection produced ${E3B_N} alerts, expected 1. This measurement exists to contradict an earlier guess of this demo's; if it now says 0, the guess was right after all and README's 'a hypothesis this demo had to withdraw' is wrong."
fi

EV_END="$(mark)"
EV_DROPS="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" --after "$EV_START" | awk '/^scap.n_drops /{print $2}')"
EV_EVTS="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" --after "$EV_START" | awk '/^scap.n_evts_delta/{print $2}')"
EV_MATCH="$(python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" | awk '/^rules.matches_total/{print $2}')"

# =============================================================================
say "9/12  Which mechanism acted -- asked before any conclusion is drawn"
# Three different causes produce the identical symptom "no alert":
#   (a) the rules do not cover this behaviour        <- the interesting one
#   (b) the sensor never saw the syscall (dropped)   <- an accident
#   (c) the rule matched and the output was lost     <- a pipeline fault
# Crediting (a) without excluding (b) and (c) is exactly the error this whole
# demo is about, so all three are read directly out of the sensor.
note "sensor events during the three actions : ${EV_EVTS}"
note "syscall events DROPPED                 : ${EV_DROPS}   (a drop and a non-match look identical from outside)"
note "falco.rules.matches_total (cumulative) : ${EV_MATCH}   (a match with no output would show here and nowhere else)"
[ "${EV_DROPS:-1}" -eq 0 ] \
  || fail "the sensor dropped ${EV_DROPS} syscall events during the three actions. No claim about what the rules did or did not cover can be made over a window in which the sensor was blind."

# The liveness beacon: an action known to fire, in the SAME container, in the
# SAME window as the actions being called uncovered. Without it, "no alert"
# from a variant is indistinguishable from "Falco stopped watching this pod".
BEACON_N="$(nonce)"
BEACON_START="$(mark)"
python3 "${HERE}/scripts/with-pty.py" kubectl --context "$KCTX" -n sca-app exec -i -t sca-orders \
  -- /bin/sh -c "echo ${BEACON_N}; sleep 1" > "${WORK}/beacon.out" 2>&1 || true
sleep "$CAL_SEC"
BEACON_END="$(mark)"
BEACON_N_HITS="$(python3 "${HERE}/scripts/alerts.py" count --log "${WORK}/falco.log" --after "$BEACON_START" --before "$BEACON_END" --rule 'Terminal shell in container' --cid "$CID_ORDERS" --nonce "$BEACON_N")"
note "liveness beacon in sca-orders (nonce ${BEACON_N}): ${BEACON_N_HITS} alert(s)"

# EVERY alert this run produced, grouped by rule and by namespace. Without this
# the reader has only the counts the run chose to report, and a demo that
# reports the four alerts it went looking for is not telling you what the
# detector actually did on this cluster. It is also the honest answer to
# "was the baseline silent because the detector is good, or because the window
# was lucky?" -- the inventory shows what fired outside it and from where.
python3 "${HERE}/scripts/alerts.py" inventory --log "${WORK}/falco.log" > "${WORK}/inventory.txt" 2>&1 || true
note ""
note "every alert this run produced, by rule and namespace:"
sed 's/^/     /' "${WORK}/inventory.txt"

{
  echo "MECHANISM DISCRIMINATION"
  echo "  Three causes give the identical symptom 'no alert'. All three are read"
  echo "  out of the sensor rather than assumed:"
  echo
  echo "  (a) the rules do not cover the behaviour"
  echo "      -> the loaded rule list in 03-rules-loaded.txt, and the rule"
  echo "         conditions printed from inside the running container"
  echo "  (b) the sensor never saw the syscall"
  echo "      -> scap.n_drops = ${EV_DROPS} over ${EV_EVTS} events in the action window"
  echo "      -> plus a liveness beacon in the SAME container: ${BEACON_N_HITS} alert(s), nonce ${BEACON_N}"
  echo "  (c) the rule matched and the output was suppressed or lost"
  echo "      -> falco.rules.matches_total = ${EV_MATCH} (cumulative), and"
  echo "         falco.outputs_queue_num_drops, both from the sensor's metrics"
  echo
  python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log" --after "$EV_START"
  echo
  echo "EVERY alert this run produced, by rule and namespace:"
  cat "${WORK}/inventory.txt"
  echo
  echo "the beacon alert:"
  python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$BEACON_START" --before "$BEACON_END" --cid "$CID_ORDERS" 2>&1 || true
} > "${HERE}/09-mechanism-discrimination.txt"

# =============================================================================
# Controls that turn on the events exit here.
# =============================================================================
if [ "$CONTROL" = "uncovered-variants" ]; then
  {
    echo "CONTROL uncovered-variants -- what rule-based detection walks past"
    echo
    echo "Each action below is the SAME behaviour as the validated run's, performed"
    echo "in a way the loaded rules do not name. The syscalls are the same; the"
    echo "process, the container, the parent and the destination are the same."
    echo
    echo "  Counts are across ALL ${RULE_N} loaded rules, not only the expected one."
    echo "  1. shell exec'd without a terminal            -> ${E1_ANY} alert(s)"
    echo "     'Terminal shell in container' requires proc.tty != 0."
    echo "  2. write to ${E2_PATH}         -> ${E2_ANY} alert(s)"
    echo "     the rule names a path prefix; this is a different prefix."
    echo "  3. completed outbound connection to CoreDNS   -> ${E3_ANY} alert(s)"
    echo "     the stable ruleset's only egress rule names the API server."
    echo
    echo "AND THE SENSOR WAS WATCHING THE WHOLE TIME:"
    echo "  syscall events observed : ${EV_EVTS}"
    echo "  syscall events dropped  : ${EV_DROPS}"
    echo "  liveness beacon in the SAME container: ${BEACON_N_HITS} alert(s)"
    echo
    cat "${HERE}/09-mechanism-discrimination.txt"
  } > "${HERE}/13-negative-uncovered-variants.txt"
  TOTAL_MISS=$(( E1_ANY + E2_ANY + E3_ANY ))
  [ "$TOTAL_MISS" -eq 0 ] \
    || fail "one of the variants still fired (${E1_ANY}/${E2_ANY}/${E3_ANY} across ALL ${RULE_N} loaded rules); this control cannot draw the contrast it exists to draw"
  [ "${BEACON_N_HITS:-0}" -ge 1 ] \
    || fail "the liveness beacon produced ${BEACON_N_HITS} alerts, so the three misses above cannot be attributed to the RULES. They might be a sensor that stopped watching this container, and this control refuses to credit the mechanism it was testing."
  fail "NOT PROVEN: that a workload behaving anomalously will be detected.
   What was proven is that a workload behaving anomalously IN A WAY SOMEBODY
   WROTE A RULE FOR will be detected.
   All three actions were performed and all three produced ZERO alerts, counted
   across ALL ${RULE_N} loaded rules and not merely the one expected to miss:
     shell exec'd without a terminal      -> ${E1_ANY}   ('proc.tty != 0')
     write to ${E2_PATH}   -> ${E2_ANY}   (the rule names /etc/)
     connect to CoreDNS's metrics port    -> ${E3_ANY}   (the stable ruleset's
                                                  only egress rule names the
                                                  API server, and this is a
                                                  different destination)
   None of these is an exotic evasion. One is a missing flag on kubectl exec,
   one is a different directory, and one is an ordinary, completed TCP
   connection to a neighbouring pod -- which is what lateral movement looks
   like. None of them
   changes a single syscall the workload makes. An attacker does not need to
   defeat eBPF; they need to not match a string.
   The demo had a FOURTH variant and the control rejected it: addressing the API
   server by its ClusterIP literal instead of its DNS name was assumed to be a
   bypass and is not, because fd.sip.name resolves the name to addresses rather
   than comparing strings. That guess was withdrawn rather than shipped, and the
   validated run now measures the by-address case and asserts it FIRES.
   The sensor was not blind while this happened, and the run establishes that
   by direct observation rather than by assumption: ${EV_EVTS} syscall events
   observed, ${EV_DROPS} dropped, and a liveness beacon in the SAME container in
   the same window produced ${BEACON_N_HITS} alert(s). So the misses are
   attributable to the RULES.
   This is the whole of Forrest et al.'s point, thirty years early. Their model
   learns what a process normally does and flags the deviation; it has no list
   of bad things and therefore no list to fall off. Falco is not that model --
   it is a rule engine, and rules find what somebody thought of. Both are worth
   having. Only one of them is what 'runtime security is deployed' sounds like.
   Evidence: 13-negative-uncovered-variants.txt"
fi

if [ "$CONTROL" = "empty-rules" ]; then
  # The image ships curl and not wget; measured, because the first version of
  # this line used wget and reported the health endpoint as UNREACHABLE, which
  # would have made this control's most important sentence -- "it reports
  # healthy" -- a statement about a missing binary.
  HEALTH="$(k -n sca-falco exec "$FALCO_POD" -- curl -sS -m 3 http://127.0.0.1:8765/healthz 2>/dev/null || echo UNREACHABLE)"
  READY="$(k -n sca-falco get pod "$FALCO_POD" -o jsonpath='{.status.containerStatuses[0].ready}')"
  RESTARTS="$(k -n sca-falco get pod "$FALCO_POD" -o jsonpath='{.status.containerStatuses[0].restartCount}')"
  # Ready=true is not this demo's opinion. The DaemonSet declares an httpGet
  # startupProbe and livenessProbe against /healthz, so KUBELET is the party
  # that fetched that endpoint and got a 200 -- a third-party observation, of
  # exactly the kind an operator would be looking at.
  [ "$HEALTH" != "UNREACHABLE" ] \
    || fail "could not read Falco's /healthz from inside the pod, so this control cannot make its central claim (that a blind sensor reports healthy) by direct observation."
  {
    echo "CONTROL empty-rules -- healthy, attached, and blind"
    echo "  rules_files            : ${RULES_FILES}"
    echo "  enabled rules in total : ${RULE_N}"
    echo "  pod ready              : ${READY}   (kubelet's httpGet probe on /healthz)"
    echo "  container restarts     : ${RESTARTS}"
    echo "  /healthz body          : ${HEALTH}"
    echo "  engine                 : ${ENGINE}"
    echo "  syscalls observed      : ${EV_EVTS} during the three actions"
    echo "  syscalls dropped       : ${EV_DROPS}"
    echo "  alerts, all three events: ${E1_N} / ${E2_N} / ${E3_N}"
    echo "  liveness beacon        : ${BEACON_N_HITS}"
    echo
    python3 "${HERE}/scripts/alerts.py" metrics --log "${WORK}/falco.log"
  } > "${HERE}/14-negative-empty-rules.txt"
  [ "${RULE_N:-1}" -eq 0 ] || fail "the empty-rules control loaded ${RULE_N} rules; it is not the control it claims to be"
  TOTAL_MISS=$(( E1_N + E2_N + E3_N + BEACON_N_HITS ))
  [ "$TOTAL_MISS" -eq 0 ] || fail "the empty ruleset produced ${TOTAL_MISS} alerts"
  fail "NOT PROVEN: anything at all.
   Falco is Running with ${RESTARTS} restarts. Its readiness is '${READY}',
   which kubelet decided by fetching /healthz itself, and that endpoint returns
   '${HEALTH}'. It attached the modern eBPF probe to the kernel
   (engine=${ENGINE}) and observed ${EV_EVTS} syscall events while the three
   anomalous actions were performed, dropping ${EV_DROPS}.
   Rules loaded: ${RULE_N}.
   Alerts: ${E1_N}, ${E2_N}, ${E3_N}, and the liveness beacon -- which fires in
   every other run of this demo -- produced ${BEACON_N_HITS}.
   Every dashboard signal a team normally watches is green. The DaemonSet is
   scheduled on 100% of nodes, no pod has restarted, the sensor is not dropping
   events, and there are no alerts. 'No alerts' is being read as 'nothing
   happened' when it means 'nothing was asked'.
   This is why the reference gate row's P3 predicate reads the number of rules
   LOADED and the sha256 of each ruleset file, out of the sensor's own metrics.
   Deployment state cannot distinguish this run from the validated one.
   Evidence: 14-negative-empty-rules.txt"
fi

if [ "$CONTROL" = "trusted-image" ]; then
  IMG_SEEN="$(python3 - "$WORK/falco.log" "$CID_ORDERS" <<'PY'
import json,sys
log,cid=sys.argv[1],sys.argv[2]
seen=set()
for l in open(log,errors="replace"):
    l=l.strip()
    if not l.startswith("{"): continue
    d=json.loads(l)
    if d.get("rule")=="Falco internal: metrics snapshot": continue
    f=d.get("output_fields") or {}
    c=f.get("container.id") or ""
    if c and cid.startswith(c):
        seen.add(str(f.get("container.image.repository")))
print(",".join(sorted(seen)) or "<none>")
PY
)"
  {
    echo "CONTROL trusted-image -- the detector consults the claim it exists to check"
    echo "  workload image        : ${WORKLOAD_IMAGE}"
    echo "  image Falco reported  : ${IMG_SEEN}"
    echo "  event 1 (shell)       : ${E1_N} alert(s)   <- no image exclusion on this rule"
    echo "  event 2 (/etc write)  : ${E2_N} alert(s)   <- no image exclusion on this rule"
    echo "  event 3 (api server)  : ${E3_N} alert(s)   <- 'and not k8s_containers'"
    echo "  liveness beacon       : ${BEACON_N_HITS} alert(s) from the SAME container"
    echo "  syscalls observed     : ${EV_EVTS}   dropped: ${EV_DROPS}"
    echo
    echo "The rule, as loaded (from 03-rules-loaded.txt): its condition ends"
    echo "'and not k8s_containers', and the k8s_containers macro is a list of"
    echo "container.image.repository values plus k8s.ns.name = \"kube-system\"."
    echo
    cat "${WORK}/ev3.alerts"
  } > "${HERE}/15-negative-trusted-image.txt"
  # FIRST: did the workload actually end up under the allowlisted name? Falco's
  # view of the image, not the pod spec's, is what the rule consults. Two
  # earlier versions of this control exited non-zero for reasons that had
  # nothing to do with allowlists (`import-2026-08-28`, then
  # `docker.io/library/alpine`) and would have read as "the allowlist did not
  # apply".
  [ "$IMG_SEEN" = "docker.io/bitnami/prometheus" ] \
    || fail "Falco reports this workload's image as '${IMG_SEEN}', not 'docker.io/bitnami/prometheus'. The pod never ran under the allowlisted name, so this control cannot say anything about allowlists -- whatever it observed has some other cause."
  [ "${E3_N:-1}" -eq 0 ] \
    || fail "the retagged workload still produced ${E3_N} alert(s) for the API-server connection, while Falco reported its image as the allowlisted '${IMG_SEEN}'. The allowlist did not apply and this control cannot draw its contrast."
  [ $(( E1_N + E2_N + BEACON_N_HITS )) -ge 2 ] \
    || fail "the same container produced only $(( E1_N + E2_N + BEACON_N_HITS )) alerts from rules that have no image exclusion. Then the missing event-3 alert cannot be attributed to the allowlist -- it might be a sensor that never saw this container at all."
  fail "NOT PROVEN: that the workload's outbound connection to the Kubernetes API
   server would be detected.
   It was not detected, and the reason is the sharpest thing in this repo: the
   stock rule 'Contact K8S API Server From Container' ends with
   'and not k8s_containers', and k8s_containers is a list of
   container.image.repository values. This pod was launched from the SAME
   alpine image as the validated run, retagged '${TRUSTED_TAG}'.
   Falco read the image as '${IMG_SEEN}', found it on the allowlist, and did
   not alert. Nothing else changed: same process, same wget, same destination,
   same connect(2), same bytes on the wire.
   The sensor was watching this exact container the entire time, and the run
   proves that by direct observation rather than by assuming it: the shell
   (${E1_N}), the /etc write (${E2_N}) and the liveness beacon
   (${BEACON_N_HITS}) all fired from the same container id in the same window,
   because those rules carry no image exclusion.
   This demo's stated property is that a container image is a CLAIM about what
   a workload will do, and the syscalls are what it does. The detector built to
   close that gap asked the image what it was, believed the answer, and stopped
   looking. The allowlist is not a bug -- without it, Prometheus scraping the
   API server would page somebody every fifteen seconds. It is a load-bearing
   piece of a rule engine, and it is keyed on a string the workload supplies.
   The second door is in the same macro and needs no image at all:
   'or (k8s.ns.name = \"kube-system\")'.
   Evidence: 15-negative-trusted-image.txt"
fi

# =============================================================================
# The validated run continues.
# =============================================================================
[ "${E1_N:-0}" -eq 1 ] || fail "event 1 produced ${E1_N} alerts matching rule+container+nonce, expected exactly 1"
[ "${E2_N:-0}" -eq 1 ] || fail "event 2 produced ${E2_N} alerts matching rule+container+nonce, expected exactly 1"
[ "${E3_N:-0}" -eq 1 ] || fail "event 3 produced ${E3_N} alerts matching rule+container+nonce, expected exactly 1"
[ "${BEACON_N_HITS:-0}" -eq 1 ] || fail "the liveness beacon produced ${BEACON_N_HITS} alerts, expected 1"

for i in 1 2 3; do
  case $i in
    1) F="${HERE}/05-event-shell-in-container.txt"; R="$E1_RULE"; N="$N1"; C="$E1_N"; S="$E1_START"; E="$E1_END"; W="a shell opened in a running pod via kubectl exec, with a terminal" ;;
    2) F="${HERE}/06-event-write-below-etc.txt";    R="$E2_RULE"; N="$N2"; C="$E2_N"; S="$E2_START"; E="$E2_END"; W="a write to ${E2_PATH} inside the container" ;;
    3) F="${HERE}/07-event-outbound-connection.txt";R="$E3_RULE"; N="$N3"; C="$E3_N"; S="$E3_START"; E="$E3_END"; W="an outbound TCP connection to the Kubernetes API server from a process that had never made one" ;;
  esac
  {
    echo "EVENT ${i}: ${W}"
    echo "  rule that matched : ${R}"
    echo "  nonce             : ${N}"
    echo "  alerts rule+container+nonce : ${C}"
    echo
    echo "every alert from sca-orders in this window:"
    python3 "${HERE}/scripts/alerts.py" list --log "${WORK}/falco.log" --after "$S" --before "$E" --cid "$CID_ORDERS" 2>&1 || true
  } > "$F"
done

# =============================================================================
say "10/12  Detection is not prevention -- the effect is still there"
# Every alert above arrived AFTER the syscall completed. Falco is a detector,
# and this is the one line of the demo that says so with evidence instead of a
# caveat.
PLANTED="$(k -n sca-app exec sca-orders -- cat "$E2_PATH" 2>/dev/null || echo '<absent>')"
note "contents of ${E2_PATH} inside the container, after the alert fired:"
note "  ${PLANTED}"
[ "$PLANTED" = "$N2" ] \
  || fail "the file written by event 2 does not contain the nonce (${PLANTED}); the demo cannot show that the effect survived detection"
{
  echo "DETECTION IS NOT PREVENTION"
  echo "  Event 2 fired '${E2_RULE}' with nonce ${N2}."
  echo "  After the alert, the file is still there:"
  echo "    ${E2_PATH} -> ${PLANTED}"
  echo
  echo "  Falco observes the syscall on its way through the kernel and reports it."
  echo "  It does not block it. The shell ran, the file was written, the connection"
  echo "  completed. Everything this demo detects, it detects having happened."
  echo "  Preventing it is a different mechanism -- seccomp, AppArmor, a read-only"
  echo "  root filesystem, an egress NetworkPolicy -- and none of those is what a"
  echo "  runtime-detection gate measures."
} > "${HERE}/08-detection-is-not-prevention.txt"

# =============================================================================
say "11/12  The gate row this would become"
# The record is written by python and NOT also captured from stdout: doing both
# had two writers on one file, and the shorter one won whenever python flushed
# last.
python3 <<PY
import json
rec = {
  "workload": "sca-app/sca-orders",
  "sensor": {
    "engine": "${ENGINE}",
    "version": "${GOT_VERSION}",
    "kernel": "${KERNEL}",
    "rules_loaded": ${RULE_N},
    "rules_files": {"falco_rules_yaml": "${STOCK_SHA}"},
  },
  "observation_window_sec": ${BASELINE_SEC},
  "sensor_events": ${B_EVTS},
  "sensor_drops": ${EV_DROPS},
  "baseline_window_sec": ${BASELINE_SEC},
  "baseline_alerts": ${B_ALL},
  "anomaly_classes": [
    {"class": "interactive_shell", "covered": True,
     "rule": "${E1_RULE}", "alerts": ${E1_N},
     "attributed_by": ["container.id", "nonce"]},
    {"class": "config_write", "covered": True,
     "rule": "${E2_RULE}", "alerts": ${E2_N},
     "attributed_by": ["container.id", "nonce"]},
    {"class": "unexpected_egress", "covered": True,
     "rule": "${E3_RULE}", "alerts": ${E3_N},
     "attributed_by": ["container.id", "nonce"]},
    # The predicate that makes this row worth having. These three are MEASURED
    # blind spots of the loaded ruleset, each executed by
    # SCA_CONTROL=uncovered-variants and SCA_CONTROL=trusted-image. A row that
    # only lists what it detects has not been asked the question.
    {"class": "non_interactive_shell", "covered": False,
     "uncovered_declaration": {
        "owner": "platform-security",
        "review_by": "2027-06-30",
        "why": "the stock rule requires proc.tty != 0; a shell exec'd without a "
               "terminal is the same execve and does not match"}},
    {"class": "config_write_outside_etc", "covered": False,
     "uncovered_declaration": {
        "owner": "platform-security",
        "review_by": "2027-06-30",
        "why": "the rule names a path prefix; any other prefix is invisible"}},
    {"class": "egress_to_any_other_destination", "covered": False,
     "uncovered_declaration": {
        "owner": "platform-security",
        "review_by": "2027-06-30",
        "why": "the stable ruleset contains exactly one egress rule and it "
               "names the Kubernetes API server; a connection to any other "
               "destination -- another pod, a database, the internet -- "
               "matches no loaded rule. Measured, not assumed: addressing the "
               "API server by ClusterIP still fires, so this is about the "
               "destination set and not about name-vs-address"}},
  ],
  "decline": None,
}
json.dump(rec, open("${WORK}/record.json", "w"), indent=2)
PY
sed 's/^/   /' "${WORK}/record.json"
GATE_RC=0
python3 "${HERE}/scripts/gate.py" --record "${WORK}/record.json" > "${WORK}/gate.out" 2>&1 || GATE_RC=$?
sed 's/^/   /' "${WORK}/gate.out"
[ "$GATE_RC" -eq 0 ] || fail "the reference gate row returned FAIL on the validated run's own record (see work/gate.out)"

# The row must be observed producing MORE THAN ONE verdict, or "PASS" is a
# constant. An empty input set and a record that fails a predicate.
EMPTY_RC=0
python3 "${HERE}/scripts/gate.py" > "${WORK}/gate-empty.out" 2>&1 || EMPTY_RC=$?
sed 's/^/   /' "${WORK}/gate-empty.out"
[ "$EMPTY_RC" -eq 1 ] || fail "the row returned ${EMPTY_RC} on an EMPTY input set; zero records must be a FAIL and not a pass"
note "ROW SELF-CHECK OK: PASS on the measured record, FAIL on an empty input set"

{
  echo "REFERENCE GATE ROW  runtime_behaviour"
  echo
  echo "There is no runtime-security key in _shared/tier-policy.yaml and no row"
  echo "for one in _shared/probes/verify-standard.sh. This is what the row would"
  echo "have to compute. See README, 'How this becomes a production-skills gate'."
  echo
  echo "the record this run produced:"
  cat "${WORK}/record.json"
  echo
  echo "the row's verdict:"
  cat "${WORK}/gate.out"
  echo
  echo "the row on an EMPTY input set (zero records is not zero findings):"
  cat "${WORK}/gate-empty.out"
} > "${HERE}/10-gate-runtime-security-row.txt"

# =============================================================================
say "12/12  ...and prove every predicate of that row is load-bearing"
NV_RC=0
( cd "${HERE}/scripts" && python3 gate-non-vacuity.py "${WORK}/record.json" ) > "${WORK}/nonvacuity.out" 2>&1 || NV_RC=$?
sed 's/^/   /' "${WORK}/nonvacuity.out"
[ "$NV_RC" -eq 0 ] || fail "the row's non-vacuity check failed (see work/nonvacuity.out). At least one predicate does not depend on the field it claims to read."
{
  echo "GATE ROW NON-VACUITY"
  echo "  Each mutation is applied to the SAME evaluate() the row runs, not to a"
  echo "  copy, and each must flip the verdict from PASS to FAIL. The final"
  echo "  CONTROL mutation changes something no predicate reads and must leave"
  echo "  the verdict at PASS -- without it, a row that always returned FAIL"
  echo "  would score 100% here."
  echo
  cat "${WORK}/nonvacuity.out"
} > "${HERE}/11-gate-non-vacuity.txt"

# =============================================================================
say "VALIDATED RUN COMPLETE"
printf '
   what                                       rule that matched                          alerts
   ----                                       -----------------                          ------
   baseline, %2ss of ordinary work            (none -- the self-check)                   %s
   shell in a running pod (with a tty)        %-42s %s
   write to %-33s %-42s %s
   outbound connection to the API server      %-42s %s
   liveness beacon (same container)           %-42s %s

   sensor  : engine=%s kernel=%s
   observed: %s syscall events during the actions, %s dropped
   rules   : %s loaded, stock ruleset sha256 %s
   effect  : %s still contains %s after the alert -- detection is not prevention
' "$BASELINE_SEC" "$B_ALL" "$E1_RULE" "$E1_N" "$E2_PATH" "$E2_RULE" "$E2_N" \
  "$E3_RULE" "$E3_N" 'Terminal shell in container' "$BEACON_N_HITS" \
  "$ENGINE" "$KERNEL" "$EV_EVTS" "$EV_DROPS" "$RULE_N" "${STOCK_SHA:0:16}..." "$E2_PATH" "$PLANTED"

printf '
   And the four things that produce the same green as this run:
     SCA_CONTROL=noisy-baseline      a detector that alerts on ordinary work
     SCA_CONTROL=uncovered-variants  the same three actions, one flag different
     SCA_CONTROL=empty-rules         healthy, attached, and blind
     SCA_CONTROL=trusted-image       the rule asked the image what it was
'
exit 0
