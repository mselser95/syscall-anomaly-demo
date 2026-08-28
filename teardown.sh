#!/usr/bin/env bash
# Removes everything run-demo.sh creates, and COUNTS what survives.
#
# It checks rather than trusting exit codes: `kind delete cluster` exits 0 for a
# cluster that was never there, and `docker rmi` exits 0 having removed nothing.
# A teardown built on exit codes prints a confident list of removals having
# removed nothing at all. The last lines are counts, and the counts are the
# evidence; a non-zero survivor count makes this script exit 1.
#
# EVERY name it touches is either the exact cluster name `sca-demo` or the exact
# image tag `docker.io/bitnami/prometheus:sca-demo` that the trusted-image
# control creates. It NEVER runs `kind delete clusters --all`. It does not touch
# anything named nexus-*, reqcore_*, risk-*, ls71-*, mdcat-*, pyroprobe-*,
# re-cov-*, buildx_*, sonarqube*, pcx-*, apx-*, csx-*, ebf-*, rbr-*, slsa-*,
# tcf-*, dc-*, fl-* or usl-*, and it leaves every kind cluster whose name is not
# exactly `sca-demo` alone.
#
# The upstream images (kindest/node, falcosecurity/falco, alpine) are
# third-party and possibly shared with other work on this machine, so they are
# left in place. SCA_PRUNE_IMAGES=1 removes them on a machine where you know
# nothing else wants them.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

CLUSTER='sca-demo'
TRUSTED_TAG='docker.io/bitnami/prometheus:sca-demo'
NODE_IMAGE='kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5'
FALCO_IMAGE='falcosecurity/falco@sha256:d0cfe422d6ac0e0f20857798f46c7d7273210e1b064b22821e4e6e7f843cde6b'
APP_IMAGE='alpine@sha256:48b0309ca019d89d40f670aa1bc06e426dc0931948452e8491e3d65087abc07d'

# Guard the guard. If this constant is ever edited to something that is not
# sca-prefixed, refuse rather than delete somebody else's cluster.
case "$CLUSTER" in
  sca-*) ;;
  *) echo "REFUSING: cluster name '${CLUSTER}' is not sca-prefixed" >&2; exit 2 ;;
esac

# `kind get clusters | grep -c` and then a numeric test, rather than
# `kind get clusters | grep -q`: under `pipefail`, grep -q exits at its first
# match, kind takes SIGPIPE 141, and the `if` reads FALSE on precisely the runs
# where the cluster WAS found.
HAVE="$(kind get clusters 2>/dev/null | grep -c "^${CLUSTER}$" || true)"
if [ "${HAVE:-0}" -gt 0 ]; then
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
  echo "kind cluster ${CLUSTER}: removed"
else
  echo "kind cluster ${CLUSTER}: not present"
fi

if [ -n "$(docker images -q "$TRUSTED_TAG" 2>/dev/null)" ]; then
  # `docker rmi <tag>` on a tag that is one of several names for an image
  # removes only the tag, which is exactly right: the underlying alpine layers
  # are shared and are not this demo's to delete.
  docker rmi "$TRUSTED_TAG" >/dev/null 2>&1
  echo "image tag ${TRUSTED_TAG}: removed"
else
  echo "image tag ${TRUSTED_TAG}: not present"
fi

if [ "${SCA_PRUNE_IMAGES:-0}" = "1" ]; then
  for IMG in "$NODE_IMAGE" "$FALCO_IMAGE" "$APP_IMAGE"; do
    if [ -n "$(docker images -q "$IMG" 2>/dev/null)" ]; then
      docker rmi -f "$IMG" >/dev/null 2>&1
      echo "base image ${IMG%%@*}: removed (SCA_PRUNE_IMAGES=1)"
    else
      echo "base image ${IMG%%@*}: not present"
    fi
  done
else
  echo "base images (kindest/node, falcosecurity/falco, alpine): left in place (third-party; SCA_PRUNE_IMAGES=1 to remove)"
fi

if [ -d "${HERE}/work" ]; then
  /bin/rm -r "${HERE}/work"
  echo "scratch work dir: removed"
else
  echo "scratch work dir: not present"
fi

if [ -d "${HERE}/scripts/__pycache__" ]; then
  /bin/rm -r "${HERE}/scripts/__pycache__"
  echo "scripts/__pycache__: removed"
else
  echo "scripts/__pycache__: not present"
fi

# The numbered evidence files are outputs of a run AND committed deliverables:
# they are what somebody reads who is not going to run this. Deleting them by
# default would make ./teardown.sh a destructive git operation, so they are kept
# and COUNTED. SCA_PRUNE_EVIDENCE=1 removes them.
N_EV=0
if [ "${SCA_PRUNE_EVIDENCE:-0}" = "1" ]; then
  for f in "${HERE}"/0*.txt "${HERE}"/1*.txt; do
    if [ -f "$f" ]; then /bin/rm -f "$f"; N_EV=$((N_EV + 1)); fi
  done
  echo "evidence files: removed ${N_EV} (SCA_PRUNE_EVIDENCE=1)"
else
  for f in "${HERE}"/0*.txt "${HERE}"/1*.txt; do
    if [ -f "$f" ]; then N_EV=$((N_EV + 1)); fi
  done
  echo "evidence files: ${N_EV} kept as committed deliverables (SCA_PRUNE_EVIDENCE=1 to remove)"
fi

# COUNT the survivors. The `|| true` on every grep -c is required and not
# cosmetic: grep exits 1 when it selects no lines, which here is the SUCCESS
# case, and under a stricter shell that would abort the teardown exactly when it
# had worked perfectly.
LEFT_K="$(kind get clusters 2>/dev/null | grep -c '^sca-' || true)"
LEFT_C="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -c '^sca-' || true)"
LEFT_T="$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -cF "$TRUSTED_TAG" || true)"
LEFT_V="$(docker volume ls --format '{{.Name}}' 2>/dev/null | grep -c '^sca-' || true)"
LEFT_N="$(docker network ls --format '{{.Name}}' 2>/dev/null | grep -c '^sca-' || true)"
LEFT_W=0; if [ -d "${HERE}/work" ]; then LEFT_W=1; fi
LEFT_P=0; if [ -d "${HERE}/scripts/__pycache__" ]; then LEFT_P=1; fi
LEFT_E="$(find "$HERE" -maxdepth 1 \( -name '0*.txt' -o -name '1*.txt' \) 2>/dev/null | wc -l | tr -d ' ')"
OTHER_K="$(kind get clusters 2>/dev/null | grep -vc '^sca-' || true)"

echo "remaining sca-* kind clusters: ${LEFT_K}   containers: ${LEFT_C}   ${TRUSTED_TAG} tags: ${LEFT_T}   volumes: ${LEFT_V}   networks: ${LEFT_N}   work dirs: ${LEFT_W}   pycache dirs: ${LEFT_P}"
echo "other kind clusters on this machine: ${OTHER_K} (left untouched by design)"
echo "evidence files on disk: ${LEFT_E} (committed deliverables; not counted as survivors unless SCA_PRUNE_EVIDENCE=1 was asked for)"

EV_FAIL=0
if [ "${SCA_PRUNE_EVIDENCE:-0}" = "1" ] && [ "${LEFT_E}" -ne 0 ]; then EV_FAIL=1; fi
if [ "${LEFT_K}" -ne 0 ] || [ "${LEFT_C}" -ne 0 ] || [ "${LEFT_T}" -ne 0 ] || \
   [ "${LEFT_V}" -ne 0 ] || [ "${LEFT_N}" -ne 0 ] || [ "${LEFT_W}" -ne 0 ] || \
   [ "${LEFT_P}" -ne 0 ] || [ "${EV_FAIL}" -ne 0 ]; then
  echo "teardown INCOMPLETE" >&2
  exit 1
fi
echo "done"
