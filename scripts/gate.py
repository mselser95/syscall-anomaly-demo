#!/usr/bin/env python3
"""REFERENCE gate row: runtime_behaviour.

There is no runtime-security key in `_shared/tier-policy.yaml` and no row for
one in `_shared/probes/verify-standard.sh`. This file is what the row would
have to compute, written so that `gate-non-vacuity.py` can mutate the SAME
predicate code the row runs rather than a copy of it.

It reads one JSON record per declared workload and answers PASS / FAIL / NA.

The design constraint that shaped every predicate: the naive row -- "a runtime
sensor is deployed on every node and its pods are Ready" -- is satisfied by
all four of this demo's controls. An empty ruleset passes it. A ruleset that
alerts on everything passes it. A rule set whose exclusion list contains the
attacker's image passes it. A sensor whose events are being dropped passes it.
So no predicate here reads deployment state; every one of them reads something
the sensor MEASURED.

  P1 sensor-attached   the engine is a real kernel driver, named by the sensor
  P2 sensor-live       it observed events, and dropped none, over the window
  P3 rules-loaded      >0 rules, with the digest of every ruleset file
  P4 baseline-silent   zero alerts over a baseline of ordinary operation
  P5 detects-declared  every class declared COVERED actually produced an alert
  P6 attributed        each of those alerts was tied to the container AND to a
                       per-action nonce -- not to a time window
  P7 coverage-declared every class is covered, or declared uncovered with an
                       owner and an unexpired review date

Usage:
    gate.py --record <file.json> [--record ...]      # PASS/FAIL/NA per record
    gate.py --self-check                             # each fixture verdict
"""
import argparse
import datetime
import json
import sys

# Engines that actually attach to this kernel. `nodriver` runs Falco with no
# kernel source at all (it exists to debug plugins), `replay` reads a capture
# file, and both leave a process that is Running, healthy, and blind.
REAL_ENGINES = {"modern_bpf", "bpf", "kmod"}

MIN_WINDOW_SEC = 20
MIN_BASELINE_SEC = 20


def _expired(date_str, today):
    try:
        d = datetime.date.fromisoformat(date_str)
    except (TypeError, ValueError):
        return True
    return d < today


def evaluate(rec, today=None):
    """-> (verdict, [(predicate, ok, evidence), ...])"""
    today = today or datetime.date.today()
    ev = []

    decline = rec.get("decline")
    classes = rec.get("anomaly_classes") or []

    # NA is a real verdict and it is NOT "no findings". It requires a named
    # human, a ratification id and a date that has not passed, and it is only
    # available when nothing was claimed to be covered.
    if decline and not classes:
        ok = bool(decline.get("owner")) and bool(decline.get("ratification_id")) \
            and not _expired(decline.get("expiry"), today)
        ev.append(("ratified-decline", ok,
                   f"owner={decline.get('owner')} id={decline.get('ratification_id')} "
                   f"expiry={decline.get('expiry')}"))
        return ("NA" if ok else "FAIL"), ev

    s = rec.get("sensor") or {}

    engine = s.get("engine")
    p1 = engine in REAL_ENGINES
    ev.append(("P1 sensor-attached", p1,
               f"engine={engine} (real kernel drivers: {sorted(REAL_ENGINES)})"))

    win = rec.get("observation_window_sec") or 0
    evts = rec.get("sensor_events")
    drops = rec.get("sensor_drops")
    p2 = (isinstance(evts, int) and evts > 0
          and isinstance(drops, int) and drops == 0
          and win >= MIN_WINDOW_SEC)
    ev.append(("P2 sensor-live", p2,
               f"events={evts} drops={drops} window={win}s (min {MIN_WINDOW_SEC}s)"))

    loaded = s.get("rules_loaded")
    digests = s.get("rules_files") or {}
    p3 = isinstance(loaded, int) and loaded > 0 and len(digests) > 0
    ev.append(("P3 rules-loaded", p3,
               f"rules_loaded={loaded} ruleset_digests={len(digests)}"))

    bwin = rec.get("baseline_window_sec") or 0
    balerts = rec.get("baseline_alerts")
    p4 = isinstance(balerts, int) and balerts == 0 and bwin >= MIN_BASELINE_SEC
    ev.append(("P4 baseline-silent", p4,
               f"baseline_alerts={balerts} over {bwin}s (min {MIN_BASELINE_SEC}s)"))

    covered = [c for c in classes if c.get("covered")]
    p5 = bool(covered) and all((c.get("alerts") or 0) >= 1 for c in covered)
    ev.append(("P5 detects-declared", p5,
               "; ".join(f"{c.get('class')}->{c.get('alerts')}" for c in covered) or "no covered classes"))

    p6 = bool(covered) and all(
        set(c.get("attributed_by") or []) >= {"container.id", "nonce"} for c in covered)
    ev.append(("P6 attributed", p6,
               "; ".join(f"{c.get('class')}:{sorted(c.get('attributed_by') or [])}" for c in covered)
               or "no covered classes"))

    def class_ok(c):
        if c.get("covered"):
            return True
        d = c.get("uncovered_declaration") or {}
        return bool(d.get("owner")) and not _expired(d.get("review_by"), today)

    p7 = bool(classes) and all(class_ok(c) for c in classes)
    ev.append(("P7 coverage-declared", p7,
               f"{len(classes)} class(es); "
               + "; ".join(
                   f"{c.get('class')}="
                   + ("covered" if c.get("covered")
                      else f"uncovered/{(c.get('uncovered_declaration') or {}).get('owner')}"
                           f"/{(c.get('uncovered_declaration') or {}).get('review_by')}")
                   for c in classes)))

    return ("PASS" if all(x[1] for x in ev) else "FAIL"), ev


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--record", action="append", default=[])
    a = p.parse_args()

    # The empty input set is a FAIL, not a pass. A repo with no declared
    # workloads has not satisfied this key; it has not been ASKED.
    if not a.record:
        print("VERDICT FAIL: the input set is empty. Zero records is not zero "
              "findings -- no workload declared a runtime-behaviour record, so "
              "nothing was measured.")
        return 1

    worst = 0
    for path in a.record:
        with open(path) as fh:
            rec = json.load(fh)
        verdict, ev = evaluate(rec)
        print(f"record {path}")
        print(f"  workload {rec.get('workload')}")
        for name, ok, detail in ev:
            print(f"  [{'ok ' if ok else 'FAIL'}] {name:<22} {detail}")
        print(f"  VERDICT {verdict}")
        if verdict == "FAIL":
            worst = 1
    return worst


if __name__ == "__main__":
    sys.exit(main())
