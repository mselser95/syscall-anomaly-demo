#!/usr/bin/env python3
"""Prove every predicate of the reference row is load-bearing, by mutation.

Reading a gate does not tell you whether it is a gate. This imports the SAME
`evaluate` the row runs -- deliberately, not a copy -- takes the PASS record
the validated run just produced, and applies one mutation per predicate. Each
mutation must flip the verdict to FAIL. A predicate whose mutation stays PASS
is not a predicate; it is a sentence.

A CONTROL mutation is applied too: a change that touches nothing any predicate
reads, which must leave the verdict at PASS. Without it, a row that returned
FAIL unconditionally would score 100% here.
"""
import copy
import json
import sys

import gate  # noqa: E402  -- same module the row runs


def mutations():
    """(name, what it models, fn) -> each must flip PASS to FAIL."""
    def m(path_desc, fn):
        return (path_desc, fn)

    return [
        m("P1 engine := nodriver | Falco running with no kernel source: the pod "
          "is Running and /healthz is 200",
          lambda r: r["sensor"].update(engine="nodriver")),
        m("P2 sensor_drops := 4211 | the ring buffer overflowed; the events "
          "exist and the sensor never saw them",
          lambda r: r.update(sensor_drops=4211)),
        m("P2 sensor_events := 0 | attached, and observed nothing",
          lambda r: r.update(sensor_events=0)),
        m("P2 observation_window_sec := 3 | measured over a window too short "
          "to mean anything",
          lambda r: r.update(observation_window_sec=3)),
        m("P3 rules_loaded := 0 | rules/sca_rules_empty.yaml, i.e. the "
          "empty-rules control",
          lambda r: r["sensor"].update(rules_loaded=0)),
        m("P3 rules_files := {} | rules loaded from an unrecorded source; "
          "nothing pins WHICH detection logic ran",
          lambda r: r["sensor"].update(rules_files={})),
        m("P4 baseline_alerts := 7 | the noisy-baseline control: the detector "
          "fires on ordinary work, so every later alert is unfalsifiable",
          lambda r: r.update(baseline_alerts=7)),
        m("P4 baseline_window_sec := 2 | 'silent' asserted over two seconds",
          lambda r: r.update(baseline_window_sec=2)),
        m("P5 first covered class alerts := 0 | the trusted-image control: the "
          "class is declared covered and produced nothing",
          lambda r: [c for c in r["anomaly_classes"] if c.get("covered")][0].update(alerts=0)),
        m("P6 drop 'nonce' from attribution | the alert was credited to the "
          "action because it happened around the same time",
          lambda r: [c for c in r["anomaly_classes"] if c.get("covered")][0].update(
              attributed_by=["container.id"])),
        m("P7 anomaly_classes := [] | nothing was declared, so nothing was "
          "asked; the naive row's PASS",
          lambda r: r.update(anomaly_classes=[])),
        m("P7 an uncovered class loses its owner | 'we know we do not detect "
          "this' with nobody accountable for it",
          lambda r: [c for c in r["anomaly_classes"] if not c.get("covered")][0]
                     .get("uncovered_declaration", {}).update(owner="")),
        m("P7 an uncovered class's review date is in the past | the declaration "
          "expired and the build kept going",
          lambda r: [c for c in r["anomaly_classes"] if not c.get("covered")][0]
                     .get("uncovered_declaration", {}).update(review_by="2001-01-01")),
    ]


def control_mutation(r):
    """Changes something NO predicate reads. Must leave the verdict at PASS."""
    r["workload"] = r.get("workload", "") + " (annotated)"
    r["note_for_humans"] = "this field is not read by any predicate"


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: gate-non-vacuity.py <pass-record.json>", file=sys.stderr)
        return 2
    base = json.load(open(sys.argv[1]))

    v, _ = gate.evaluate(base)
    print(f"unmutated record            -> {v}")
    if v != "PASS":
        print("REFUSING: the baseline record does not PASS, so a mutation that "
              "produces FAIL would prove nothing.", file=sys.stderr)
        return 1

    flipped = 0
    for name, fn in mutations():
        r = copy.deepcopy(base)
        fn(r)
        mv, _ = gate.evaluate(r)
        ok = mv == "FAIL"
        flipped += ok
        print(f"  [{'ok  ' if ok else 'STILL PASS'}] {mv:<4}  {name}")
        if not ok:
            print(f"NON-VACUITY FAILED: mutating '{name}' left the verdict at "
                  f"{mv}. That predicate does not depend on the field it "
                  f"claims to read.", file=sys.stderr)
            return 1

    r = copy.deepcopy(base)
    control_mutation(r)
    cv, _ = gate.evaluate(r)
    print(f"  [{'ok  ' if cv == 'PASS' else 'FLIPPED'}] {cv:<4}  CONTROL: a "
          f"change no predicate reads (must stay PASS)")
    if cv != "PASS":
        print("NON-VACUITY FAILED: the control mutation flipped the verdict. "
              "The row is not sensitive, it is broken -- it would FAIL on "
              "anything.", file=sys.stderr)
        return 1

    print(f"NON-VACUITY OK: {flipped} mutations each flipped the verdict to "
          f"FAIL, and the control mutation left it at PASS.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
