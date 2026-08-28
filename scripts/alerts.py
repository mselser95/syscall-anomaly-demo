#!/usr/bin/env python3
"""Read Falco's JSON output stream and answer questions about it.

Falco writes THREE kinds of line to the same stdout stream, and telling them
apart is the first thing anything downstream has to get right:

  1. Plain-text log lines (startup, rule loading, driver selection). These are
     not JSON and never start with '{'. Two of them are load-bearing evidence
     for this demo and are extracted by `driver`/`rulecount` below.
  2. JSON alerts -- a rule matched.
  3. JSON metrics snapshots, whose "rule" is "Falco internal: metrics
     snapshot". These look exactly like alerts to anything that counts JSON
     lines, and there is one every 5 seconds forever.

Counting (3) as (2) would make the baseline self-check pass trivially --
"alerts > 0" would be true on an idle cluster with no rules at all. Every
counting mode below reports how many snapshots it EXCLUDED, so the exclusion is
visible rather than assumed.

Windows are expressed in Falco's own clock. `mark` prints the timestamp of the
last line Falco wrote, and every window in the demo is bounded by two marks, so
the host's clock is never compared against the node's.

Exit codes (preamble.md 4b: zero inputs and zero findings are different
outcomes and must be different exit codes):
   0  the question was answered (a count of 0 is an answer)
   3  the log contains no Falco output at all -- nothing was asked
   4  a required marker could not be produced from the log
   2  usage error
"""
import argparse
import json
import re
import sys

METRICS_RULE = "Falco internal: metrics snapshot"


def to_ns(ts: str) -> int:
    """'2026-08-28T17:51:09.538902794Z' -> integer nanoseconds since epoch.

    Written by hand rather than with datetime.fromisoformat because that
    truncates to microseconds, and two Falco events 300ns apart would then
    compare equal -- which is exactly the resolution at which an exec and the
    open it performs are distinguished.
    """
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z?", ts)
    if not m:
        raise ValueError(f"unparseable Falco timestamp: {ts!r}")
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    frac = (m.group(7) or "").ljust(9, "0")[:9]
    import calendar
    epoch = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    return epoch * 1_000_000_000 + int(frac)


def bound(s):
    """A window boundary: either an ISO timestamp or the integer nanoseconds
    that `mark` printed. `mark` emits an integer precisely so that no boundary
    in this demo is ever re-formatted, re-parsed and re-rounded on its way from
    Falco's clock back into a query about Falco's clock."""
    if s is None:
        return None
    s = str(s).strip()
    return int(s) if s.isdigit() else to_ns(s)


def load(path):
    """-> (alerts, snapshots, text_lines). Never raises on a partial line."""
    alerts, snaps, text = [], [], []
    with open(path, "r", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            if not line.lstrip().startswith("{"):
                text.append(line)
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                # A truncated final line while the log was being written. It is
                # reported, not silently dropped: a demo that loses the last
                # alert would report the wrong count with total confidence.
                text.append("UNPARSEABLE-JSON " + line[:120])
                continue
            if obj.get("rule") == METRICS_RULE:
                snaps.append(obj)
            else:
                alerts.append(obj)
    return alerts, snaps, text


def in_cluster(a):
    """Is this alert from a container THIS cluster's kubelet manages?

    MEASURED, 2026-08-28, and it is the most surprising thing in this repo:
    a Falco pod running inside a kind node sees the syscalls of the ENTIRE
    machine, not of its cluster. eBPF tracepoints are attached to the kernel,
    and a kernel has one set of them; PID and mount namespaces scope what a
    process can NAME, not what a tracepoint OBSERVES. During one run of this
    demo the baseline window collected 14 alerts from container ids
    8bef3fc4951000e2... and b0d0672813402bf0..., which `docker ps` identifies as
    `wid-spire-control-plane` and `lpr-demo-control-plane` -- two OTHER kind
    clusters booting on the same Docker VM, in neither of which this Falco is
    deployed. They were `cp /etc/resolv.conf /etc/resolv.conf.original` and
    `mount --make-rshared /`, which is what a kind node does when it starts.

    The discriminator is observable rather than inferred: the container plugin
    resolves k8s.ns.name only for containers in the containerd this node runs.
    A container belonging to a different cluster is a Docker container this
    containerd has never heard of, so every k8s.* and container.image.* field
    comes back null. `k8s.ns.name is not None` is therefore exactly
    "a pod of this cluster", and the run asserts its baseline on that
    denominator while REPORTING the rest.
    """
    return ((a.get("output_fields") or {}).get("k8s.ns.name")) is not None


def select(alerts, after=None, before=None, rule=None, cid=None, nonce=None, scope="all"):
    out = []
    for a in alerts:
        ts = to_ns(a["time"])
        if after is not None and ts <= after:
            continue
        if before is not None and ts > before:
            continue
        if rule is not None and a.get("rule") != rule:
            continue
        f = a.get("output_fields") or {}
        if cid is not None:
            got = f.get("container.id") or ""
            # Falco reports the 12-character short id; the pod status carries
            # the full 64. Compare on the short form, in that direction, so a
            # 12-char id is never accidentally matched against a prefix of some
            # OTHER container's 64-char id.
            if not got or not cid.startswith(got):
                continue
        if nonce is not None:
            hay = " ".join(str(v) for v in f.values() if v is not None)
            hay += " " + str(a.get("output", ""))
            if nonce not in hay:
                continue
        if scope == "in-cluster" and not in_cluster(a):
            continue
        if scope == "foreign" and in_cluster(a):
            continue
        out.append(a)
    return out


def fmt(a):
    f = a.get("output_fields") or {}
    return (
        f"{a['time'][:23]}Z  {a.get('priority','?'):<13} {a.get('rule','?')}\n"
        f"      cid={f.get('container.id')} image={f.get('container.image.repository')} "
        f"ns={f.get('k8s.ns.name')} pod={f.get('k8s.pod.name')}\n"
        f"      pid={f.get('proc.pid')} ppid={f.get('proc.ppid')} pname={f.get('proc.pname')} "
        f"a2={f.get('proc.aname[2]')} a3={f.get('proc.aname[3]')} tty={f.get('proc.tty')}\n"
        f"      exe={f.get('proc.exepath')}\n"
        f"      cmd={f.get('proc.cmdline')}\n"
        f"      what={f.get('fd.name') or f.get('evt.type')}"
    )


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["mark", "list", "count", "metrics", "driver", "rulecount", "rulelist", "inventory"])
    p.add_argument("--log", required=True)
    p.add_argument("--after")
    p.add_argument("--before")
    p.add_argument("--rule")
    p.add_argument("--cid")
    p.add_argument("--nonce")
    p.add_argument("--limit", type=int, default=0,
                   help="print at most N alerts (0 = all). The COUNT is always "
                        "the full count; only the listing is truncated, and the "
                        "trailing line says by how much.")
    p.add_argument("--scope", choices=["all", "in-cluster", "foreign"], default="all",
                   help="in-cluster: only alerts from pods of THIS cluster "
                        "(k8s.ns.name resolved). foreign: only the rest -- see "
                        "in_cluster() for why the rest exists at all.")
    a = p.parse_args()

    alerts, snaps, text = load(a.log)
    if not alerts and not snaps and not text:
        print("NO FALCO OUTPUT AT ALL in " + a.log, file=sys.stderr)
        return 3

    if a.mode == "mark":
        # The high-water mark of Falco's own clock. Snapshots are the heartbeat
        # that guarantees one exists even when nothing has alerted.
        stamps = [to_ns(x["time"]) for x in alerts + snaps]
        if not stamps:
            print("NO TIMESTAMPED FALCO LINE; cannot mark a window boundary", file=sys.stderr)
            return 4
        print(max(stamps))
        return 0

    if a.mode == "driver":
        # DIRECT OBSERVATION of which driver attached. "Falco is Running" is
        # not this; a Falco that failed to attach exits, but a Falco attached
        # with a different engine (nodriver, replay, gvisor) runs happily and
        # sees nothing of this kernel.
        for line in text:
            if "Opening 'syscall' source with" in line:
                print(line.strip())
                return 0
        # The engine name as the sensor itself reports it, from the metrics.
        for s in reversed(snaps):
            eng = (s.get("output_fields") or {}).get("scap.engine_name")
            if eng:
                print("scap.engine_name=" + eng)
                return 0
        print("NO DRIVER LINE AND NO ENGINE NAME IN METRICS", file=sys.stderr)
        return 4

    if a.mode in ("rulecount", "rulelist"):
        n = None
        names = []
        collecting = False
        for line in text:
            m = re.search(r"\((\d+)\) enabled rules in total", line)
            if m:
                n = int(m.group(1))
                collecting = False
            elif "Enabled rules:" in line:
                collecting = True
            elif collecting:
                # Strip Falco's log prefix. Two formats are possible and the
                # demo has been bitten by assuming one: with
                # time_format_iso_8601 the prefix is
                # "2026-08-28T18:06:52+0000: ", without it it is
                # "Fri Aug 28 18:06:52 2026: ". Splitting on the first
                # COLON-SPACE handles both, because neither timestamp contains
                # one (17:44:01 has no space after the colon) and no Falco rule
                # name does either. Matching "first whitespace-separated token"
                # instead silently produced rule names like
                # "Aug 28 18:06:52 2026:    Terminal shell in container", which
                # made a `grep -cxF` for a rule return 0 and read as
                # "the stock rule is not loaded".
                if ": " not in line:
                    continue
                nm = line.split(": ", 1)[1].strip()
                if nm:
                    names.append(nm)
        if n is None:
            print("NO 'enabled rules in total' LINE; log_level must be debug", file=sys.stderr)
            return 4
        if a.mode == "rulecount":
            print(n)
        else:
            # Falco's `watch_config_files` reloads on any ConfigMap update and
            # reprints the whole list, so the same rule can appear twice in one
            # log. Deduplicating here keeps `grep -cxF '<rule>'` == 1 an honest
            # assertion about the rule being loaded rather than about how many
            # times the sensor restarted.
            for nm in dict.fromkeys(names):
                print(nm)
        return 0

    if a.mode == "metrics":
        after = bound(a.after)
        sel = [s for s in snaps if after is None or to_ns(s["time"]) > after]
        if not sel:
            print("NO METRICS SNAPSHOT IN WINDOW", file=sys.stderr)
            return 4
        first, last = sel[0]["output_fields"], sel[-1]["output_fields"]
        print(f"snapshots            {len(sel)}")
        print(f"scap.engine_name     {last.get('scap.engine_name')}")
        print(f"falco.version        {last.get('falco.version')}")
        print(f"falco.kernel_release {last.get('falco.kernel_release')}")
        print(f"scap.n_evts          {last.get('scap.n_evts')}")
        print(f"scap.n_evts_delta    {int(last.get('scap.n_evts', 0)) - int(first.get('scap.n_evts', 0))}")
        print(f"scap.n_drops         {last.get('scap.n_drops')}")
        print(f"scap.n_drops_delta   {int(last.get('scap.n_drops', 0)) - int(first.get('scap.n_drops', 0))}")
        print(f"scap.n_drops_perc    {last.get('scap.n_drops_perc')}")
        print(f"rules.matches_total  {last.get('falco.rules.matches_total')}")
        print(f"outputs_queue_drops  {last.get('falco.outputs_queue_num_drops')}")
        for k, v in sorted(last.items()):
            if k.startswith("falco.sha256_rules_file."):
                print(f"{k[len('falco.'):]:<20} {v}")
        return 0

    if a.mode == "inventory":
        # Everything the detector said during the whole run, grouped. A demo
        # that only reports the alerts it went looking for is choosing its own
        # denominator.
        from collections import Counter
        for label, want in (("THIS CLUSTER", True), ("NOT THIS CLUSTER", False)):
            group = [x for x in alerts if in_cluster(x) is want]
            by = Counter()
            for x in group:
                f = x.get("output_fields") or {}
                by[(x.get("rule"), f.get("k8s.ns.name"), f.get("k8s.pod.name"),
                    f.get("container.image.repository"), (f.get("container.id") or "")[:12])] += 1
            print(f"-- {label}: {len(group)} alert(s)")
            if not group:
                print("      (none)")
            for (rule, ns, pod, img, cid), n in sorted(by.items(), key=lambda kv: (-kv[1], str(kv[0]))):
                print(f"{n:>5}  {rule}  |  ns={ns} pod={pod} image={img} cid={cid}")
        print(f"{len(alerts):>5}  TOTAL alerts (metrics snapshots excluded: {len(snaps)})")
        print("      'NOT THIS CLUSTER' is not a bug and not noise from the workload:")
        print("      the eBPF probe is attached to the KERNEL, so it observes every")
        print("      container on this machine, including other kind clusters. The")
        print("      container plugin cannot resolve their k8s metadata because they")
        print("      are not in this node's containerd, which is what makes them")
        print("      distinguishable. See in_cluster() in scripts/alerts.py.")
        return 0

    after = bound(a.after)
    before = bound(a.before)
    sel = select(alerts, after, before, a.rule, a.cid, a.nonce, a.scope)
    if a.mode == "count":
        print(len(sel))
        return 0
    shown = sel if a.limit <= 0 else sel[:a.limit]
    for x in shown:
        print(fmt(x))
    if len(shown) < len(sel):
        print(f"      ... {len(sel) - len(shown)} more not printed")
    print(f"count={len(sel)}   (shown: {len(shown)}; metrics snapshots excluded: "
          f"{len(snaps)}; other alerts outside this selection: {len(alerts) - len(sel)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
