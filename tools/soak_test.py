"""Bounded ARM64 soak in the disposable network_test namespaces.

    python3 -B -u tools/soak_test.py --seconds 3600 --interval 5 --cycles 3 --switches 10

Requires the same WSL user mapping, CFR_BUILD and CFR_XTABLES as network_test.py.
All timings and /proc samples are from emulation, never from a phone.
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from network_test import (
    app,
    core_pid,
    enter,
    handoff_path,
    isolated,
    nodes,
    other,
    request,
    request6,
    selected,
    supervisor_pid,
    upstream,
)


def options(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=120, help="final cycle duration")
    parser.add_argument("--interval", type=int, help="probe interval in seconds (5)")
    parser.add_argument("--cycles", type=int, default=3, help="start/stop pairs")
    parser.add_argument(
        "--protected",
        action="store_true",
        help="enable dual-stack, whitelist protection, authenticated mixed port and bounded restart",
    )
    parser.add_argument(
        "--idle",
        type=int,
        default=0,
        help="optional silent drain in seconds after probes (315 checks UDP fd release)",
    )
    parser.add_argument(
        "--switches", type=int, help="route changes in final cycle (10)"
    )
    opt = parser.parse_args(argv)
    if not 1 <= opt.seconds <= 7 * 86400:
        parser.error("--seconds must be 1 to 604800")
    if opt.interval is None:
        opt.interval = min(5, opt.seconds)
    if not 1 <= opt.interval <= min(opt.seconds, 300):
        parser.error("--interval must be 1 to 300 and no longer than the run")
    if not 1 <= opt.cycles <= 100:
        parser.error("--cycles must be 1 to 100")
    if not 0 <= opt.idle <= 1800:
        parser.error("--idle must be 0 to 1800")
    opt.intervals = (opt.seconds + opt.interval - 1) // opt.interval
    if opt.intervals > 150000:
        parser.error("increase --interval to keep at most 150000 intervals")
    if opt.switches is None:
        opt.switches = min(10, opt.intervals)
    if not 0 <= opt.switches <= min(1000, opt.intervals):
        parser.error("--switches must be 0 to 1000 and at most one per interval")
    return opt


def processes():
    # This Python runner is PID 1. Reap exited, reparented helpers as a real
    # init would, without consuming the echo peer's exit or a live process.
    assert os.getpid() == 1
    result = {}
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = path.read_text().split()
        except FileNotFoundError:
            continue
        if fields[1] not in ("(ctl)", "(concord)"):
            continue
        pid = int(fields[0])
        if fields[2] == "Z" and fields[3] == "1":
            os.waitpid(pid, os.WNOHANG)
            continue
        result[pid] = fields
    return result


def wait_stopped():
    deadline = time.monotonic() + 3
    while live := processes():
        if time.monotonic() >= deadline:
            raise AssertionError(("processes after stop", list(live)))
        time.sleep(0.05)


def readers(home):
    core = core_pid(home)
    supervisor = supervisor_pid(core)
    roles = {core: "core", supervisor: "supervisor"}
    members = processes()
    for pid, stat in members.items():
        if pid not in roles:
            assert stat[1] == "(ctl)" and int(stat[3]) == supervisor
            assert b"guardian" in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            roles[pid] = "guardian"
    assert set(members) == set(roles)
    assert sorted(roles.values()) == ["core", "guardian", "supervisor"]
    resources = {}

    def collect():
        current = processes()
        assert set(current) == set(members), ("process set changed", current.keys())
        for pid, label in roles.items():
            stat = current[pid]
            first = members[pid]
            assert stat[21] == first[21] and stat[2] != "Z", (pid, "process replaced")
            proc = Path(f"/proc/{pid}")
            status = (proc / "status").read_text().splitlines()
            rss = next(int(s.split()[1]) for s in status if s.startswith("VmRSS:"))
            sample = {
                "rss_kib": rss,
                "fds": len(os.listdir(proc / "fd")),
                "threads": int(stat[19]),
            }
            row = resources.setdefault(label, {"first": sample, "peak": sample})
            row["peak"] = {k: max(v, row["peak"][k]) for k, v in sample.items()}
            row["last"] = sample
            ticks = sum(int(stat[i]) - int(first[i]) for i in (13, 14))
            row["cpu_s"] = round(ticks / os.sysconf("SC_CLK_TCK"), 3)
        # Return a snapshot, so collecting after an idle period cannot change
        # the active window's final sample or CPU time.
        return {label: dict(row) for label, row in resources.items()}

    return collect


def summarize(samples):
    ordered = sorted(samples)
    count = len(ordered)
    return {
        "ok": count,
        **{
            f"p{percent}": round(ordered[(percent * count - 1) // 100], 3)
            for percent in (50, 95, 99)
        },
        "max": round(ordered[-1], 3),
    }


def drain(seconds, collect, active, dual):
    # Each fresh SOCKS UDP association can retain its own sockets. Concord's
    # tunnel/src/udp/idle.rs sets 300 s for our ordinary UDP port 32001.
    # Keep this window silent: even a health probe creates another flow.
    print(f"SOAK idle_s={seconds}, pausing probes before descriptor check", flush=True)
    start = time.monotonic()
    time.sleep(seconds)
    idle = collect()
    elapsed = time.monotonic() - start
    first = active["core"]["first"]["fds"]
    before = active["core"]["last"]["fds"]
    after = idle["core"]["last"]["fds"]
    print(
        f"SOAK core fds first={first} before_idle={before} after_idle={after}",
        flush=True,
    )
    if seconds >= 315:
        assert after <= first, (
            "core descriptors after UDP drain",
            first,
            before,
            after,
        )
    resume = time.monotonic()
    request(selected, True, True, node=True, quiet=True)
    request(other, False, False, quiet=True)
    if dual:
        request6(selected, True, node=True, quiet=True)
        request6(other, False, quiet=True)
    return {
        "elapsed_s": round(elapsed, 3),
        "resume_probes": 12 if dual else 8,
        "resume_ms": round((time.monotonic() - resume) * 1000, 3),
        "emulator_processes": {
            key: {
                **value["last"],
                "cpu_s": round(value["cpu_s"] - active[key]["cpu_s"], 3),
            }
            for key, value in idle.items()
        },
    }


def sustained(home, opt):
    # No ctl requests in the measured window. Both UIDs must finish every
    # TCP/UDP pair and both kinds of DNS request, including right after a switch.
    collect = readers(home)
    timings = {}
    changes = []
    max_gap = 0
    with handoff_path() as switch:
        if opt.switches:
            switch(True)
        started = last = last_print = time.monotonic()
        for index in range(opt.intervals + 1):
            due = started + min(index * opt.interval, opt.seconds)
            time.sleep(max(0, due - time.monotonic()))
            sample_start = time.monotonic()
            max_gap = max(max_gap, sample_start - last)
            last = sample_start
            change = index * opt.switches // opt.intervals > len(changes)
            if change:
                switch(len(changes) % 2 == 1)
            for label, uid, proxy in (
                ("selected", selected, True),
                ("control", other, False),
            ):
                try:
                    sample = request(uid, proxy, proxy, node=proxy, quiet=True)
                    if opt.protected:
                        sample.update(request6(uid, proxy, node=proxy, quiet=True))
                except (OSError, AssertionError) as e:
                    raise AssertionError(
                        (
                            label,
                            "failed round",
                            index + 1,
                            "after seconds",
                            sample_start - started,
                        )
                    ) from e
                for key, value in sample.items():
                    timings.setdefault(f"{label}.{key}", []).append(value)
            if change:
                changes.append((time.monotonic() - sample_start) * 1000)
            resources = collect()
            now = time.monotonic()
            if now - last_print >= 300 or index in (0, opt.intervals):
                print(
                    "SOAK",
                    f"elapsed_s={now - started:.1f}",
                    f"rounds={index + 1}",
                    f"switches={len(changes)}",
                    "core",
                    resources["core"]["last"],
                    flush=True,
                )
                last_print = now
    assert len(changes) == opt.switches
    assert len(timings) == (12 if opt.protected else 8) and all(
        len(v) == opt.intervals + 1 for v in timings.values()
    )
    result = {
        "elapsed_s": round(now - started, 3),
        "protected": opt.protected,
        "max_round_gap_s": round(max_gap, 3),
        "rounds": opt.intervals + 1,
        "probes_ok": sum(map(len, timings.values())),
        "latency_ms": {key: summarize(v) for key, v in timings.items()},
        "route_change_through_all_probes_ms": summarize(changes) if changes else None,
        "emulator_processes": resources,
    }
    if opt.idle:
        result["idle"] = drain(opt.idle, collect, resources, opt.protected)
    return result


def test(d, opt):
    with isolated(d) as (runtime, snapshot, *_):
        run, send, _, _, home, _, _ = runtime
        initial = snapshot()
        plan = {
            "network": "apps",
            "enabled": True,
            "mode": "include",
            "allow": [app["package"]],
            "deny": ["test.concord.control"],
            "dns": app["dns"],
        }
        send("import", nodes)
        if opt.protected:
            plan.update(ipv6=True, protect=True)
            send("preferences", json.dumps({"autoRestart": True, "privateProxy": True}))
        send("access", json.dumps(plan))
        start_ms, stop_ms = [], []
        for cycle in range(1, opt.cycles + 1):
            started = time.monotonic()
            state = run("start")
            start_ms.append((time.monotonic() - started) * 1000)
            try:
                assert (
                    state["running"]
                    and state["enabled"]
                    and state["capture"]["count"] == 1
                )
                if cycle == 1:
                    state = send("choose", json.dumps({"group": "PROXY", "name": "B"}))
                assert state["group"]["now"] == "B"
                if opt.protected:
                    assert state["protection"] == {"count": 1, "blocked": False}
                    request6(selected, True, node=True)
                    request6(other, False)
                request(selected, True, True, node=True, quiet=True)
                request(other, False, False, quiet=True)
                upstream(selected, True)
                upstream(other, False)
                if cycle == opt.cycles:
                    active = snapshot()
                    results = sustained(home, opt)
                    assert snapshot() == active
                    upstream(selected, True)
                    upstream(other, False)
            finally:
                started = time.monotonic()
                stopped = run("stop")
                stop_ms.append((time.monotonic() - started) * 1000)
            wait_stopped()
            assert not stopped["enabled"] and not stopped["running"]
            assert snapshot() == initial
            for filename in (
                "capture.json",
                "control.sock",
                "enabled",
                "started",
                "protection.json",
                "protection.next",
                "recovering.json",
            ):
                assert not (home / filename).exists(), filename
            request(selected, False, False, quiet=True)
            request(other, False, False, quiet=True)
            print(
                f"PASS cycle {cycle}/{opt.cycles}, no managed processes or network changes"
            )
        results.update(
            cycles=opt.cycles, start_ms=summarize(start_ms), stop_ms=summarize(stop_ms)
        )
        print("SOAK_SUMMARY", json.dumps(results, sort_keys=True), flush=True)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "inside":
        test(Path(sys.argv[2]), options(sys.argv[3:]))
    else:
        options(sys.argv[1:])
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__, sys.argv[1:])
