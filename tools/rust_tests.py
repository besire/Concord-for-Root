"""Run every Rust unit test in a separate process, concurrently and shuffled.

This supplements cargo test. A suite that exercises inherited flock leases
must also run without unrelated fork/exec windows in the test process.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from random import Random
import subprocess


ROOT = Path(__file__).resolve().parents[1]
# Explicit names avoid counting the in-memory config tests as the TLS and
# real core integration tests. See TESTING.md for the original case names.
PORTS = {
    "network::tests::batch::readback_order",
    "network::tests::batch::readback_partial_removal",
    "network::tests::identity::access_plan",
    "network::tests::rules::conflict_detection",
    "network::tests::journal::rollback_every_step",
    "network::tests::journal::interrupted_cleanup",
    "config::profile::tests::generated_config",
    "config::profile::tests::reject_unsupported_input",
    "subscription::schemes::download_scheme",
    "config::profile::tests::aliased_import_options",
    "network::tests::identity::guard_access_requires_explicit_scope",
    "network::protection::tests::guard_readback_and_teardown",
    "network::protection::tests::guard_atomic_failure_and_reboot",
    "recovery::tests::recovery_budget_and_cancellation",
    "network::tests::rules::journal_filters",
    "settings::tests::prepared_settings_recovery",
    "subscription::tests::lifecycle::subscription_overrides",
    "core::probe::tests::probe_requires_direct_loopback",
    "query::tests::category_redaction",
    "subscription::tests::local_https",
    "subscription::tests::lifecycle::subscription_lifecycle",
}


def inventory():
    results = subprocess.check_output(
        ["cargo", "test", "--frozen", "--no-run", "--message-format=json"],
        text=True,
    )
    cases = []
    for row in results.splitlines():
        entry = json.loads(row)
        if entry["reason"] != "compiler-artifact" or not entry["profile"]["test"]:
            continue
        program = entry["executable"]
        if not program:
            continue
        listing = subprocess.check_output(
            [program, "--list", "--format", "terse"], text=True
        )
        for line in listing.splitlines():
            name, kind = line.rsplit(": ", 1)
            assert kind == "test" and name
            cases.append((program, name))
    assert len(cases) == len(set(cases)) and len(cases) >= 89
    missing = PORTS.difference(name for _, name in cases)
    assert len(PORTS) == 21 and not missing, missing
    return cases


def run(case):
    program, name = case
    result = subprocess.run(
        [program, "--exact", name],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if result.returncode or "1 passed; 0 failed; 0 ignored;" not in result.stdout:
        raise AssertionError((name, result.stdout))
    return case


def main():
    if not __debug__:
        raise RuntimeError("Python assertions must be enabled")
    os.chdir(ROOT / "controller")
    assert os.access(os.environ["CFR_TEST_CORE"], os.X_OK)
    cases = inventory()
    for seed in (0xF21707D, 0xE03374F):
        Random(seed).shuffle(cases)
        with ThreadPoolExecutor(max_workers=16) as executor:
            verified = list(executor.map(run, cases))
        assert verified == cases
        print(
            f"PASS {len(verified)} isolated Rust tests, 21 legacy cases, no ignored tests, seed {seed:x}",
            flush=True,
        )


if __name__ == "__main__":
    main()
