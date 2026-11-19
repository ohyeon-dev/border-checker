"""Measure how long one policy evaluation takes on this machine.

Usage (from the backend folder):

    python scripts/benchmark.py            # normal run (files cached)
    python scripts/benchmark.py --cold     # re-read the pack files every time

What is timed: the same work the ``POST /api/v1/evaluate`` endpoint does after
the request is parsed - load the input schema, merge and validate the inputs,
load the policy pack, evaluate every rule and build the explanation. HTTP and
JSON serialisation are not included.

The numbers depend on the machine, so quote them together with the machine
and the command used.
"""

import argparse
import statistics
import time

from _common import configure_output, load_all_scenarios

from app.services.evaluation_service import evaluate_rules
from app.services.pack_loader import load_pack
from app.services.request_merge_service import build_merged_input_from_request

try:  # not available in older versions of this project
    from app.services.file_loader import clear_file_cache
except ImportError:  # pragma: no cover
    clear_file_cache = None


def evaluate_once(scenario) -> None:
    merged = build_merged_input_from_request(
        pack_id=scenario["pack_id"],
        aws_data=scenario["aws_data"],
        policy_data=scenario["policy_data"],
    )
    evaluate_rules(merged, load_pack(scenario["pack_id"]))


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=300, help="timed runs per scenario")
    parser.add_argument("--cold", action="store_true", help="clear the file cache before every run")
    parser.add_argument("--pack", default=None, help="only benchmark this pack id")
    args = parser.parse_args()

    if args.cold and clear_file_cache is None:
        print("This version has no file cache; every run is already a cold run.")

    scenarios = [s for s in load_all_scenarios() if args.pack in (None, s["pack_id"])]
    by_pack = {}

    for scenario in scenarios:
        for _ in range(20):  # warm-up
            evaluate_once(scenario)
        for _ in range(args.iterations):
            if args.cold and clear_file_cache is not None:
                clear_file_cache()
            started = time.perf_counter()
            evaluate_once(scenario)
            by_pack.setdefault(scenario["pack_id"], []).append(
                (time.perf_counter() - started) * 1000
            )

    mode = "cold (files re-read every run)" if args.cold else "warm"
    print(f"mode: {mode}, {args.iterations} runs per scenario\n")
    print("| pack | scenarios | runs | median ms | p95 ms |")
    print("|---|---|---|---|---|")
    everything = []
    for pack_id, samples in by_pack.items():
        everything.extend(samples)
        samples.sort()
        count = sum(1 for s in scenarios if s["pack_id"] == pack_id)
        print(
            f"| {pack_id} | {count} | {len(samples)} | {statistics.median(samples):.3f} | "
            f"{samples[int(len(samples) * 0.95) - 1]:.3f} |"
        )
    everything.sort()
    print(
        f"| all | {len(scenarios)} | {len(everything)} | {statistics.median(everything):.3f} | "
        f"{everything[int(len(everything) * 0.95) - 1]:.3f} |"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
