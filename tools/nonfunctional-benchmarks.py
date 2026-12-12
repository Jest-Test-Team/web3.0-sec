"""Run the local synthetic benchmarks and write a Markdown median report."""

import math
import platform
from pathlib import Path
import re
from statistics import median
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = 3
RUST_OPS = 1000
GO_OPS = 100
RUST_BENCH = ("cargo", "bench", "--locked", "-p", "ceg-evidence-verifier", "--bench", "verify_signed_bundle")
GO_BENCH = (
    "go", "test", "-run", "^$", "-bench", "^BenchmarkDecideHTTP$",
    f"-benchtime={GO_OPS}x", "-benchmem", "-count=1", "-timeout=2m", "./go/travelrule/service",
)
GO_UNITS = ("ns/op", "p50-ns", "p95-ns", "req/s", "B/op", "allocs/op")


def run(command, *, log=False, timeout=30):
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE, timeout=timeout)
    if log or result.returncode:
        print(result.stdout, end="", file=sys.stderr)
    result.check_returncode()
    return result.stdout.strip()


def metric(value, *, allow_zero=False):
    number = float(value)
    if not math.isfinite(number) or number < 0 or (number == 0 and not allow_zero):
        raise ValueError(f"invalid metric value: {value}")
    return number


def parse_rust(output):
    rows = [line.split() for line in output.splitlines() if line.startswith("verify_signed_bundle ")]
    if len(rows) != 1:
        raise ValueError("expected one signed-bundle result")
    _, count, elapsed, unit = rows[0]
    if int(count) != RUST_OPS or unit != "ns/op":
        raise ValueError("unexpected signed-bundle operation count or unit")
    return {"ns/op": metric(elapsed)}


def parse_go(output):
    samples = {}
    for line in output.splitlines():
        if not line.startswith("BenchmarkDecideHTTP/"):
            continue
        name, count, *columns = line.split()
        match = re.fullmatch(r"BenchmarkDecideHTTP/clients_([14])(?:-\d+)?", name)
        if match is None or int(count) != GO_OPS or len(columns) % 2:
            raise ValueError(f"unexpected HTTP result: {line}")
        clients = int(match[1])
        metrics = dict(zip(columns[1::2], columns[::2]))
        if clients in samples or len(metrics) != len(columns) // 2 or metrics.keys() != set(GO_UNITS):
            raise ValueError(f"duplicate HTTP configuration or unexpected metrics: {line}")
        samples[clients] = {
            unit: metric(value, allow_zero=unit in {"B/op", "allocs/op"})
            for unit, value in metrics.items()
        }
        if samples[clients]["p50-ns"] > samples[clients]["p95-ns"]:
            raise ValueError(f"HTTP latency percentiles out of order: {line}")
    if samples.keys() != {1, 4}:
        raise ValueError("expected HTTP benchmark results for one and four clients")
    return samples


def main():
    revision = run(("git", "rev-parse", "HEAD"))
    toolchains = [run(command) for command in (("rustc", "-V"), ("cargo", "-V"), ("go", "version"))]
    rust = []
    http = {1: [], 4: []}
    for sample in range(1, SAMPLES + 1):
        print(f"Benchmark sample {sample}/{SAMPLES}", file=sys.stderr)
        rust.append(parse_rust(run(RUST_BENCH, log=True, timeout=300)))
        for clients, result in parse_go(run(GO_BENCH, log=True, timeout=150)).items():
            http[clients].append(result)

    print("## Non-functional benchmark medians\n")
    print(f"- Commit `{revision}`")
    print(f"- Platform `{platform.system()} {platform.machine()}`")
    for version in toolchains:
        print(f"- `{version}`")
    print(f"- {SAMPLES} samples per configuration. Performance metrics are report-only.\n")
    print("| Configuration | Operations per sample | Mean ns/op | p50 ns | p95 ns | Requests/s | B/op | Allocs/op |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    rust_median = median(sample["ns/op"] for sample in rust)
    print(f"| Rust signed evidence bundle | {RUST_OPS} | {rust_median:,.2f} | — | — | — | — | — |")
    for clients, samples in http.items():
        values = " | ".join(f"{median(sample[unit] for sample in samples):,.2f}" for unit in GO_UNITS)
        label = "client" if clients == 1 else "clients"
        print(f"| Go decide HTTP ({clients} {label}) | {GO_OPS} | {values} |")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Benchmark report failed: {error}")
