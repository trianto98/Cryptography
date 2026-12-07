
import argparse
import csv
import json
import os
import platform
import random
import ssl
import statistics
import threading
import time

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

import psutil

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from benchmark_cost_calibration import (
    PASSWORD,
    make_hash,
    verify_hash,
    percentile,
    parameter_text,
)


# ==========================================
# 1. EXPERIMENT CONFIGURATION
# ==========================================

DEFAULT_CONCURRENCY = [1, 5, 10, 20, 50, 100]

DEFAULT_CONFIG_FILE = Path(
    "results_cost_calibration/selected_configs.json"
)

MIB = 1024 * 1024


# ==========================================
# 2. CSV EXPORT
# ==========================================

def write_csv(path, rows):

    if not rows:
        return

    temporary = path.with_suffix(".tmp")

    with temporary.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0].keys())
        )

        writer.writeheader()
        writer.writerows(rows)

    temporary.replace(path)


# ==========================================
# 3. STATISTICAL FUNCTIONS
# ==========================================

def describe(values):

    if not values:

        return {
            key: ""
            for key in [
                "mean", "median", "stdev",
                "min", "max", "p95", "p99"
            ]
        }

    return {
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "stdev": (
            statistics.stdev(values)
            if len(values) > 1 else ""
        ),
        "min": min(values),
        "max": max(values),
        "p95": percentile(values, 95),
        "p99": percentile(values, 99)
    }


# ==========================================
# 4. RESOURCE MONITOR
# ==========================================

class ResourceMonitor:

    def __init__(self, interval=0.01):

        self.interval = interval
        self.process = psutil.Process()
        self.stop_event = threading.Event()

        self.rss_before = (
            self.process.memory_info().rss
        )

        self.peak_rss = self.rss_before

        self.min_available_ram = (
            psutil.virtual_memory().available
        )

        self.samples = 0

        self.thread = threading.Thread(
            target=self.monitor,
            daemon=True
        )

    def sample(self):

        rss = (
            self.process.memory_info().rss
        )

        available = (
            psutil.virtual_memory().available
        )

        self.peak_rss = max(
            self.peak_rss,
            rss
        )

        self.min_available_ram = min(
            self.min_available_ram,
            available
        )

        self.samples += 1

    def monitor(self):

        while not self.stop_event.is_set():

            self.sample()

            self.stop_event.wait(
                self.interval
            )

    def start(self):

        self.thread.start()

    def stop(self):

        self.stop_event.set()
        self.thread.join()
        self.sample()

    def results(self):

        return {
            "rss_before_mib": (
                self.rss_before / MIB
            ),
            "peak_rss_mib": (
                self.peak_rss / MIB
            ),
            "peak_growth_mib": (
                max(
                    0,
                    self.peak_rss - self.rss_before
                ) / MIB
            ),
            "min_available_ram_mib": (
                self.min_available_ram / MIB
            ),
            "monitor_samples": self.samples
        }


# ==========================================
# 5. CPU UTILIZATION
# ==========================================

def calculate_system_cpu(before, after):

    total_before = sum(
        getattr(before, key, 0)
        for key in [
            "user", "nice", "system",
            "idle", "iowait", "irq",
            "softirq", "steal"
        ]
    )

    total_after = sum(
        getattr(after, key, 0)
        for key in [
            "user", "nice", "system",
            "idle", "iowait", "irq",
            "softirq", "steal"
        ]
    )

    idle_before = (
        before.idle
        + getattr(before, "iowait", 0)
    )

    idle_after = (
        after.idle
        + getattr(after, "iowait", 0)
    )

    total_delta = (
        total_after - total_before
    )

    idle_delta = (
        idle_after - idle_before
    )

    if total_delta <= 0:
        return 0.0

    return max(
        0.0,
        min(
            100.0,
            100 * (
                total_delta - idle_delta
            ) / total_delta
        )
    )


# ==========================================
# 6. LOGIN REQUEST
# ==========================================

def login_request(
    config,
    encoded,
    request_id,
    round_id,
    concurrency,
    workers,
    batch_id,
    start_event,
    arrival
):

    start_event.wait()

    arrival_ns = arrival[0]

    service_start = (
        time.perf_counter_ns()
    )

    accepted = False
    error_type = ""
    error_message = ""

    try:

        accepted = verify_hash(
            config["algorithm"],
            config["params"],
            encoded,
            PASSWORD
        )

        status = (
            "OK" if accepted
            else "VALIDATION_FAILED"
        )

    except Exception as error:

        status = "ERROR"

        error_type = (
            type(error).__name__
        )

        error_message = str(error)

    finished = time.perf_counter_ns()

    return {
        "batch_id": batch_id,
        "config": config["config"],
        "algorithm": config["algorithm"],
        "target_ms": config["target_ms"],
        "parameters": parameter_text(
            config["params"]
        ),
        "round": round_id,
        "concurrency": concurrency,
        "workers": workers,
        "request_id": request_id,
        "queue_ms": (
            service_start - arrival_ns
        ) / 1_000_000,
        "service_ms": (
            finished - service_start
        ) / 1_000_000,
        "response_ms": (
            finished - arrival_ns
        ) / 1_000_000,
        "accepted": accepted,
        "status": status,
        "error_type": error_type,
        "error_message": error_message,
        "arrival_ns": arrival_ns,
        "service_start_ns": service_start,
        "finished_ns": finished
    }


# ==========================================
# 7. SAFETY CHECK
# ==========================================

def check_available_memory(config, workers):

    available = (
        psutil.virtual_memory().available
    )

    if config["algorithm"] == "Argon2id":

        estimated = (
            config["params"]["memory_cost"]
            * 1024
            * workers
        )

    else:

        estimated = (
            workers * 16 * MIB
        )

    # Reserve at least 512 MiB of available
    # memory beyond the estimated requirement.

    reserve = 512 * MIB

    if available < estimated + reserve:

        raise RuntimeError(
            "Insufficient available memory. "
            "Close other applications or "
            "reduce --max-workers."
        )


# ==========================================
# 8. RUN ONE CONCURRENT BATCH
# ==========================================

def run_batch(
    config,
    encoded_hashes,
    concurrency,
    max_workers,
    round_id,
    batch_id,
    monitor_interval
):

    workers = min(
        concurrency,
        max_workers
    )

    check_available_memory(
        config,
        workers
    )

    start_event = threading.Event()
    arrival = [0]

    monitor = ResourceMonitor(
        monitor_interval
    )

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = []

        # Prepare a burst of requests.
        # All requests receive the same
        # simulated arrival timestamp.

        for request_id in range(
            1,
            concurrency + 1
        ):

            future = executor.submit(
                login_request,
                config,
                encoded_hashes[
                    request_id - 1
                ],
                request_id,
                round_id,
                concurrency,
                workers,
                batch_id,
                start_event,
                arrival
            )

            futures.append(future)

        monitor.start()

        system_before = psutil.cpu_times()

        cpu_start = (
            time.process_time_ns()
        )

        arrival[0] = (
            time.perf_counter_ns()
        )

        start_event.set()

        try:

            rows = [
                future.result()
                for future in futures
            ]

        finally:

            monitor.stop()

        cpu_end = (
            time.process_time_ns()
        )

        system_after = (
            psutil.cpu_times()
        )

    last_finished = max(
        row["finished_ns"]
        for row in rows
    )

    duration_ms = (
        last_finished - arrival[0]
    ) / 1_000_000

    cpu_ms = (
        cpu_end - cpu_start
    ) / 1_000_000

    successes = sum(
        row["status"] == "OK"
        for row in rows
    )

    valid = [
        row for row in rows
        if row["status"] == "OK"
    ]

    logical_cpu = (
        os.cpu_count() or 1
    )

    process_cpu_percent = (
        cpu_ms / duration_ms * 100
    )

    batch = {
        "batch_id": batch_id,
        "config": config["config"],
        "algorithm": config["algorithm"],
        "target_ms": config["target_ms"],
        "parameters": parameter_text(
            config["params"]
        ),
        "round": round_id,
        "concurrency": concurrency,
        "workers": workers,
        "requests": len(rows),
        "successes": successes,
        "failures": (
            len(rows) - successes
        ),
        "success_rate_percent": (
            successes / len(rows) * 100
        ),
        "batch_duration_ms": duration_ms,
        "throughput_per_sec": (
            successes
            / (duration_ms / 1000)
        ),
        "cpu_time_ms": cpu_ms,
        "process_cpu_percent": (
            process_cpu_percent
        ),
        "process_cpu_normalized_percent": (
            process_cpu_percent
            / logical_cpu
        ),
        "system_cpu_percent": (
            calculate_system_cpu(
                system_before,
                system_after
            )
        ),
        **monitor.results()
    }

    for metric in [
        "queue_ms",
        "service_ms",
        "response_ms"
    ]:

        stats = describe([
            row[metric]
            for row in valid
        ])

        for key, value in stats.items():

            batch[
                f"{metric}_{key}"
            ] = value

    return rows, batch


# ==========================================
# 9. SUMMARY BY CONFIGURATION
# ==========================================

def summarize(
    request_rows,
    batch_rows
):

    requests_by_group = defaultdict(list)

    batches_by_group = defaultdict(list)

    for row in request_rows:

        key = (
            row["config"],
            row["concurrency"]
        )

        requests_by_group[key].append(row)

    for row in batch_rows:

        key = (
            row["config"],
            row["concurrency"]
        )

        batches_by_group[key].append(row)

    summary = []

    for key, requests in sorted(
        requests_by_group.items()
    ):

        batches = batches_by_group[key]

        valid = [

            row for row in requests

            if row["status"] == "OK"
        ]

        first = requests[0]

        item = {
            "config": first["config"],
            "algorithm": first["algorithm"],
            "target_ms": first["target_ms"],
            "parameters": first["parameters"],
            "concurrency": first["concurrency"],
            "workers": first["workers"],
            "rounds": len(batches),
            "requests": len(requests),
            "successes": len(valid),
            "failures": (
                len(requests) - len(valid)
            ),
            "success_rate_percent": (
                len(valid)
                / len(requests)
                * 100
            )
        }

        # Latency statistics pool all successful
        # requests from the independent rounds.

        for metric in [
            "queue_ms",
            "service_ms",
            "response_ms"
        ]:

            stats = describe([
                row[metric]
                for row in valid
            ])

            for label, value in stats.items():

                item[
                    f"{metric}_{label}"
                ] = value

        # Resource and throughput statistics
        # are computed across batch-level values.

        for metric in [
            "batch_duration_ms",
            "throughput_per_sec",
            "cpu_time_ms",
            "process_cpu_percent",
            "process_cpu_normalized_percent",
            "system_cpu_percent",
            "rss_before_mib",
            "peak_rss_mib",
            "peak_growth_mib",
            "min_available_ram_mib"
        ]:

            stats = describe([
                row[metric]
                for row in batches
            ])

            for label, value in stats.items():

                item[
                    f"{metric}_{label}"
                ] = value

        item["aggregate_throughput_per_sec"] = (

            len(valid)

            / (
                sum(
                    row["batch_duration_ms"]
                    for row in batches
                ) / 1000
            )
        )

        summary.append(item)

    return summary


# ==========================================
# 10. SCALING COMPARISON
# ==========================================

def add_scaling_metrics(summary):

    references = {

        row["config"]: row

        for row in summary

        if row["concurrency"] == 1
    }

    for row in summary:

        reference = references.get(
            row["config"]
        )

        row["response_slowdown_ratio"] = ""
        row["throughput_scaling_ratio"] = ""

        if not reference:
            continue

        current = row[
            "response_ms_median"
        ]

        baseline = reference[
            "response_ms_median"
        ]

        if (
            current != ""
            and baseline != ""
            and baseline > 0
        ):

            row["response_slowdown_ratio"] = (
                current / baseline
            )

        baseline_throughput = reference[
            "aggregate_throughput_per_sec"
        ]

        if baseline_throughput > 0:

            row["throughput_scaling_ratio"] = (

                row[
                    "aggregate_throughput_per_sec"
                ]

                / baseline_throughput
            )

    return summary


# ==========================================
# 11. CHART GENERATION
# ==========================================

def plot_metric(
    summary,
    metric,
    title,
    ylabel,
    path
):

    targets = sorted({
        row["target_ms"]
        for row in summary
    })

    fig, axes = plt.subplots(
        1,
        len(targets),
        figsize=(6 * len(targets), 5),
        squeeze=False
    )

    for index, target in enumerate(
        targets
    ):

        ax = axes[0][index]

        target_rows = [

            row for row in summary

            if row["target_ms"] == target
        ]

        configurations = sorted({

            row["config"]
            for row in target_rows
        })

        for code in configurations:

            group = sorted(

                [
                    row for row in target_rows

                    if row["config"] == code
                    and row[metric] != ""
                ],

                key=lambda row: (
                    row["concurrency"]
                )
            )

            if not group:
                continue

            ax.plot(

                [
                    row["concurrency"]
                    for row in group
                ],

                [
                    row[metric]
                    for row in group
                ],

                marker="o",
                label=group[0]["algorithm"]
            )

        ax.set_title(
            f"Target {target} ms"
        )

        ax.set_xlabel(
            "Concurrent requests"
        )

        ax.set_ylabel(ylabel)

        ax.grid(
            True,
            alpha=0.3
        )

        ax.legend(
            fontsize=8
        )

    fig.suptitle(title)

    fig.tight_layout()

    fig.savefig(
        path,
        dpi=200
    )

    plt.close(fig)


# ==========================================
# 12. ENVIRONMENT METADATA
# ==========================================

def get_environment(args):

    cpu = platform.processor()

    cpuinfo = Path("/proc/cpuinfo")

    if cpuinfo.exists():

        cpu = next(
            (
                line.split(":", 1)[1].strip()

                for line in cpuinfo.read_text().splitlines()

                if line.startswith("model name")
            ),
            cpu
        )

    return {
        "experiment": "Concurrent login benchmark",
        "start": datetime.now().astimezone().isoformat(),
        "os": platform.platform(),
        "cpu": cpu,
        "architecture": platform.machine(),
        "logical_cpu": os.cpu_count(),
        "ram_bytes": psutil.virtual_memory().total,
        "python": platform.python_version(),
        "openssl": ssl.OPENSSL_VERSION,
        "libraries": {

            name: version(name)

            for name in [
                "argon2-cffi",
                "bcrypt",
                "matplotlib",
                "psutil"
            ]
        },
        "config_file": str(
            args.configs.resolve()
        ),
        "concurrency_levels": args.concurrency,
        "rounds": args.rounds,
        "max_workers": args.max_workers,
        "random_seed": args.seed,
        "execution_order": "Randomized blocks",
        "resource_monitor_interval_ms": (
            args.monitor_ms
        ),
        "workload": (
            "Burst requests with bounded thread pool"
        ),
        "password_length_bytes": len(PASSWORD),
        "password_type": "Synthetic",
        "authentication_type": "Correct password",
        "timeout_enabled": False,
        "login_delay_enabled": False,
        "rss_method": (
            "Process RSS sampled periodically "
            "during each batch"
        ),
        "cpu_percent_before": psutil.cpu_percent(
            interval=1
        )
    }


# ==========================================
# 13. MAIN PROGRAM
# ==========================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--configs",
        type=Path,
        default=DEFAULT_CONFIG_FILE
    )

    parser.add_argument(
        "--targets",
        type=int,
        nargs="+",
        default=None
    )

    parser.add_argument(
        "--concurrency",
        type=int,
        nargs="+",
        default=DEFAULT_CONCURRENCY
    )

    parser.add_argument(
        "--rounds",
        type=int,
        default=3
    )

    parser.add_argument(
        "--max-workers",
        type=int,
        default=8
    )

    parser.add_argument(
        "--monitor-ms",
        type=float,
        default=10
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=2026
    )

    parser.add_argument(
        "--out",
        type=Path,
        default=Path(
            "results_concurrent_login"
        )
    )

    args = parser.parse_args()

    if not args.configs.is_file():

        parser.error(
            "Calibration configuration file "
            "not found"
        )

    if (
        args.rounds < 1
        or args.max_workers < 1
        or args.monitor_ms <= 0
        or any(
            value < 1
            for value in args.concurrency
        )
    ):

        parser.error(
            "All experiment arguments "
            "must be positive"
        )

    if len(set(args.concurrency)) != len(
        args.concurrency
    ):

        parser.error(
            "Duplicate concurrency levels"
        )

    if (
        args.out.exists()
        and any(args.out.iterdir())
    ):

        parser.error(
            "Output directory is not empty"
        )

    args.out.mkdir(
        parents=True,
        exist_ok=True
    )

    configurations = json.loads(
        args.configs.read_text()
    )

    if args.targets:

        configurations = [

            config for config in configurations

            if config["target_ms"]
            in args.targets
        ]

    if not configurations:

        parser.error(
            "No matching configurations"
        )

    rng = random.Random(args.seed)

    environment = get_environment(args)

    environment["selected_configurations"] = (
        configurations
    )

    environment["status"] = "RUNNING"

    metadata_path = (
        args.out / "concurrent_environment.json"
    )

    metadata_path.write_text(
        json.dumps(
            environment,
            indent=2
        ),
        encoding="utf-8"
    )

    (
        args.out / "selected_configs_used.json"
    ).write_text(
        json.dumps(
            configurations,
            indent=2
        ),
        encoding="utf-8"
    )

    total_batches = (

        len(configurations)
        * len(args.concurrency)
        * args.rounds
    )

    total_requests = (

        len(configurations)
        * sum(args.concurrency)
        * args.rounds
    )

    print("=" * 68)
    print("CONCURRENT LOGIN BENCHMARK")
    print("=" * 68)

    print(
        f"Configurations : "
        f"{len(configurations)}"
    )

    print(
        f"Concurrency    : "
        f"{args.concurrency}"
    )

    print(
        f"Max workers    : "
        f"{args.max_workers}"
    )

    print(
        f"Rounds         : "
        f"{args.rounds}"
    )

    print(
        f"Total batches  : "
        f"{total_batches}"
    )

    print(
        f"Total requests : "
        f"{total_requests}"
    )

    # --------------------------------------
    # STAGE 1: PREPARE TEST ACCOUNTS
    # --------------------------------------

    print(
        "\n[1] Preparing synthetic accounts...",
        flush=True
    )

    max_accounts = max(
        args.concurrency
    )

    encoded_hashes = {}

    for config in configurations:

        code = config["config"]

        encoded_hashes[code] = [

            make_hash(
                config["algorithm"],
                config["params"],
                PASSWORD
            )

            for _ in range(max_accounts)
        ]

        if len(set(
            encoded_hashes[code]
        )) != max_accounts:

            raise RuntimeError(
                f"Duplicate hashes: {code}"
            )

        print(
            f"  {code}: "
            f"{max_accounts} accounts prepared",
            flush=True
        )

    # Hash generation above is excluded
    # from measured login response times.

    # --------------------------------------
    # STAGE 2: WARM-UP
    # --------------------------------------

    print(
        "\n[2] Running warm-up...",
        flush=True
    )

    warmup_rows = []

    for config in configurations:

        start = time.perf_counter_ns()

        accepted = verify_hash(
            config["algorithm"],
            config["params"],
            encoded_hashes[
                config["config"]
            ][0],
            PASSWORD
        )

        elapsed = (
            time.perf_counter_ns() - start
        ) / 1_000_000

        warmup_rows.append({
            "config": config["config"],
            "verify_ms": elapsed,
            "accepted": accepted
        })

        if not accepted:

            raise RuntimeError(
                "Warm-up failed"
            )

    write_csv(
        args.out / "warmup_results.csv",
        warmup_rows
    )

    print("[OK] Warm-up completed")

    # --------------------------------------
    # STAGE 3: CONCURRENT BENCHMARK
    # --------------------------------------

    print(
        "\n[3] Running concurrent benchmark...",
        flush=True
    )

    request_rows = []
    batch_rows = []

    batch_id = 0

    combinations = [

        (config, concurrency)

        for config in configurations

        for concurrency in args.concurrency
    ]

    for round_id in range(
        1,
        args.rounds + 1
    ):

        block = combinations.copy()

        rng.shuffle(block)

        for config, concurrency in block:

            batch_id += 1

            print(

                f"[{batch_id}/{total_batches}] "

                f"{config['config']} "

                f"| Round {round_id} "

                f"| Requests {concurrency} ",

                end="",
                flush=True
            )

            rows, batch = run_batch(
                config=config,
                encoded_hashes=encoded_hashes[
                    config["config"]
                ],
                concurrency=concurrency,
                max_workers=args.max_workers,
                round_id=round_id,
                batch_id=batch_id,
                monitor_interval=(
                    args.monitor_ms / 1000
                )
            )

            request_rows.extend(rows)

            batch_rows.append(batch)

            write_csv(
                args.out / "concurrent_request_raw.csv",
                request_rows
            )

            write_csv(
                args.out / "concurrent_batch_raw.csv",
                batch_rows
            )

            print(
                f"| OK {batch['successes']} "
                f"| Throughput "
                f"{batch['throughput_per_sec']:.2f}/s",
                flush=True
            )

            # Brief interval between batches.
            # Excluded from response times.

            time.sleep(0.5)

    # --------------------------------------
    # STAGE 4: STATISTICS
    # --------------------------------------

    print(
        "\n[4] Calculating statistics...",
        flush=True
    )

    summary = summarize(
        request_rows,
        batch_rows
    )

    summary = add_scaling_metrics(
        summary
    )

    write_csv(
        args.out / "concurrent_summary.csv",
        summary
    )

    errors = [

        row for row in request_rows

        if row["status"] != "OK"
    ]

    with (
        args.out / "concurrent_errors.csv"
    ).open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(
                request_rows[0].keys()
            )
        )

        writer.writeheader()

        writer.writerows(errors)

    # --------------------------------------
    # STAGE 5: CHARTS
    # --------------------------------------

    print(
        "\n[5] Generating charts...",
        flush=True
    )

    chart_specs = [
        (
            "response_ms_median",
            "Median Login Response Time",
            "Time (ms)",
            "chart_response_median.png"
        ),
        (
            "response_ms_p95",
            "P95 Login Response Time",
            "Time (ms)",
            "chart_response_p95.png"
        ),
        (
            "response_ms_p99",
            "P99 Login Response Time",
            "Time (ms)",
            "chart_response_p99.png"
        ),
        (
            "queue_ms_median",
            "Median Queue Time",
            "Time (ms)",
            "chart_queue_time.png"
        ),
        (
            "service_ms_median",
            "Median Verification Service Time",
            "Time (ms)",
            "chart_service_time.png"
        ),
        (
            "aggregate_throughput_per_sec",
            "Authentication Throughput",
            "Requests per second",
            "chart_throughput.png"
        ),
        (
            "system_cpu_percent_median",
            "System CPU Utilization",
            "CPU (%)",
            "chart_cpu_utilization.png"
        ),
        (
            "peak_rss_mib_median",
            "Process Peak RSS",
            "Memory (MiB)",
            "chart_peak_rss.png"
        ),
        (
            "peak_growth_mib_median",
            "Process Peak RSS Growth",
            "Memory (MiB)",
            "chart_memory_growth.png"
        )
    ]

    for metric, title, ylabel, filename in chart_specs:

        plot_metric(
            summary,
            metric,
            title,
            ylabel,
            args.out / filename
        )

    # --------------------------------------
    # STAGE 6: FINAL REPORT
    # --------------------------------------

    successes = sum(

        row["status"] == "OK"

        for row in request_rows
    )

    environment.update({
        "end": datetime.now().astimezone().isoformat(),
        "status": "COMPLETED",
        "configurations": len(configurations),
        "expected_batches": total_batches,
        "actual_batches": len(batch_rows),
        "expected_requests": total_requests,
        "actual_requests": len(request_rows),
        "successful_requests": successes,
        "failed_requests": (
            len(request_rows) - successes
        ),
        "summary_groups": len(summary),
        "charts": len(chart_specs)
    })

    metadata_path.write_text(
        json.dumps(
            environment,
            indent=2
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 68)
    print("EXPERIMENT COMPLETED")
    print("=" * 68)

    for label, key in [
        ("Configurations", "configurations"),
        ("Expected batches", "expected_batches"),
        ("Actual batches", "actual_batches"),
        ("Expected requests", "expected_requests"),
        ("Actual requests", "actual_requests"),
        ("Successful requests", "successful_requests"),
        ("Failed requests", "failed_requests"),
        ("Summary groups", "summary_groups"),
        ("Charts", "charts")
    ]:

        print(
            f"{label:<24}: "
            f"{environment[key]}"
        )

    print(
        f"{'Output directory':<24}: "
        f"{args.out.resolve()}"
    )

    print("=" * 68)

    if (
        environment["failed_requests"]
        or len(request_rows) != total_requests
        or len(batch_rows) != total_batches
    ):

        raise SystemExit(1)


if __name__ == "__main__":

    main()
