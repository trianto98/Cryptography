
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
    WRONG_PASSWORD,
    make_hash,
    verify_hash,
    parameter_text,
)

from benchmark_concurrent_login import (
    ResourceMonitor,
    calculate_system_cpu,
    check_available_memory,
    describe,
    write_csv,
)


# ==========================================
# 1. EXPERIMENT CONFIGURATION
# ==========================================

SCENARIOS = [
    {
        "code": "T01",
        "description": "No timeout or delay",
        "timeout_ms": None,
        "delay_ms": 0
    },
    {
        "code": "T02",
        "description": "Wrong password delay 500 ms",
        "timeout_ms": None,
        "delay_ms": 500
    },
    {
        "code": "T03",
        "description": "Response deadline 500 ms",
        "timeout_ms": 500,
        "delay_ms": 0
    },
    {
        "code": "T04",
        "description": "Response deadline 1000 ms",
        "timeout_ms": 1000,
        "delay_ms": 0
    }
]

DEFAULT_CONCURRENCY = [1, 5, 20]

DEFAULT_CONFIG_FILE = Path(
    "results_cost_calibration/selected_configs.json"
)


# ==========================================
# 2. LOGIN REQUEST
# ==========================================

def login_request(
    config,
    scenario,
    encoded,
    expected_correct,
    request_id,
    batch_id,
    round_id,
    concurrency,
    workers,
    start_event,
    arrival
):

    start_event.wait()

    arrival_ns = arrival[0]

    service_start = time.perf_counter_ns()

    timeout_ms = scenario["timeout_ms"]
    delay_ms = scenario["delay_ms"]

    password = (
        PASSWORD
        if expected_correct
        else WRONG_PASSWORD
    )

    accepted = False
    error_type = ""
    error_message = ""
    actual_delay_ms = 0.0

    hash_start = time.perf_counter_ns()

    try:

        accepted = verify_hash(
            config["algorithm"],
            config["params"],
            encoded,
            password
        )

        hash_end = time.perf_counter_ns()

        validation_passed = (
            accepted == expected_correct
        )

        server_status = (
            "ACCEPTED" if accepted
            else "REJECTED"
        )

        # Apply delay only after a rejected login.
        # The worker remains occupied during sleep.

        if (
            validation_passed
            and not accepted
            and delay_ms > 0
        ):

            delay_start = time.perf_counter_ns()

            time.sleep(delay_ms / 1000)

            actual_delay_ms = (
                time.perf_counter_ns()
                - delay_start
            ) / 1_000_000

        status = (
            "OK"
            if validation_passed
            else "VALIDATION_FAILED"
        )

    except Exception as error:

        hash_end = time.perf_counter_ns()

        validation_passed = False
        server_status = "ERROR"
        status = "ERROR"
        error_type = type(error).__name__
        error_message = str(error)

    finished = time.perf_counter_ns()

    queue_ms = (
        service_start - arrival_ns
    ) / 1_000_000

    hash_ms = (
        hash_end - hash_start
    ) / 1_000_000

    service_ms = (
        finished - service_start
    ) / 1_000_000

    server_response_ms = (
        finished - arrival_ns
    ) / 1_000_000

    # Model the client-side deadline.
    # Server work continues to completion.

    timed_out = (
        timeout_ms is not None
        and server_response_ms > timeout_ms
    )

    if timed_out:

        client_status = "TIMEOUT"

        client_response_ms = float(
            timeout_ms
        )

        work_after_deadline_ms = (
            server_response_ms
            - timeout_ms
        )

    else:

        client_status = server_status

        client_response_ms = (
            server_response_ms
        )

        work_after_deadline_ms = 0.0

    deadline_before_service = (
        timeout_ms is not None
        and queue_ms >= timeout_ms
    )

    if timeout_ms is not None:

        verification_after_deadline_ms = (
            max(
                0.0,
                (
                    hash_end
                    - max(
                        hash_start,
                        arrival_ns
                        + timeout_ms * 1_000_000
                    )
                ) / 1_000_000
            )
        )

    else:

        verification_after_deadline_ms = 0.0

    return {
        "batch_id": batch_id,
        "config": config["config"],
        "algorithm": config["algorithm"],
        "target_ms": config["target_ms"],
        "parameters": parameter_text(
            config["params"]
        ),
        "scenario": scenario["code"],
        "description": scenario["description"],
        "round": round_id,
        "concurrency": concurrency,
        "workers": workers,
        "request_id": request_id,
        "expected_correct": expected_correct,
        "timeout_ms": (
            timeout_ms
            if timeout_ms is not None
            else ""
        ),
        "configured_delay_ms": delay_ms,
        "actual_delay_ms": actual_delay_ms,
        "queue_ms": queue_ms,
        "verification_ms": hash_ms,
        "service_ms": service_ms,
        "server_response_ms": server_response_ms,
        "client_response_ms": client_response_ms,
        "work_after_deadline_ms": (
            work_after_deadline_ms
        ),
        "verification_after_deadline_ms": (
            verification_after_deadline_ms
        ),
        "deadline_before_service": (
            deadline_before_service
        ),
        "timed_out": timed_out,
        "accepted": accepted,
        "server_status": server_status,
        "client_status": client_status,
        "validation_passed": validation_passed,
        "status": status,
        "error_type": error_type,
        "error_message": error_message,
        "arrival_ns": arrival_ns,
        "service_start_ns": service_start,
        "finished_ns": finished
    }


# ==========================================
# 3. BATCH EXECUTION
# ==========================================

def run_batch(
    config,
    scenario,
    encoded_hashes,
    concurrency,
    max_workers,
    round_id,
    batch_id,
    monitor_interval,
    request_seed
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

    # Match correct/wrong request order across
    # scenarios for the same configuration,
    # concurrency level and round.

    rng = random.Random(request_seed)

    correct_count = concurrency // 2

    if concurrency % 2 and round_id % 2:

        correct_count += 1

    request_types = (
        [True] * correct_count
        + [False] * (
            concurrency - correct_count
        )
    )

    rng.shuffle(request_types)

    monitor = ResourceMonitor(
        monitor_interval
    )

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = []

        for request_id in range(
            1,
            concurrency + 1
        ):

            futures.append(
                executor.submit(
                    login_request,
                    config,
                    scenario,
                    encoded_hashes[request_id - 1],
                    request_types[request_id - 1],
                    request_id,
                    batch_id,
                    round_id,
                    concurrency,
                    workers,
                    start_event,
                    arrival
                )
            )

        monitor.start()

        system_before = psutil.cpu_times()
        cpu_start = time.process_time_ns()

        arrival[0] = time.perf_counter_ns()

        start_event.set()

        try:

            rows = [
                future.result()
                for future in futures
            ]

        finally:

            cpu_end = time.process_time_ns()
            system_after = psutil.cpu_times()
            monitor.stop()

    duration_ms = (
        max(
            row["finished_ns"]
            for row in rows
        )
        - arrival[0]
    ) / 1_000_000

    cpu_ms = (
        cpu_end - cpu_start
    ) / 1_000_000

    valid = [
        row for row in rows
        if row["status"] == "OK"
    ]

    timeouts = sum(
        row["timed_out"]
        for row in valid
    )

    completed_before_deadline = sum(
        not row["timed_out"]
        for row in valid
    )

    correct_requests = sum(
        row["expected_correct"]
        for row in rows
    )

    successful_logins = sum(
        row["client_status"] == "ACCEPTED"
        and row["expected_correct"]
        and row["status"] == "OK"
        for row in rows
    )

    batch = {
        "batch_id": batch_id,
        "config": config["config"],
        "algorithm": config["algorithm"],
        "target_ms": config["target_ms"],
        "parameters": parameter_text(
            config["params"]
        ),
        "scenario": scenario["code"],
        "round": round_id,
        "concurrency": concurrency,
        "workers": workers,
        "requests": len(rows),
        "valid_operations": len(valid),
        "correct_requests": correct_requests,
        "wrong_requests": (
            len(rows) - correct_requests
        ),
        "successful_logins": successful_logins,
        "timeouts": timeouts,
        "completed_before_deadline": (
            completed_before_deadline
        ),
        "timeout_rate_percent": (
            timeouts / len(rows) * 100
        ),
        "errors": (
            len(rows) - len(valid)
        ),
        "batch_duration_ms": duration_ms,
        "server_throughput_per_sec": (
            len(valid)
            / (duration_ms / 1000)
        ),
        "useful_throughput_per_sec": (
            completed_before_deadline
            / (duration_ms / 1000)
        ),
        "cpu_time_ms": cpu_ms,
        "process_cpu_percent": (
            cpu_ms / duration_ms * 100
        ),
        "process_cpu_normalized_percent": (
            cpu_ms
            / duration_ms
            * 100
            / (os.cpu_count() or 1)
        ),
        "system_cpu_percent": (
            calculate_system_cpu(
                system_before,
                system_after
            )
        ),
        **monitor.results()
    }

    return rows, batch


# ==========================================
# 4. SUMMARY
# ==========================================

def summarize(request_rows, batch_rows):

    request_groups = defaultdict(list)
    batch_groups = defaultdict(list)

    for row in request_rows:

        key = (
            row["config"],
            row["scenario"],
            row["concurrency"]
        )

        request_groups[key].append(row)

    for row in batch_rows:

        key = (
            row["config"],
            row["scenario"],
            row["concurrency"]
        )

        batch_groups[key].append(row)

    summary = []

    for key, requests in sorted(
        request_groups.items()
    ):

        batches = batch_groups[key]

        valid = [
            row for row in requests
            if row["status"] == "OK"
        ]

        correct = [
            row for row in valid
            if row["expected_correct"]
        ]

        wrong = [
            row for row in valid
            if not row["expected_correct"]
        ]

        first = requests[0]

        timeouts = sum(
            row["timed_out"]
            for row in valid
        )

        correct_timeouts = sum(
            row["timed_out"]
            for row in correct
        )

        wrong_timeouts = sum(
            row["timed_out"]
            for row in wrong
        )

        accepted = sum(
            row["client_status"] == "ACCEPTED"
            for row in correct
        )

        rejected = sum(
            row["client_status"] == "REJECTED"
            for row in wrong
        )

        total_duration_seconds = (
            sum(
                row["batch_duration_ms"]
                for row in batches
            ) / 1000
        )

        item = {
            "config": first["config"],
            "algorithm": first["algorithm"],
            "target_ms": first["target_ms"],
            "parameters": first["parameters"],
            "scenario": first["scenario"],
            "description": first["description"],
            "concurrency": first["concurrency"],
            "workers": first["workers"],
            "rounds": len(batches),
            "requests": len(requests),
            "valid_operations": len(valid),
            "correct_requests": len(correct),
            "wrong_requests": len(wrong),
            "successful_logins": accepted,
            "rejected_logins": rejected,
            "timeouts": timeouts,
            "correct_timeouts": correct_timeouts,
            "wrong_timeouts": wrong_timeouts,
            "errors": len(requests) - len(valid),
            "timeout_rate_percent": (
                timeouts / len(requests) * 100
            ),
            "correct_timeout_rate_percent": (
                correct_timeouts / len(correct) * 100
                if correct else ""
            ),
            "wrong_timeout_rate_percent": (
                wrong_timeouts / len(wrong) * 100
                if wrong else ""
            ),
            "legitimate_login_success_percent": (
                accepted / len(correct) * 100
                if correct else ""
            ),
            "deadline_before_service_count": sum(
                row["deadline_before_service"]
                for row in valid
            ),
            "server_throughput_per_sec": (
                len(valid)
                / total_duration_seconds
            ),
            "useful_throughput_per_sec": (
                (len(valid) - timeouts)
                / total_duration_seconds
            )
        }

        # Latency statistics for all requests,
        # correct passwords and wrong passwords.

        for prefix, group in [
            ("all", valid),
            ("correct", correct),
            ("wrong", wrong)
        ]:

            for metric in [
                "queue_ms",
                "verification_ms",
                "actual_delay_ms",
                "service_ms",
                "server_response_ms",
                "client_response_ms",
                "work_after_deadline_ms",
                "verification_after_deadline_ms"
            ]:

                stats = describe([
                    row[metric]
                    for row in group
                ])

                for label, value in stats.items():

                    item[
                        f"{prefix}_{metric}_{label}"
                    ] = value

        # Resource measurements are summarized
        # at the batch level.

        for metric in [
            "cpu_time_ms",
            "system_cpu_percent",
            "process_cpu_normalized_percent",
            "peak_rss_mib",
            "peak_growth_mib",
            "batch_duration_ms"
        ]:

            stats = describe([
                row[metric]
                for row in batches
            ])

            for label, value in stats.items():

                item[
                    f"{metric}_{label}"
                ] = value

        summary.append(item)

    return summary


# ==========================================
# 5. SCENARIO COMPARISON
# ==========================================

def compare_scenarios(summary):

    lookup = {
        (
            row["config"],
            row["scenario"],
            row["concurrency"]
        ): row
        for row in summary
    }

    comparison = []

    for row in summary:

        if row["scenario"] == "T01":

            continue

        baseline = lookup[
            (
                row["config"],
                "T01",
                row["concurrency"]
            )
        ]

        item = {
            "config": row["config"],
            "algorithm": row["algorithm"],
            "target_ms": row["target_ms"],
            "concurrency": row["concurrency"],
            "reference": "T01",
            "scenario": row["scenario"]
        }

        for metric in [
            "correct_client_response_ms_median",
            "wrong_client_response_ms_median",
            "all_server_response_ms_median",
            "all_verification_ms_median",
            "server_throughput_per_sec",
            "useful_throughput_per_sec"
        ]:

            old = baseline[metric]
            new = row[metric]

            item[f"{metric}_reference"] = old
            item[f"{metric}_observed"] = new

            if old != "" and new != "":

                item[f"{metric}_delta"] = (
                    new - old
                )

                item[f"{metric}_change_percent"] = (
                    (new - old) / old * 100
                    if old != 0 else ""
                )

            else:

                item[f"{metric}_delta"] = ""
                item[f"{metric}_change_percent"] = ""

        item["timeout_rate_percent"] = (
            row["timeout_rate_percent"]
        )

        item["legitimate_login_success_percent"] = (
            row["legitimate_login_success_percent"]
        )

        comparison.append(item)

    return comparison


# ==========================================
# 6. GRAPH GENERATION
# ==========================================

def plot_metric(
    summary,
    metric,
    title,
    ylabel,
    path
):

    levels = sorted({
        row["concurrency"]
        for row in summary
    })

    configs = sorted({
        row["config"]
        for row in summary
    })

    fig, axes = plt.subplots(
        1,
        len(levels),
        figsize=(6 * len(levels), 5),
        squeeze=False
    )

    width = 0.19

    lookup = {
        (
            row["config"],
            row["scenario"],
            row["concurrency"]
        ): row
        for row in summary
    }

    for index, level in enumerate(levels):

        ax = axes[0][index]

        for i, scenario in enumerate(
            SCENARIOS
        ):

            values = []

            for config in configs:

                row = lookup[
                    (
                        config,
                        scenario["code"],
                        level
                    )
                ]

                value = row[metric]

                values.append(
                    value
                    if value != ""
                    else float("nan")
                )

            positions = [
                j + (i - 1.5) * width
                for j in range(len(configs))
            ]

            ax.bar(
                positions,
                values,
                width=width,
                label=scenario["code"]
            )

        ax.set_xticks(
            range(len(configs))
        )

        ax.set_xticklabels(
            configs,
            rotation=45
        )

        ax.set_title(
            f"Concurrent requests: {level}"
        )

        ax.set_ylabel(ylabel)

        ax.grid(
            axis="y",
            alpha=0.3
        )

        ax.legend()

    fig.suptitle(title)

    fig.tight_layout()

    fig.savefig(
        path,
        dpi=200
    )

    plt.close(fig)


# ==========================================
# 7. MAIN PROGRAM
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
            "results_login_timeout"
        )
    )

    args = parser.parse_args()

    if not args.configs.is_file():

        parser.error(
            "Calibration configuration file not found"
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
            "Arguments must be positive"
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
            config
            for config in configurations
            if config["target_ms"]
            in args.targets
        ]

    if not configurations:

        parser.error(
            "No matching configurations"
        )

    rng = random.Random(args.seed)

    total_batches = (
        len(configurations)
        * len(SCENARIOS)
        * len(args.concurrency)
        * args.rounds
    )

    total_requests = (
        len(configurations)
        * len(SCENARIOS)
        * sum(args.concurrency)
        * args.rounds
    )

    environment = {
        "experiment": "Timeout and login delay",
        "start": datetime.now().astimezone().isoformat(),
        "status": "RUNNING",
        "os": platform.platform(),
        "cpu": platform.processor(),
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
                "psutil",
                "matplotlib"
            ]
        },
        "selected_configurations": configurations,
        "scenarios": SCENARIOS,
        "concurrency_levels": args.concurrency,
        "rounds": args.rounds,
        "max_workers": args.max_workers,
        "random_seed": args.seed,
        "resource_monitor_interval_ms": args.monitor_ms,
        "password_length_bytes": len(PASSWORD),
        "password_type": "Synthetic",
        "timeout_method": (
            "Simulated client response deadline; "
            "server operations continue to completion"
        ),
        "delay_method": (
            "Worker sleep after wrong password"
        ),
        "workload": (
            "Burst requests with bounded thread pool"
        ),
        "cpu_percent_before": (
            psutil.cpu_percent(interval=1)
        ),
        "expected_batches": total_batches,
        "expected_requests": total_requests
    }

    metadata_path = (
        args.out / "timeout_environment.json"
    )

    metadata_path.write_text(
        json.dumps(environment, indent=2),
        encoding="utf-8"
    )

    (
        args.out / "selected_configs_used.json"
    ).write_text(
        json.dumps(configurations, indent=2),
        encoding="utf-8"
    )

    print("=" * 68)
    print("TIMEOUT AND LOGIN DELAY BENCHMARK")
    print("=" * 68)

    print(f"Configurations : {len(configurations)}")
    print(f"Scenarios      : {len(SCENARIOS)}")
    print(f"Concurrency    : {args.concurrency}")
    print(f"Rounds         : {args.rounds}")
    print(f"Max workers    : {args.max_workers}")
    print(f"Total batches  : {total_batches}")
    print(f"Total requests : {total_requests}")

    # --------------------------------------
    # STAGE 1: ACCOUNT PREPARATION
    # --------------------------------------

    print(
        "\n[1] Preparing synthetic accounts...",
        flush=True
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
            for _ in range(
                max(args.concurrency)
            )
        ]

        if len(set(encoded_hashes[code])) != max(
            args.concurrency
        ):

            raise RuntimeError(
                f"Duplicate account hashes: {code}"
            )

        print(
            f"  {code}: Accounts prepared",
            flush=True
        )

    # --------------------------------------
    # STAGE 2: WARM-UP
    # --------------------------------------

    print(
        "\n[2] Running warm-up...",
        flush=True
    )

    warmups = []

    for config in configurations:

        encoded = encoded_hashes[
            config["config"]
        ][0]

        for expected, password in [
            (True, PASSWORD),
            (False, WRONG_PASSWORD)
        ]:

            start = time.perf_counter_ns()

            accepted = verify_hash(
                config["algorithm"],
                config["params"],
                encoded,
                password
            )

            elapsed = (
                time.perf_counter_ns() - start
            ) / 1_000_000

            passed = accepted == expected

            warmups.append({
                "config": config["config"],
                "expected_correct": expected,
                "accepted": accepted,
                "verification_ms": elapsed,
                "validation_passed": passed
            })

            if not passed:

                raise RuntimeError(
                    "Warm-up validation failed"
                )

    write_csv(
        args.out / "warmup_results.csv",
        warmups
    )

    print("[OK] Warm-up completed")

    # --------------------------------------
    # STAGE 3: MAIN BENCHMARK
    # --------------------------------------

    print(
        "\n[3] Running benchmark...",
        flush=True
    )

    request_rows = []
    batch_rows = []
    batch_id = 0

    combinations = [
        (config, scenario, level)
        for config in configurations
        for scenario in SCENARIOS
        for level in args.concurrency
    ]

    for round_id in range(
        1,
        args.rounds + 1
    ):

        block = combinations.copy()
        rng.shuffle(block)

        for config, scenario, level in block:

            batch_id += 1

            print(
                f"[{batch_id}/{total_batches}] "
                f"{config['config']} "
                f"| {scenario['code']} "
                f"| Round {round_id} "
                f"| Requests {level}",
                end="",
                flush=True
            )

            request_seed = (
                f"{args.seed}:"
                f"{config['config']}:"
                f"{round_id}:{level}"
            )

            rows, batch = run_batch(
                config=config,
                scenario=scenario,
                encoded_hashes=encoded_hashes[
                    config["config"]
                ],
                concurrency=level,
                max_workers=args.max_workers,
                round_id=round_id,
                batch_id=batch_id,
                monitor_interval=(
                    args.monitor_ms / 1000
                ),
                request_seed=request_seed
            )

            request_rows.extend(rows)
            batch_rows.append(batch)

            write_csv(
                args.out / "timeout_request_raw.csv",
                request_rows
            )

            write_csv(
                args.out / "timeout_batch_raw.csv",
                batch_rows
            )

            print(
                f" | Timeouts {batch['timeouts']}"
                f" | Errors {batch['errors']}",
                flush=True
            )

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

    comparison = compare_scenarios(
        summary
    )

    write_csv(
        args.out / "timeout_summary.csv",
        summary
    )

    write_csv(
        args.out / "timeout_comparison.csv",
        comparison
    )

    errors = [
        row for row in request_rows
        if row["status"] != "OK"
    ]

    timed_out_rows = [
        row for row in request_rows
        if row["timed_out"]
    ]

    for filename, rows in [
        ("timeout_errors.csv", errors),
        ("timeout_events.csv", timed_out_rows)
    ]:

        with (args.out / filename).open(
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
            writer.writerows(rows)

    # --------------------------------------
    # STAGE 5: GENERATE CHARTS
    # --------------------------------------

    print(
        "\n[5] Generating charts...",
        flush=True
    )

    chart_specs = [
        (
            "correct_client_response_ms_median",
            "Correct Password Client Response",
            "Time (ms)",
            "chart_correct_response.png"
        ),
        (
            "wrong_client_response_ms_median",
            "Wrong Password Client Response",
            "Time (ms)",
            "chart_wrong_response.png"
        ),
        (
            "timeout_rate_percent",
            "Timeout Rate",
            "Timeout (%)",
            "chart_timeout_rate.png"
        ),
        (
            "legitimate_login_success_percent",
            "Legitimate Login Success Rate",
            "Success (%)",
            "chart_login_success.png"
        ),
        (
            "useful_throughput_per_sec",
            "Useful Authentication Throughput",
            "Requests per second",
            "chart_useful_throughput.png"
        ),
        (
            "all_server_response_ms_p95",
            "P95 Actual Server Response",
            "Time (ms)",
            "chart_server_response_p95.png"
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
    # STAGE 6: FINAL VALIDATION
    # --------------------------------------

    valid = [
        row for row in request_rows
        if row["status"] == "OK"
    ]

    unexpected_timeouts = sum(
        row["timed_out"]
        for row in request_rows
        if row["scenario"] in ["T01", "T02"]
    )

    unexpected_delays = sum(
        row["actual_delay_ms"] > 0
        for row in request_rows
        if (
            row["scenario"] != "T02"
            or row["expected_correct"]
        )
    )

    environment.update({
        "end": datetime.now().astimezone().isoformat(),
        "status": "COMPLETED",
        "configurations": len(configurations),
        "actual_batches": len(batch_rows),
        "actual_requests": len(request_rows),
        "valid_operations": len(valid),
        "correct_requests": sum(
            row["expected_correct"]
            for row in request_rows
        ),
        "wrong_requests": sum(
            not row["expected_correct"]
            for row in request_rows
        ),
        "timeout_events": len(timed_out_rows),
        "unexpected_errors": len(errors),
        "unexpected_timeouts": unexpected_timeouts,
        "unexpected_delays": unexpected_delays,
        "summary_groups": len(summary),
        "comparison_groups": len(comparison),
        "charts": len(chart_specs)
    })

    metadata_path.write_text(
        json.dumps(environment, indent=2),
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
        ("Valid operations", "valid_operations"),
        ("Correct requests", "correct_requests"),
        ("Wrong requests", "wrong_requests"),
        ("Timeout events", "timeout_events"),
        ("Unexpected errors", "unexpected_errors"),
        ("Unexpected timeouts", "unexpected_timeouts"),
        ("Unexpected delays", "unexpected_delays"),
        ("Summary groups", "summary_groups"),
        ("Comparison groups", "comparison_groups"),
        ("Charts", "charts")
    ]:

        print(
            f"{label:<25}: {environment[key]}"
        )

    print(
        f"{'Output directory':<25}: "
        f"{args.out.resolve()}"
    )

    print("=" * 68)

    if (
        errors
        or unexpected_timeouts
        or unexpected_delays
        or len(request_rows) != total_requests
        or len(batch_rows) != total_batches
    ):

        raise SystemExit(1)


if __name__ == "__main__":

    main()
