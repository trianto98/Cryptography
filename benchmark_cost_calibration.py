
import argparse
import base64
import csv
import hashlib
import hmac
import json
import math
import os
import platform
import random
import resource
import secrets
import ssl
import statistics
import subprocess
import sys
import time

from datetime import datetime
from importlib.metadata import version
from pathlib import Path

import bcrypt
import psutil

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


# ==========================================
# 1. CONFIGURATION
# ==========================================

PASSWORD = b"ResearchLab@2026!"
WRONG_PASSWORD = b"ResearchLab@2026?"

ALGORITHMS = [
    ("A", "Argon2id"),
    ("B", "bcrypt"),
    ("P", "PBKDF2-HMAC-SHA256")
]

DEFAULT_TARGETS = [100, 250, 500]

ARGON_MEMORY_OPTIONS = [
    19456,
    32768,
    65536
]

MIN_ARGON_TIME = 2
MAX_ARGON_TIME = 40

MIN_BCRYPT_COST = 10
MAX_BCRYPT_COST = 15

MIN_PBKDF2_ITERATIONS = 600000
MAX_PBKDF2_ITERATIONS = 20000000

TOLERANCE_PERCENT = 15


# ==========================================
# 2. PARAMETER CONSTRUCTION
# ==========================================

def argon_params(memory, time_cost):

    return {
        "memory_cost": int(memory),
        "time_cost": int(time_cost),
        "parallelism": 1
    }


def bcrypt_params(cost):

    return {
        "cost": int(cost)
    }


def pbkdf2_params(iterations):

    return {
        "iterations": int(iterations)
    }


def parameter_text(params):

    return json.dumps(
        params,
        sort_keys=True,
        separators=(",", ":")
    )


def make_argon_hasher(params):

    return PasswordHasher(
        memory_cost=params["memory_cost"],
        time_cost=params["time_cost"],
        parallelism=params["parallelism"],
        hash_len=32,
        salt_len=16,
        type=Type.ID
    )


# ==========================================
# 3. HASHING
# ==========================================

def make_hash(algorithm, params, password):

    if algorithm == "Argon2id":

        return make_argon_hasher(
            params
        ).hash(password)

    if algorithm == "bcrypt":

        return bcrypt.hashpw(
            password,
            bcrypt.gensalt(
                rounds=params["cost"]
            )
        ).decode("ascii")

    if algorithm == "PBKDF2-HMAC-SHA256":

        salt = secrets.token_bytes(16)

        iterations = params["iterations"]

        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password,
            salt,
            iterations,
            dklen=32
        )

        salt_b64 = base64.b64encode(
            salt
        ).decode("ascii")

        digest_b64 = base64.b64encode(
            digest
        ).decode("ascii")

        return (
            f"pbkdf2-sha256${iterations}"
            f"${salt_b64}${digest_b64}"
        )

    raise ValueError("Unsupported algorithm")


# ==========================================
# 4. VERIFICATION
# ==========================================

def verify_hash(
    algorithm,
    params,
    encoded,
    password
):

    if algorithm == "Argon2id":

        try:

            return make_argon_hasher(
                params
            ).verify(
                encoded,
                password
            )

        except VerifyMismatchError:

            return False

    if algorithm == "bcrypt":

        return bcrypt.checkpw(
            password,
            encoded.encode("ascii")
        )

    if algorithm == "PBKDF2-HMAC-SHA256":

        _, iterations, salt, digest = (
            encoded.split("$")
        )

        expected = base64.b64decode(
            digest
        )

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password,
            base64.b64decode(salt),
            int(iterations),
            dklen=len(expected)
        )

        return hmac.compare_digest(
            actual,
            expected
        )

    raise ValueError("Unsupported algorithm")


# ==========================================
# 5. TIME MEASUREMENT
# ==========================================

def timed(function):

    start = time.perf_counter_ns()

    result = function()

    end = time.perf_counter_ns()

    return result, (
        end - start
    ) / 1_000_000


def percentile(values, p):

    ordered = sorted(values)

    if len(ordered) == 1:

        return ordered[0]

    position = (
        len(ordered) - 1
    ) * p / 100

    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:

        return ordered[lower]

    fraction = position - lower

    return (
        ordered[lower]
        + fraction
        * (
            ordered[upper]
            - ordered[lower]
        )
    )


def describe(values):

    return {
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "stdev": (
            statistics.stdev(values)
            if len(values) > 1
            else ""
        ),
        "min": min(values),
        "max": max(values),
        "p95": percentile(values, 95),
        "p99": percentile(values, 99)
    }


# ==========================================
# 6. CSV EXPORT
# ==========================================

def write_csv(path, rows):

    if not rows:

        return

    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(
                rows[0].keys()
            )
        )

        writer.writeheader()

        writer.writerows(rows)


# ==========================================
# 7. CALIBRATION ENGINE
# ==========================================

class Calibrator:

    def __init__(self, repeats):

        self.repeats = repeats
        self.cache = {}
        self.raw = []
        self.summary = []

    def probe(self, algorithm, params):

        key = (
            algorithm,
            parameter_text(params)
        )

        if key in self.cache:

            return self.cache[key]

        encoded = make_hash(
            algorithm,
            params,
            PASSWORD
        )

        # One warm-up, excluded.

        if not verify_hash(
            algorithm,
            params,
            encoded,
            PASSWORD
        ):

            raise RuntimeError(
                "Calibration warm-up failed"
            )

        values = []

        for repetition in range(
            1,
            self.repeats + 1
        ):

            accepted, elapsed = timed(
                lambda: verify_hash(
                    algorithm,
                    params,
                    encoded,
                    PASSWORD
                )
            )

            if not accepted:

                raise RuntimeError(
                    "Calibration verification failed"
                )

            values.append(elapsed)

            self.raw.append({
                "algorithm": algorithm,
                "parameters": parameter_text(params),
                "repetition": repetition,
                "verify_ms": elapsed,
                "accepted": accepted
            })

        stats = describe(values)

        self.summary.append({
            "algorithm": algorithm,
            "parameters": parameter_text(params),
            "samples": len(values),
            **stats
        })

        median = stats["median"]

        self.cache[key] = median

        print(
            f"  {algorithm:<24}"
            f" {parameter_text(params):<58}"
            f" {median:9.3f} ms",
            flush=True
        )

        return median

    def calibrate_argon(self, target):

        candidates = {}

        for memory in ARGON_MEMORY_OPTIONS:

            base = argon_params(
                memory,
                MIN_ARGON_TIME
            )

            base_ms = self.probe(
                "Argon2id",
                base
            )

            estimate = (
                MIN_ARGON_TIME
                * target
                / base_ms
            )

            time_candidates = {
                MIN_ARGON_TIME,
                math.floor(estimate),
                round(estimate),
                math.ceil(estimate)
            }

            for time_cost in sorted(
                time_candidates
            ):

                time_cost = max(
                    MIN_ARGON_TIME,
                    min(
                        MAX_ARGON_TIME,
                        time_cost
                    )
                )

                params = argon_params(
                    memory,
                    time_cost
                )

                measured = self.probe(
                    "Argon2id",
                    params
                )

                candidates[
                    parameter_text(params)
                ] = (
                    params,
                    measured
                )

        # Prefer higher memory within tolerance.
        # Otherwise choose the nearest candidate.

        acceptable = [

            item for item in candidates.values()

            if abs(
                item[1] - target
            ) / target * 100
            <= TOLERANCE_PERCENT
        ]

        if acceptable:

            return min(
                acceptable,
                key=lambda item: (
                    -item[0]["memory_cost"],
                    abs(item[1] - target)
                )
            )

        return min(
            candidates.values(),
            key=lambda item: (
                abs(item[1] - target),
                -item[0]["memory_cost"]
            )
        )

    def calibrate_bcrypt(self, target):

        candidates = []

        for cost in range(
            MIN_BCRYPT_COST,
            MAX_BCRYPT_COST + 1
        ):

            params = bcrypt_params(
                cost
            )

            measured = self.probe(
                "bcrypt",
                params
            )

            candidates.append(
                (params, measured)
            )

            if measured >= target:

                break

        return min(
            candidates,
            key=lambda item: abs(
                item[1] - target
            )
        )

    def calibrate_pbkdf2(self, target):

        iterations = (
            MIN_PBKDF2_ITERATIONS
        )

        candidates = []

        for _ in range(5):

            params = pbkdf2_params(
                iterations
            )

            measured = self.probe(
                "PBKDF2-HMAC-SHA256",
                params
            )

            candidates.append(
                (params, measured)
            )

            deviation = abs(
                measured - target
            ) / target * 100

            if deviation <= 5:

                break

            estimate = int(
                iterations
                * target
                / measured
            )

            estimate = int(
                round(estimate / 1000)
                * 1000
            )

            estimate = max(
                MIN_PBKDF2_ITERATIONS,
                min(
                    MAX_PBKDF2_ITERATIONS,
                    estimate
                )
            )

            if estimate == iterations:

                break

            iterations = estimate

        return min(
            candidates,
            key=lambda item: abs(
                item[1] - target
            )
        )


# ==========================================
# 8. RESOURCE MEASUREMENT
# ==========================================

def resource_worker(payload):

    algorithm = payload["algorithm"]

    params = payload["params"]

    encoded = payload["encoded"]

    # Linux ru_maxrss is reported in KiB.
    # This measures process-level peak RSS,
    # not exact memory allocated by the KDF.

    process = psutil.Process()

    rss_before = (
        process.memory_info().rss
    )

    peak_before = (
        resource.getrusage(
            resource.RUSAGE_SELF
        ).ru_maxrss * 1024
    )

    cpu_start = time.process_time_ns()

    accepted, elapsed = timed(
        lambda: verify_hash(
            algorithm,
            params,
            encoded,
            PASSWORD
        )
    )

    cpu_end = time.process_time_ns()

    rss_after = (
        process.memory_info().rss
    )

    peak_after = (
        resource.getrusage(
            resource.RUSAGE_SELF
        ).ru_maxrss * 1024
    )

    cpu_ms = (
        cpu_end - cpu_start
    ) / 1_000_000

    print(json.dumps({
        "accepted": accepted,
        "wall_ms": elapsed,
        "cpu_time_ms": cpu_ms,
        "rss_before_mib": (
            rss_before / 1048576
        ),
        "rss_after_mib": (
            rss_after / 1048576
        ),
        "peak_before_mib": (
            peak_before / 1048576
        ),
        "peak_rss_mib": (
            peak_after / 1048576
        ),
        "peak_growth_mib": (
            max(
                0,
                peak_after - peak_before
            ) / 1048576
        )
    }))


def measure_resources(
    config,
    encoded,
    repetition
):

    payload = {
        "algorithm": config["algorithm"],
        "params": config["params"],
        "encoded": encoded
    }

    completed = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--resource-worker"
        ],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
        timeout=120
    )

    result = json.loads(
        completed.stdout
    )

    if not result["accepted"]:

        raise RuntimeError(
            "Resource probe verification failed"
        )

    return {
        "config": config["config"],
        "algorithm": config["algorithm"],
        "target_ms": config["target_ms"],
        "parameters": parameter_text(
            config["params"]
        ),
        "repetition": repetition,
        **result
    }


# ==========================================
# 9. FINAL BENCHMARK
# ==========================================

def run_sample(config, repetition):

    algorithm = config["algorithm"]

    params = config["params"]

    encoded, hash_ms = timed(
        lambda: make_hash(
            algorithm,
            params,
            PASSWORD
        )
    )

    accepted, correct_ms = timed(
        lambda: verify_hash(
            algorithm,
            params,
            encoded,
            PASSWORD
        )
    )

    wrong_accepted, wrong_ms = timed(
        lambda: verify_hash(
            algorithm,
            params,
            encoded,
            WRONG_PASSWORD
        )
    )

    return {
        "config": config["config"],
        "algorithm": algorithm,
        "target_ms": config["target_ms"],
        "parameters": parameter_text(params),
        "repetition": repetition,
        "hash_ms": hash_ms,
        "verify_correct_ms": correct_ms,
        "verify_wrong_ms": wrong_ms,
        "correct_accepted": accepted,
        "wrong_rejected": not wrong_accepted,
        "encoded_length": len(encoded),
        "encoded_hash": encoded,
        "status": (
            "OK"
            if accepted and not wrong_accepted
            else "VALIDATION_FAILED"
        )
    }


def summarize_benchmark(
    rows,
    configurations
):

    summary = []

    for config in configurations:

        group = [

            row for row in rows

            if row["config"]
            == config["config"]
        ]

        valid = [

            row for row in group

            if row["status"] == "OK"
        ]

        if not valid:

            raise RuntimeError(
                f"No valid samples: "
                f"{config['config']}"
            )

        target = config["target_ms"]

        item = {
            "config": config["config"],
            "algorithm": config["algorithm"],
            "target_ms": target,
            "parameters": parameter_text(
                config["params"]
            ),
            "calibration_median_ms": (
                config["calibration_median_ms"]
            ),
            "samples": len(group),
            "valid_samples": len(valid),
            "validation_failed": (
                len(group) - len(valid)
            ),
            "unique_encoded_hashes": len({
                row["encoded_hash"]
                for row in valid
            })
        }

        for metric in [
            "hash_ms",
            "verify_correct_ms",
            "verify_wrong_ms"
        ]:

            stats = describe([

                row[metric]

                for row in valid
            ])

            for label, value in stats.items():

                item[
                    f"{metric}_{label}"
                ] = value

        observed = item[
            "verify_correct_ms_median"
        ]

        deviation = (
            observed - target
        ) / target * 100

        item.update({
            "deviation_ms": (
                observed - target
            ),
            "deviation_percent": deviation,
            "absolute_deviation_percent": (
                abs(deviation)
            ),
            "within_tolerance": (
                abs(deviation)
                <= TOLERANCE_PERCENT
            )
        })

        summary.append(item)

    return summary


def summarize_resources(
    rows,
    configurations
):

    summary = []

    for config in configurations:

        group = [

            row for row in rows

            if row["config"]
            == config["config"]
        ]

        item = {
            "config": config["config"],
            "algorithm": config["algorithm"],
            "target_ms": config["target_ms"],
            "parameters": parameter_text(
                config["params"]
            ),
            "samples": len(group)
        }

        for metric in [
            "wall_ms",
            "cpu_time_ms",
            "rss_before_mib",
            "rss_after_mib",
            "peak_before_mib",
            "peak_rss_mib",
            "peak_growth_mib"
        ]:

            stats = describe([

                row[metric]

                for row in group
            ])

            for label, value in stats.items():

                item[
                    f"{metric}_{label}"
                ] = value

        summary.append(item)

    return summary


# ==========================================
# 10. CHART GENERATION
# ==========================================

def plot_metric(
    rows,
    metric,
    title,
    ylabel,
    path
):

    fig, ax = plt.subplots(
        figsize=(12, 6)
    )

    labels = [
        row["config"]
        for row in rows
    ]

    values = [
        row[metric]
        for row in rows
    ]

    bars = ax.bar(
        labels,
        values
    )

    ax.bar_label(
        bars,
        fmt="%.2f",
        padding=3
    )

    ax.set_title(title)
    ax.set_ylabel(ylabel)
    ax.set_xlabel("Configuration")

    ax.margins(y=0.18)

    ax.grid(
        axis="y",
        alpha=0.3
    )

    fig.tight_layout()

    fig.savefig(
        path,
        dpi=200
    )

    plt.close(fig)


def plot_target_comparison(
    summary,
    path
):

    fig, ax = plt.subplots(
        figsize=(12, 6)
    )

    labels = [
        row["config"]
        for row in summary
    ]

    targets = [
        row["target_ms"]
        for row in summary
    ]

    actuals = [
        row["verify_correct_ms_median"]
        for row in summary
    ]

    x = list(
        range(len(labels))
    )

    width = 0.36

    ax.bar(
        [i - width / 2 for i in x],
        targets,
        width,
        label="Target"
    )

    ax.bar(
        [i + width / 2 for i in x],
        actuals,
        width,
        label="Actual"
    )

    ax.set_xticks(x)
    ax.set_xticklabels(labels)

    ax.set_title(
        "Target vs Actual Verification Time"
    )

    ax.set_ylabel("Time (ms)")

    ax.legend()

    ax.grid(
        axis="y",
        alpha=0.3
    )

    fig.tight_layout()

    fig.savefig(
        path,
        dpi=200
    )

    plt.close(fig)


# ==========================================
# 11. ENVIRONMENT METADATA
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
        "experiment": "Security parameter calibration",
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
        "targets_ms": args.targets,
        "repetitions": args.repeats,
        "calibration_repeats": (
            args.calibration_repeats
        ),
        "resource_repeats": (
            args.resource_repeats
        ),
        "tolerance_percent": (
            TOLERANCE_PERCENT
        ),
        "argon_memory_options_kib": (
            ARGON_MEMORY_OPTIONS
        ),
        "argon_time_cost_range": [
            MIN_ARGON_TIME,
            MAX_ARGON_TIME
        ],
        "bcrypt_cost_range": [
            MIN_BCRYPT_COST,
            MAX_BCRYPT_COST
        ],
        "pbkdf2_iteration_range": [
            MIN_PBKDF2_ITERATIONS,
            MAX_PBKDF2_ITERATIONS
        ],
        "password_length_bytes": len(
            PASSWORD
        ),
        "execution_order": "Randomized blocks",
        "random_seed": args.seed,
        "resource_method": (
            "Fresh subprocess per verification; "
            "Linux ru_maxrss and process CPU time"
        ),
        "cpu_percent_before": (
            psutil.cpu_percent(interval=1)
        )
    }


# ==========================================
# 12. MAIN PROGRAM
# ==========================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--targets",
        type=int,
        nargs="+",
        default=DEFAULT_TARGETS
    )

    parser.add_argument(
        "--repeats",
        type=int,
        default=30
    )

    parser.add_argument(
        "--calibration-repeats",
        type=int,
        default=5
    )

    parser.add_argument(
        "--resource-repeats",
        type=int,
        default=5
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
            "results_cost_calibration"
        )
    )

    parser.add_argument(
        "--resource-worker",
        action="store_true"
    )

    args = parser.parse_args()

    if args.resource_worker:

        payload = json.loads(
            sys.stdin.read()
        )

        resource_worker(payload)

        return

    if min(
        args.repeats,
        args.calibration_repeats,
        args.resource_repeats
    ) < 1:

        parser.error(
            "Repetitions must be positive"
        )

    if any(
        target < 10 or target > 1000
        for target in args.targets
    ):

        parser.error(
            "Targets must be between "
            "10 and 1000 ms"
        )

    if len(set(args.targets)) != len(args.targets):

        parser.error(
            "Duplicate targets are not allowed"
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

    environment = get_environment(
        args
    )

    rng = random.Random(
        args.seed
    )

    calibrator = Calibrator(
        args.calibration_repeats
    )

    configurations = []

    print("=" * 65)
    print("SECURITY PARAMETER CALIBRATION")
    print("=" * 65)

    print(
        f"Targets             : "
        f"{args.targets}"
    )

    print(
        f"Benchmark repeats   : "
        f"{args.repeats}"
    )

    print(
        f"Calibration repeats : "
        f"{args.calibration_repeats}"
    )

    print(
        f"Resource repeats    : "
        f"{args.resource_repeats}"
    )

    # --------------------------------------
    # STAGE 1: PARAMETER CALIBRATION
    # --------------------------------------

    print("\n[1] Calibrating parameters...")

    for target in sorted(
        args.targets
    ):

        for prefix, algorithm in ALGORITHMS:

            print(
                f"\nTarget: {target} ms"
                f" | {algorithm}",
                flush=True
            )

            if prefix == "A":

                params, observed = (
                    calibrator.calibrate_argon(
                        target
                    )
                )

            elif prefix == "B":

                params, observed = (
                    calibrator.calibrate_bcrypt(
                        target
                    )
                )

            else:

                params, observed = (
                    calibrator.calibrate_pbkdf2(
                        target
                    )
                )

            config = {
                "config": f"{prefix}{target}",
                "algorithm": algorithm,
                "target_ms": target,
                "params": params,
                "calibration_median_ms": observed
            }

            configurations.append(config)

            print(
                f"SELECTED: "
                f"{config['config']} "
                f"{parameter_text(params)} "
                f"=> {observed:.3f} ms",
                flush=True
            )

            write_csv(
                args.out / "calibration_raw.csv",
                calibrator.raw
            )

            write_csv(
                args.out / "calibration_candidates.csv",
                calibrator.summary
            )

            (
                args.out / "selected_configs.json"
            ).write_text(
                json.dumps(
                    configurations,
                    indent=2
                ),
                encoding="utf-8"
            )

    # --------------------------------------
    # STAGE 2: WARM-UP
    # --------------------------------------

    print("\n[2] Running final warm-up...")

    warmups = []

    warmup_order = configurations.copy()

    rng.shuffle(warmup_order)

    for config in warmup_order:

        row = run_sample(
            config,
            0
        )

        warmups.append(row)

        if row["status"] != "OK":

            raise RuntimeError(
                "Final warm-up failed"
            )

    write_csv(
        args.out / "warmup_results.csv",
        warmups
    )

    # --------------------------------------
    # STAGE 3: FINAL BENCHMARK
    # --------------------------------------

    print("\n[3] Running final benchmark...")

    rows = []

    sequence = 0

    for repetition in range(
        1,
        args.repeats + 1
    ):

        block = configurations.copy()

        rng.shuffle(block)

        for config in block:

            row = run_sample(
                config,
                repetition
            )

            sequence += 1

            row["sequence"] = sequence

            rows.append(row)

        write_csv(
            args.out / "cost_benchmark_raw.csv",
            rows
        )

        print(
            f"Block {repetition:02d}"
            f"/{args.repeats:02d}"
            f" | Samples: {len(rows)}",
            flush=True
        )

    summary = summarize_benchmark(
        rows,
        configurations
    )

    write_csv(
        args.out / "cost_benchmark_summary.csv",
        summary
    )

    # --------------------------------------
    # STAGE 4: RESOURCE MEASUREMENTS
    # --------------------------------------

    print(
        "\n[4] Measuring CPU and memory...",
        flush=True
    )

    resource_rows = []

    encoded_hashes = {

        config["config"]: make_hash(
            config["algorithm"],
            config["params"],
            PASSWORD
        )

        for config in configurations
    }

    for repetition in range(
        1,
        args.resource_repeats + 1
    ):

        block = configurations.copy()

        rng.shuffle(block)

        for config in block:

            row = measure_resources(
                config,
                encoded_hashes[
                    config["config"]
                ],
                repetition
            )

            resource_rows.append(row)

            write_csv(
                args.out / "resource_raw.csv",
                resource_rows
            )

        print(
            f"Resource block "
            f"{repetition}/"
            f"{args.resource_repeats}",
            flush=True
        )

    resource_summary = (
        summarize_resources(
            resource_rows,
            configurations
        )
    )

    write_csv(
        args.out / "resource_summary.csv",
        resource_summary
    )

    # --------------------------------------
    # STAGE 5: CHARTS
    # --------------------------------------

    print("\n[5] Generating charts...")

    plot_target_comparison(
        summary,
        args.out / "chart_target_vs_actual.png"
    )

    plot_metric(
        summary,
        "hash_ms_median",
        "Median Hashing Time",
        "Time (ms)",
        args.out / "chart_hashing.png"
    )

    plot_metric(
        summary,
        "verify_correct_ms_median",
        "Median Correct Password Verification",
        "Time (ms)",
        args.out / "chart_verification.png"
    )

    plot_metric(
        summary,
        "verify_correct_ms_p95",
        "P95 Verification Time",
        "Time (ms)",
        args.out / "chart_verification_p95.png"
    )

    plot_metric(
        summary,
        "absolute_deviation_percent",
        "Absolute Deviation from Target",
        "Deviation (%)",
        args.out / "chart_target_deviation.png"
    )

    plot_metric(
        resource_summary,
        "cpu_time_ms_median",
        "Median Verification CPU Time",
        "CPU time (ms)",
        args.out / "chart_cpu_time.png"
    )

    plot_metric(
        resource_summary,
        "peak_rss_mib_median",
        "Median Process Peak RSS",
        "Memory (MiB)",
        args.out / "chart_peak_rss.png"
    )

    plot_metric(
        resource_summary,
        "peak_growth_mib_median",
        "Median Process Peak RSS Growth",
        "Memory (MiB)",
        args.out / "chart_peak_growth.png"
    )

    # --------------------------------------
    # STAGE 6: FINAL VALIDATION
    # --------------------------------------

    environment.update({
        "end": datetime.now().astimezone().isoformat(),
        "configurations": len(configurations),
        "calibration_samples": len(
            calibrator.raw
        ),
        "calibration_candidates": len(
            calibrator.summary
        ),
        "benchmark_samples": len(rows),
        "valid_samples": sum(
            row["status"] == "OK"
            for row in rows
        ),
        "validation_failures": sum(
            row["status"] != "OK"
            for row in rows
        ),
        "resource_samples": len(
            resource_rows
        ),
        "within_tolerance": sum(
            row["within_tolerance"]
            for row in summary
        ),
        "outside_tolerance": sum(
            not row["within_tolerance"]
            for row in summary
        )
    })

    (
        args.out / "calibration_environment.json"
    ).write_text(
        json.dumps(
            environment,
            indent=2
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 65)
    print("EXPERIMENT COMPLETED")
    print("=" * 65)

    for label, key in [
        ("Configurations", "configurations"),
        ("Calibration samples", "calibration_samples"),
        ("Calibration candidates", "calibration_candidates"),
        ("Benchmark samples", "benchmark_samples"),
        ("Valid samples", "valid_samples"),
        ("Validation failures", "validation_failures"),
        ("Resource samples", "resource_samples"),
        ("Within tolerance", "within_tolerance"),
        ("Outside tolerance", "outside_tolerance")
    ]:

        print(
            f"{label:<25}: "
            f"{environment[key]}"
        )

    print(
        f"{'Output directory':<25}: "
        f"{args.out.resolve()}"
    )

    print("=" * 65)

    if environment["validation_failures"]:

        raise SystemExit(1)


if __name__ == "__main__":

    main()
