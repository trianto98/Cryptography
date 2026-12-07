
import argparse
import base64
import csv
import hashlib
import hmac
import json
import os
import platform
import random
import secrets
import ssl
import statistics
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
# 1. EXPERIMENT CONFIGURATION
# ==========================================

BASELINE_PASSWORD = b"ResearchLab@2026!"

CONFIGS = [
    ("A1", "Argon2id", 0),
    ("B1", "bcrypt", 10),
    ("B2", "bcrypt", 12),
    ("P1", "PBKDF2-HMAC-SHA256", 600000),
    ("P2", "PBKDF2-HMAC-SHA256", 1200000),
]

PASSWORD_LENGTHS = [
    8, 12, 16, 17, 32, 64,
    65, 72, 73, 128, 256, 1024
]

COMPLEXITY_PASSWORDS = [
    ("C01", "Numeric", b"1234567890123456"),
    ("C02", "Lowercase", b"abcdefghijklmnop"),
    ("C03", "Uppercase", b"ABCDEFGHIJKLMNOP"),
    ("C04", "Mixed case", b"AbCdEfGhIjKlMnOp"),
    ("C05", "Alphanumeric", b"Abcd1234Efgh5678"),
    ("C06", "Alphanumeric + symbols", b"Ab1!Cd2@Ef3#Gh4$"),
]

PH = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID
)

# Fixed salts for controlled experiments only.
# NEVER reuse fixed salts in production.

FIXED_SALT = secrets.token_bytes(16)

# Generate one bcrypt salt payload and reuse
# the same payload for both work factors.

BCRYPT_SALT_PAYLOAD = bcrypt.gensalt(
    rounds=10
).split(b"$")[-1]

BCRYPT_SALTS = {
    cost: (
        f"$2b${cost:02d}$".encode("ascii")
        + BCRYPT_SALT_PAYLOAD
    )
    for cost in [10, 12]
}


# ==========================================
# 2. PASSWORD DATASET GENERATION
# ==========================================

def generate_password(length):
    pattern = BASELINE_PASSWORD

    password = (
        pattern * ((length // len(pattern)) + 1)
    )[:length]

    return password


def generate_wrong_password(password):
    # Change one byte while preserving length.
    replacement = (
        b"X" if password[:1] != b"X" else b"Y"
    )

    return replacement + password[1:]


def build_datasets():
    datasets = []

    for index, length in enumerate(
        PASSWORD_LENGTHS, start=1
    ):
        datasets.append({
            "dataset": f"D{index:02d}",
            "scenario": "password_length",
            "category": f"Length {length}",
            "password": generate_password(length)
        })

    for code, category, password in COMPLEXITY_PASSWORDS:
        datasets.append({
            "dataset": code,
            "scenario": "password_complexity",
            "category": category,
            "password": password
        })

    return datasets


# ==========================================
# 3. PASSWORD HASHING
# ==========================================

def b64_encode(value):
    return base64.b64encode(value).decode("ascii")


def make_hash(algorithm, parameter, password):

    if algorithm == "Argon2id":
        return PH.hash(
            password,
            salt=FIXED_SALT
        )

    if algorithm == "bcrypt":
        return bcrypt.hashpw(
            password,
            BCRYPT_SALTS[parameter]
        ).decode("ascii")

    if algorithm == "PBKDF2-HMAC-SHA256":

        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password,
            FIXED_SALT,
            parameter,
            dklen=32
        )

        return (
            f"pbkdf2-sha256${parameter}"
            f"${b64_encode(FIXED_SALT)}"
            f"${b64_encode(digest)}"
        )

    raise ValueError("Unsupported algorithm")


# ==========================================
# 4. PASSWORD VERIFICATION
# ==========================================

def verify_hash(algorithm, encoded, password):

    if algorithm == "Argon2id":

        try:
            return PH.verify(encoded, password)

        except VerifyMismatchError:
            return False

    if algorithm == "bcrypt":

        return bcrypt.checkpw(
            password,
            encoded.encode("ascii")
        )

    if algorithm == "PBKDF2-HMAC-SHA256":

        _, iterations, salt, digest = encoded.split("$")

        expected = base64.b64decode(digest)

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


def extract_salt(algorithm, encoded):

    if algorithm == "Argon2id":
        return encoded.split("$")[4]

    if algorithm == "bcrypt":
        return encoded.split("$")[3][:22]

    return encoded.split("$")[2]


# ==========================================
# 5. TIME MEASUREMENT
# ==========================================

def timed(function):

    start = time.perf_counter_ns()

    result = function()

    end = time.perf_counter_ns()

    duration_ms = (end - start) / 1_000_000

    return result, duration_ms


def parameter_text(parameter):

    if parameter == 0:
        return "m=19456,t=2,p=1"

    return str(parameter)


# ==========================================
# 6. SINGLE SAMPLE
# ==========================================

def run_sample(config, dataset, repetition):

    code, algorithm, parameter = config

    password = dataset["password"]

    wrong_password = generate_wrong_password(
        password
    )

    row = {
        "config": code,
        "algorithm": algorithm,
        "parameter": parameter_text(parameter),
        "scenario": dataset["scenario"],
        "dataset": dataset["dataset"],
        "category": dataset["category"],
        "password_length_bytes": len(password),
        "repetition": repetition,
        "status": "",
        "hash_ms": "",
        "verify_correct_ms": "",
        "verify_wrong_ms": "",
        "encoded_length": "",
        "correct_accepted": "",
        "wrong_rejected": "",
        "salt": "",
        "encoded_hash": "",
        "error_type": "",
        "error_message": "",
    }

    try:

        encoded, hash_ms = timed(
            lambda: make_hash(
                algorithm,
                parameter,
                password
            )
        )

        accepted, correct_ms = timed(
            lambda: verify_hash(
                algorithm,
                encoded,
                password
            )
        )

        wrong_accepted, wrong_ms = timed(
            lambda: verify_hash(
                algorithm,
                encoded,
                wrong_password
            )
        )

        validation_passed = (
            accepted and not wrong_accepted
        )

        row.update({
            "status": (
                "OK" if validation_passed
                else "VALIDATION_FAILED"
            ),
            "hash_ms": hash_ms,
            "verify_correct_ms": correct_ms,
            "verify_wrong_ms": wrong_ms,
            "encoded_length": len(encoded),
            "correct_accepted": accepted,
            "wrong_rejected": not wrong_accepted,
            "salt": extract_salt(
                algorithm,
                encoded
            ),
            "encoded_hash": encoded,
        })

    except Exception as error:

        expected_error = (
            algorithm == "bcrypt"
            and len(password) > 72
            and isinstance(error, ValueError)
            and "72" in str(error)
        )

        row.update({
            "status": (
                "EXPECTED_LIMIT"
                if expected_error
                else "ERROR"
            ),
            "error_type": type(error).__name__,
            "error_message": str(error),
        })

    return row


# ==========================================
# 7. CSV EXPORT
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
            fieldnames=list(rows[0].keys())
        )

        writer.writeheader()

        writer.writerows(rows)


# ==========================================
# 8. STATISTICAL ANALYSIS
# ==========================================

def calculate_summary(rows, configs, datasets):

    summary = []

    for config in configs:

        code, algorithm, parameter = config

        for dataset in datasets:

            group = [
                row for row in rows
                if row["config"] == code
                and row["dataset"] == dataset["dataset"]
            ]

            valid = [
                row for row in group
                if row["status"] == "OK"
            ]

            item = {
                "config": code,
                "algorithm": algorithm,
                "parameter": parameter_text(parameter),
                "scenario": dataset["scenario"],
                "dataset": dataset["dataset"],
                "category": dataset["category"],
                "password_length_bytes": len(
                    dataset["password"]
                ),
                "total_attempts": len(group),
                "valid_samples": len(valid),
                "expected_limit": sum(
                    row["status"] == "EXPECTED_LIMIT"
                    for row in group
                ),
                "unexpected_errors": sum(
                    row["status"] == "ERROR"
                    for row in group
                ),
                "validation_failed": sum(
                    row["status"] == "VALIDATION_FAILED"
                    for row in group
                )
            }

            for metric in [
                "hash_ms",
                "verify_correct_ms",
                "verify_wrong_ms"
            ]:

                values = [
                    row[metric] for row in valid
                ]

                item[f"{metric}_mean"] = (
                    statistics.mean(values)
                    if values else ""
                )

                item[f"{metric}_median"] = (
                    statistics.median(values)
                    if values else ""
                )

                item[f"{metric}_stdev"] = (
                    statistics.stdev(values)
                    if len(values) > 1 else ""
                )

                item[f"{metric}_min"] = (
                    min(values) if values else ""
                )

                item[f"{metric}_max"] = (
                    max(values) if values else ""
                )

            item.update({
                "encoded_length_min": (
                    min(
                        row["encoded_length"]
                        for row in valid
                    ) if valid else ""
                ),
                "encoded_length_max": (
                    max(
                        row["encoded_length"]
                        for row in valid
                    ) if valid else ""
                ),
                "correct_accepted": sum(
                    row["correct_accepted"] is True
                    for row in valid
                ),
                "wrong_rejected": sum(
                    row["wrong_rejected"] is True
                    for row in valid
                ),
                "unique_salts": len({
                    row["salt"] for row in valid
                }),
                "unique_hashes": len({
                    row["encoded_hash"]
                    for row in valid
                }),
            })

            summary.append(item)

    return summary


# ==========================================
# 9. PERFORMANCE COMPARISON
# ==========================================

def add_comparison(summary):

    references = {
        (row["config"], row["scenario"]): row

        for row in summary

        if row["dataset"] in ["D04", "C01"]
        and row["valid_samples"] > 0
    }

    for row in summary:

        reference = references.get(
            (row["config"], row["scenario"])
        )

        for metric in [
            "hash_ms",
            "verify_correct_ms",
            "verify_wrong_ms"
        ]:

            median_key = f"{metric}_median"

            current = row[median_key]

            baseline = (
                reference[median_key]
                if reference else ""
            )

            row[f"{metric}_reference_median"] = baseline

            if current != "" and baseline != "":

                row[f"{metric}_delta"] = (
                    current - baseline
                )

                row[f"{metric}_change_percent"] = (
                    (current - baseline)
                    / baseline * 100
                )

            else:

                row[f"{metric}_delta"] = ""
                row[f"{metric}_change_percent"] = ""

    return summary


# ==========================================
# 10. GRAPH GENERATION
# ==========================================

def plot_length(summary, metric, title, path, repeats):

    fig, ax = plt.subplots(figsize=(12, 6))

    for code, algorithm, parameter in CONFIGS:

        group = [
            row for row in summary
            if row["config"] == code
            and row["scenario"] == "password_length"
            and row["valid_samples"] > 0
        ]

        if not group:
            continue

        x = [
            row["password_length_bytes"]
            for row in group
        ]

        y = [
            row[metric] for row in group
        ]

        ax.plot(
            x,
            y,
            marker="o",
            label=code
        )

    ax.set_xscale("log", base=2)

    ax.set_xticks(PASSWORD_LENGTHS)

    ax.set_xticklabels(
        PASSWORD_LENGTHS,
        rotation=45
    )

    ax.set_xlabel("Password length (bytes)")
    ax.set_ylabel("Median time (ms)")
    ax.set_title(f"{title} (n={repeats})")

    ax.grid(True, alpha=0.3)
    ax.legend()

    fig.tight_layout()
    fig.savefig(path, dpi=200)

    plt.close(fig)


def plot_complexity(
    summary,
    metric,
    title,
    path,
    repeats
):

    fig, ax = plt.subplots(figsize=(12, 6))

    labels = [
        item[0]
        for item in COMPLEXITY_PASSWORDS
    ]

    width = 0.15

    for index, (code, _, _) in enumerate(CONFIGS):

        values = []

        for label in labels:

            row = next(
                (
                    row for row in summary
                    if row["config"] == code
                    and row["dataset"] == label
                ),
                None
            )

            values.append(
                row[metric]
                if row and row["valid_samples"] > 0
                else float("nan")
            )

        positions = [
            i + (index - 2) * width
            for i in range(len(labels))
        ]

        ax.bar(
            positions,
            values,
            width=width,
            label=code
        )

    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels)

    ax.set_xlabel("Password category")
    ax.set_ylabel("Median time (ms)")
    ax.set_title(f"{title} (n={repeats})")

    ax.legend()
    ax.grid(axis="y", alpha=0.3)

    fig.tight_layout()
    fig.savefig(path, dpi=200)

    plt.close(fig)


# ==========================================
# 11. ENVIRONMENT INFORMATION
# ==========================================

def get_environment(repeats, seed):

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
        "experiment": "Password variation benchmark",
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
        "repetitions": repeats,
        "warmups_per_combination": 1,
        "random_seed": seed,
        "execution_order": "Randomized blocks",
        "salt_mode": "Fixed for controlled experiment",
        "fixed_salt_hex": FIXED_SALT.hex(),
        "bcrypt_salts": {
            str(cost): salt.decode("ascii")
            for cost, salt in BCRYPT_SALTS.items()
        },
        "baseline_password_length": len(
            BASELINE_PASSWORD
        ),
        "cpu_percent_before": psutil.cpu_percent(
            interval=1
        )
    }


# ==========================================
# 12. MAIN EXPERIMENT
# ==========================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--repeats",
        type=int,
        default=30
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=2026
    )

    parser.add_argument(
        "--out",
        type=Path,
        default=Path("results_password_variation")
    )

    args = parser.parse_args()

    if args.repeats < 1:
        parser.error("Repetitions must be positive")

    if args.out.exists():

        if any(args.out.iterdir()):

            parser.error(
                "Output directory is not empty. "
                "Use a new --out directory."
            )

    args.out.mkdir(
        parents=True,
        exist_ok=True
    )

    datasets = build_datasets()

    combinations = [
        (config, dataset)
        for config in CONFIGS
        for dataset in datasets
    ]

    rng = random.Random(args.seed)

    environment = get_environment(
        args.repeats,
        args.seed
    )

    environment["datasets"] = [
        {
            "dataset": item["dataset"],
            "scenario": item["scenario"],
            "category": item["category"],
            "password_ascii": item["password"].decode("ascii"),
            "length_bytes": len(item["password"])
        }
        for item in datasets
    ]

    rows = []
    warmups = []

    print("=" * 65)
    print("PASSWORD VARIATION BENCHMARK")
    print("=" * 65)
    print(f"Configurations : {len(CONFIGS)}")
    print(f"Datasets       : {len(datasets)}")
    print(f"Repetitions    : {args.repeats}")
    print(f"Combinations   : {len(combinations)}")
    print(f"Total attempts : {len(combinations) * args.repeats}")
    print("=" * 65)

    # Warm-up per configuration and dataset.

    print("\n[1] Running warm-up...", flush=True)

    warmup_order = combinations.copy()
    rng.shuffle(warmup_order)

    for config, dataset in warmup_order:

        row = run_sample(
            config,
            dataset,
            0
        )

        warmups.append(row)

    write_csv(
        args.out / "warmup_results.csv",
        warmups
    )

    unexpected_warmups = [
        row for row in warmups
        if row["status"] not in [
            "OK",
            "EXPECTED_LIMIT"
        ]
    ]

    if unexpected_warmups:

        raise RuntimeError(
            "Unexpected warm-up errors. "
            "Inspect warmup_results.csv"
        )

    print("[OK] Warm-up completed")

    # Randomize execution order in every block
    # to reduce systematic order bias.

    print("\n[2] Running benchmark...", flush=True)

    sequence = 0

    for repetition in range(
        1,
        args.repeats + 1
    ):

        block = combinations.copy()
        rng.shuffle(block)

        for config, dataset in block:

            row = run_sample(
                config,
                dataset,
                repetition
            )

            sequence += 1
            row["sequence"] = sequence

            rows.append(row)

        # Save raw data after every block.

        write_csv(
            args.out / "password_variation_raw.csv",
            rows
        )

        print(
            f"Block {repetition:02d}/{args.repeats:02d}"
            f" | Attempts: {len(rows)}"
            f" | OK: {sum(r['status'] == 'OK' for r in rows)}"
            f" | Limits: {sum(r['status'] == 'EXPECTED_LIMIT' for r in rows)}",
            flush=True
        )

    environment["end"] = (
        datetime.now().astimezone().isoformat()
    )

    # Generate statistics.

    print("\n[3] Calculating statistics...")

    summary = calculate_summary(
        rows,
        CONFIGS,
        datasets
    )

    summary = add_comparison(summary)

    errors = [
        row for row in rows
        if row["status"] != "OK"
    ]

    write_csv(
        args.out / "password_variation_summary.csv",
        summary
    )

    write_csv(
        args.out / "password_variation_errors.csv",
        errors
    )

    environment.update({
        "total_attempts": len(rows),
        "valid_samples": sum(
            row["status"] == "OK"
            for row in rows
        ),
        "expected_limits": sum(
            row["status"] == "EXPECTED_LIMIT"
            for row in rows
        ),
        "unexpected_errors": sum(
            row["status"] == "ERROR"
            for row in rows
        ),
        "validation_failed": sum(
            row["status"] == "VALIDATION_FAILED"
            for row in rows
        )
    })

    (
        args.out / "password_variation_environment.json"
    ).write_text(
        json.dumps(environment, indent=2),
        encoding="utf-8"
    )

    # Generate charts.

    print("\n[4] Generating charts...")

    for metric, operation in [
        ("hash_ms_median", "Hashing"),
        ("verify_correct_ms_median", "Verification"),
        ("verify_wrong_ms_median", "Wrong Password")
    ]:

        plot_length(
            summary,
            metric,
            f"Password Length vs {operation} Time",
            args.out / f"chart_length_{metric}.png",
            args.repeats
        )

        plot_complexity(
            summary,
            metric,
            f"Password Category vs {operation} Time",
            args.out / f"chart_complexity_{metric}.png",
            args.repeats
        )

    # Final report.

    print("\n" + "=" * 65)
    print("EXPERIMENT COMPLETED")
    print("=" * 65)

    print(
        f"Total attempts     : "
        f"{environment['total_attempts']}"
    )

    print(
        f"Valid samples      : "
        f"{environment['valid_samples']}"
    )

    print(
        f"Expected limits    : "
        f"{environment['expected_limits']}"
    )

    print(
        f"Unexpected errors  : "
        f"{environment['unexpected_errors']}"
    )

    print(
        f"Validation failures: "
        f"{environment['validation_failed']}"
    )

    print(
        f"Timed operations   : "
        f"{environment['valid_samples'] * 3}"
    )

    print(
        f"Output directory   : "
        f"{args.out.resolve()}"
    )

    print("=" * 65)

    if (
        environment["unexpected_errors"]
        or environment["validation_failed"]
    ):

        raise SystemExit(1)


if __name__ == "__main__":
    main()
