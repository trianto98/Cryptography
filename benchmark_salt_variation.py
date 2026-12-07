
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
import string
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

PASSWORD = b"ResearchLab@2026!"

CONFIGS = [
    ("A1", "Argon2id", 0),
    ("B1", "bcrypt", 10),
    ("B2", "bcrypt", 12),
    ("P1", "PBKDF2-HMAC-SHA256", 600000),
    ("P2", "PBKDF2-HMAC-SHA256", 1200000),
]

SCENARIOS = [
    ("S01", "Fixed password - Fixed salt"),
    ("S02", "Fixed password - Fresh salt - Pre-generated"),
    ("S03", "Fixed password - Fresh salt - Included"),
    ("S04", "Variable password - Fresh salt - Pre-generated"),
]

PH = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID
)

# Fixed salt is used for laboratory experiments only.
# Never reuse fixed salts in production.


# ==========================================
# 2. PASSWORD GENERATION
# ==========================================

def generate_passwords(count):

    alphabet = (
        string.ascii_letters
        + string.digits
        + "!@#$%^&*"
    )

    passwords = []
    used = {PASSWORD}

    while len(passwords) < count:

        password = "".join(
            secrets.choice(alphabet)
            for _ in range(len(PASSWORD))
        ).encode("ascii")

        if password not in used:

            passwords.append(password)
            used.add(password)

    return passwords


def generate_wrong_password(password):

    replacement = (
        b"X" if password[:1] != b"X"
        else b"Y"
    )

    return replacement + password[1:]


# ==========================================
# 3. SALT GENERATION
# ==========================================

def generate_salt(algorithm, parameter):

    if algorithm == "bcrypt":

        return bcrypt.gensalt(
            rounds=parameter
        )

    return secrets.token_bytes(16)


def prepare_salts(configs, repeats):

    fixed = {}
    fresh = {}

    for code, algorithm, parameter in configs:

        fixed[code] = generate_salt(
            algorithm,
            parameter
        )

        used = {fixed[code]}
        salts = []

        while len(salts) < repeats:

            salt = generate_salt(
                algorithm,
                parameter
            )

            if salt not in used:

                salts.append(salt)
                used.add(salt)

        fresh[code] = salts

    return fixed, fresh


# ==========================================
# 4. HASHING FUNCTIONS
# ==========================================

def b64_encode(value):

    return base64.b64encode(
        value
    ).decode("ascii")


def make_hash(
    algorithm,
    parameter,
    password,
    salt
):

    if algorithm == "Argon2id":

        return PH.hash(
            password,
            salt=salt
        )

    if algorithm == "bcrypt":

        return bcrypt.hashpw(
            password,
            salt
        ).decode("ascii")

    if algorithm == "PBKDF2-HMAC-SHA256":

        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password,
            salt,
            parameter,
            dklen=32
        )

        return (
            f"pbkdf2-sha256${parameter}"
            f"${b64_encode(salt)}"
            f"${b64_encode(digest)}"
        )

    raise ValueError("Unsupported algorithm")


# ==========================================
# 5. VERIFICATION FUNCTIONS
# ==========================================

def verify_hash(
    algorithm,
    encoded,
    password
):

    if algorithm == "Argon2id":

        try:

            return PH.verify(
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


def extract_salt(algorithm, encoded):

    if algorithm == "Argon2id":

        return encoded.split("$")[4]

    if algorithm == "bcrypt":

        return encoded.split("$")[3][:22]

    return encoded.split("$")[2]


def parameter_text(parameter):

    if parameter == 0:

        return "m=19456,t=2,p=1"

    return str(parameter)


# ==========================================
# 6. TIME MEASUREMENT
# ==========================================

def timed(function):

    start = time.perf_counter_ns()

    result = function()

    end = time.perf_counter_ns()

    return result, (end - start) / 1_000_000


# ==========================================
# 7. SINGLE EXPERIMENT SAMPLE
# ==========================================

def run_sample(
    config,
    scenario,
    repetition,
    fixed_salts,
    fresh_salts,
    variable_passwords
):

    code, algorithm, parameter = config

    scenario_code, description = scenario

    if scenario_code == "S04":

        password = variable_passwords[
            repetition - 1
        ]

    else:

        password = PASSWORD

    wrong_password = generate_wrong_password(
        password
    )

    row = {
        "config": code,
        "algorithm": algorithm,
        "parameter": parameter_text(parameter),
        "scenario": scenario_code,
        "description": description,
        "repetition": repetition,
        "password_ascii": password.decode("ascii"),
        "password_length_bytes": len(password),
        "salt_generation_included": (
            scenario_code == "S03"
        ),
        "status": "",
        "salt_generation_ms": "",
        "hash_core_ms": "",
        "hash_ms": "",
        "verify_correct_ms": "",
        "verify_wrong_ms": "",
        "encoded_length": "",
        "correct_accepted": "",
        "wrong_rejected": "",
        "salt": "",
        "encoded_hash": "",
        "error_type": "",
        "error_message": ""
    }

    try:

        # S01: fixed salt, generated previously.
        # S02: fresh salt, generated previously.
        # S03: salt generated inside timing window.
        # S04: variable password with fresh salt.
        #
        # S02 and S04 use the same salt for
        # the same configuration and repetition.

        if scenario_code == "S01":

            salt = fixed_salts[code]

        elif scenario_code in ["S02", "S04"]:

            salt = fresh_salts[code][
                repetition - 1
            ]

        else:

            salt = None

        start_total = time.perf_counter_ns()

        if scenario_code == "S03":

            salt, salt_ms = timed(
                lambda: generate_salt(
                    algorithm,
                    parameter
                )
            )

        else:

            salt_ms = 0.0

        encoded, core_ms = timed(
            lambda: make_hash(
                algorithm,
                parameter,
                password,
                salt
            )
        )

        end_total = time.perf_counter_ns()

        total_ms = (
            end_total - start_total
        ) / 1_000_000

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
                "OK"
                if validation_passed
                else "VALIDATION_FAILED"
            ),
            "salt_generation_ms": salt_ms,
            "hash_core_ms": core_ms,
            "hash_ms": total_ms,
            "verify_correct_ms": correct_ms,
            "verify_wrong_ms": wrong_ms,
            "encoded_length": len(encoded),
            "correct_accepted": accepted,
            "wrong_rejected": not wrong_accepted,
            "salt": extract_salt(
                algorithm,
                encoded
            ),
            "encoded_hash": encoded
        })

    except Exception as error:

        row.update({
            "status": "ERROR",
            "error_type": type(error).__name__,
            "error_message": str(error)
        })

    return row


# ==========================================
# 8. CSV EXPORT
# ==========================================

def write_csv(path, rows, fieldnames=None):

    if fieldnames is None:

        if not rows:

            return

        fieldnames = list(
            rows[0].keys()
        )

    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(rows)


# ==========================================
# 9. STATISTICAL ANALYSIS
# ==========================================

METRICS = [
    "salt_generation_ms",
    "hash_core_ms",
    "hash_ms",
    "verify_correct_ms",
    "verify_wrong_ms"
]


def calculate_summary(rows):

    summary = []

    for code, algorithm, parameter in CONFIGS:

        for scenario_code, description in SCENARIOS:

            group = [

                row for row in rows

                if row["config"] == code
                and row["scenario"] == scenario_code
            ]

            valid = [

                row for row in group

                if row["status"] == "OK"
            ]

            unique_salts = len({

                row["salt"]
                for row in valid
            })

            unique_hashes = len({

                row["encoded_hash"]
                for row in valid
            })

            expected_unique = (
                1 if scenario_code == "S01"
                else len(valid)
            )

            item = {
                "config": code,
                "algorithm": algorithm,
                "parameter": parameter_text(parameter),
                "scenario": scenario_code,
                "description": description,
                "total_attempts": len(group),
                "valid_samples": len(valid),
                "unexpected_errors": sum(
                    row["status"] == "ERROR"
                    for row in group
                ),
                "validation_failed": sum(
                    row["status"] == "VALIDATION_FAILED"
                    for row in group
                ),
                "unique_passwords": len({
                    row["password_ascii"]
                    for row in valid
                }),
                "unique_salts": unique_salts,
                "unique_hashes": unique_hashes,
                "expected_unique_salts": expected_unique,
                "expected_unique_hashes": expected_unique,
                "salt_check_passed": (
                    bool(valid)
                    and unique_salts == expected_unique
                ),
                "hash_check_passed": (
                    bool(valid)
                    and unique_hashes == expected_unique
                ),
                "correct_accepted": sum(
                    row["correct_accepted"] is True
                    for row in valid
                ),
                "wrong_rejected": sum(
                    row["wrong_rejected"] is True
                    for row in valid
                )
            }

            for metric in METRICS:

                values = [
                    row[metric]
                    for row in valid
                ]

                # Zero means excluded from the timing
                # window, not measured zero-cost RNG.

                if (
                    metric == "salt_generation_ms"
                    and scenario_code != "S03"
                ):

                    values = []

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
                    min(values)
                    if values else ""
                )

                item[f"{metric}_max"] = (
                    max(values)
                    if values else ""
                )

            summary.append(item)

    return summary


# ==========================================
# 10. SCENARIO COMPARISON
# ==========================================

def calculate_comparison(summary):

    comparisons = []

    pairs = [
        (
            "S01",
            "S02",
            "Effect of changing salt"
        ),
        (
            "S02",
            "S03",
            "Effect of including salt generation"
        ),
        (
            "S02",
            "S04",
            "Effect of changing password"
        )
    ]

    lookup = {

        (row["config"], row["scenario"]): row

        for row in summary
    }

    for code, algorithm, parameter in CONFIGS:

        for reference, target, purpose in pairs:

            ref = lookup[(code, reference)]

            current = lookup[(code, target)]

            item = {
                "config": code,
                "algorithm": algorithm,
                "reference": reference,
                "target": target,
                "purpose": purpose
            }

            for metric in [
                "hash_core_ms",
                "hash_ms",
                "verify_correct_ms",
                "verify_wrong_ms"
            ]:

                baseline = ref[
                    f"{metric}_median"
                ]

                observed = current[
                    f"{metric}_median"
                ]

                item[f"{metric}_reference"] = (
                    baseline
                )

                item[f"{metric}_target"] = (
                    observed
                )

                if (
                    baseline != ""
                    and observed != ""
                    and baseline > 0
                ):

                    item[f"{metric}_delta"] = (
                        observed - baseline
                    )

                    item[f"{metric}_change_percent"] = (
                        (observed - baseline)
                        / baseline
                        * 100
                    )

                else:

                    item[f"{metric}_delta"] = ""

                    item[
                        f"{metric}_change_percent"
                    ] = ""

            comparisons.append(item)

    return comparisons


# ==========================================
# 11. GRAPH GENERATION
# ==========================================

def plot_scenarios(
    summary,
    metric,
    title,
    path,
    repeats
):

    fig, ax = plt.subplots(
        figsize=(11, 6)
    )

    labels = [
        item[0]
        for item in CONFIGS
    ]

    width = 0.18

    for index, (scenario, _) in enumerate(
        SCENARIOS
    ):

        values = []

        for code in labels:

            row = next(

                row for row in summary

                if row["config"] == code
                and row["scenario"] == scenario
            )

            value = row[metric]

            values.append(

                value
                if value != ""
                else float("nan")
            )

        positions = [

            i + (index - 1.5) * width

            for i in range(len(labels))
        ]

        ax.bar(
            positions,
            values,
            width=width,
            label=scenario
        )

    ax.set_xticks(
        range(len(labels))
    )

    ax.set_xticklabels(labels)

    ax.set_title(
        f"{title} (n={repeats})"
    )

    ax.set_xlabel("Algorithm configuration")

    ax.set_ylabel("Median time (ms)")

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


def plot_salt_generation(summary, path):

    group = [

        row for row in summary

        if row["scenario"] == "S03"
        and row["valid_samples"] > 0
    ]

    if not group:

        return

    labels = [
        row["config"]
        for row in group
    ]

    values = [

        row["salt_generation_ms_median"] * 1000

        for row in group
    ]

    fig, ax = plt.subplots(
        figsize=(9, 5)
    )

    bars = ax.bar(
        labels,
        values
    )

    ax.bar_label(
        bars,
        fmt="%.3f",
        padding=3
    )

    ax.set_title(
        "Median Salt Generation Time - S03"
    )

    ax.set_xlabel(
        "Algorithm configuration"
    )

    ax.set_ylabel(
        "Time (microseconds)"
    )

    ax.margins(y=0.2)

    fig.tight_layout()

    fig.savefig(
        path,
        dpi=200
    )

    plt.close(fig)


# ==========================================
# 12. ENVIRONMENT INFORMATION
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
        "experiment": "Salt variation benchmark",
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
        "random_seed": seed,
        "execution_order": "Randomized blocks",
        "warmups_per_combination": 1,
        "salt_length_bytes": 16,
        "password_length_bytes": len(PASSWORD),
        "fixed_password": PASSWORD.decode("ascii"),
        "paired_salts": "S02 and S04",
        "random_seed_scope": "Execution order only",
        "scenarios": dict(SCENARIOS),
        "cpu_percent_before": psutil.cpu_percent(
            interval=1
        )
    }


# ==========================================
# 13. MAIN EXPERIMENT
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
        default=Path("results_salt_variation")
    )

    args = parser.parse_args()

    if args.repeats < 1:

        parser.error(
            "Repetitions must be positive"
        )

    if args.out.exists():

        if any(args.out.iterdir()):

            parser.error(
                "Output directory is not empty. "
                "Use a different --out directory."
            )

    args.out.mkdir(
        parents=True,
        exist_ok=True
    )

    rng = random.Random(
        args.seed
    )

    environment = get_environment(
        args.repeats,
        args.seed
    )

    fixed_salts, fresh_salts = prepare_salts(
        CONFIGS,
        args.repeats
    )

    variable_passwords = generate_passwords(
        args.repeats
    )

    combinations = [

        (config, scenario)

        for config in CONFIGS

        for scenario in SCENARIOS
    ]

    environment["variable_passwords"] = [

        password.decode("ascii")

        for password in variable_passwords
    ]

    environment["fixed_salts"] = {

        code: salt.hex()

        for code, salt in fixed_salts.items()
    }

    environment["fixed_salt_metadata_format"] = (
        "Hex-encoded salt argument; bcrypt includes "
        "version and cost header"
    )

    metadata_path = (
        args.out / "salt_variation_environment.json"
    )

    metadata_path.write_text(
        json.dumps(environment, indent=2),
        encoding="utf-8"
    )

    print("=" * 65)
    print("SALT VARIATION BENCHMARK")
    print("=" * 65)

    print(f"Configurations : {len(CONFIGS)}")
    print(f"Scenarios      : {len(SCENARIOS)}")
    print(f"Repetitions    : {args.repeats}")
    print(f"Combinations   : {len(combinations)}")

    print(
        f"Total attempts : "
        f"{len(combinations) * args.repeats}"
    )

    print("=" * 65)

    # --------------------------------------
    # WARM-UP
    # --------------------------------------

    print(
        "\n[1] Running warm-up...",
        flush=True
    )

    warm_fixed, warm_fresh = prepare_salts(
        CONFIGS,
        1
    )

    warm_passwords = generate_passwords(1)

    warmup_order = combinations.copy()

    rng.shuffle(warmup_order)

    warmups = []

    for config, scenario in warmup_order:

        row = run_sample(
            config,
            scenario,
            1,
            warm_fixed,
            warm_fresh,
            warm_passwords
        )

        row["repetition"] = 0

        warmups.append(row)

    write_csv(
        args.out / "warmup_results.csv",
        warmups
    )

    if any(
        row["status"] != "OK"
        for row in warmups
    ):

        raise RuntimeError(
            "Warm-up failed. "
            "Inspect warmup_results.csv"
        )

    print("[OK] Warm-up completed")

    # --------------------------------------
    # MAIN BENCHMARK
    # --------------------------------------

    print(
        "\n[2] Running benchmark...",
        flush=True
    )

    rows = []

    sequence = 0

    for repetition in range(
        1,
        args.repeats + 1
    ):

        block = combinations.copy()

        rng.shuffle(block)

        for config, scenario in block:

            row = run_sample(
                config,
                scenario,
                repetition,
                fixed_salts,
                fresh_salts,
                variable_passwords
            )

            sequence += 1

            row["sequence"] = sequence

            rows.append(row)

        write_csv(
            args.out / "salt_variation_raw.csv",
            rows
        )

        valid_count = sum(

            row["status"] == "OK"

            for row in rows
        )

        print(
            f"Block {repetition:02d}/{args.repeats:02d}"
            f" | Attempts: {len(rows)}"
            f" | OK: {valid_count}"
            f" | Failed: {len(rows) - valid_count}",
            flush=True
        )

    environment["end"] = (
        datetime.now().astimezone().isoformat()
    )

    # --------------------------------------
    # STATISTICS
    # --------------------------------------

    print(
        "\n[3] Calculating statistics..."
    )

    summary = calculate_summary(
        rows
    )

    comparisons = calculate_comparison(
        summary
    )

    errors = [

        row for row in rows

        if row["status"] != "OK"
    ]

    write_csv(
        args.out / "salt_variation_summary.csv",
        summary
    )

    write_csv(
        args.out / "salt_variation_comparison.csv",
        comparisons
    )

    write_csv(
        args.out / "salt_variation_errors.csv",
        errors,
        fieldnames=list(rows[0].keys())
    )

    # Check that S02 and S04 use matching
    # salt values for every paired repetition.

    lookup = {

        (
            row["config"],
            row["scenario"],
            row["repetition"]
        ): row

        for row in rows
    }

    paired_salt_failures = 0

    for code, _, _ in CONFIGS:

        for repetition in range(
            1,
            args.repeats + 1
        ):

            s02 = lookup[
                (code, "S02", repetition)
            ]

            s04 = lookup[
                (code, "S04", repetition)
            ]

            if (
                s02["status"] != "OK"
                or s04["status"] != "OK"
                or s02["salt"] != s04["salt"]
            ):

                paired_salt_failures += 1

    environment.update({
        "total_attempts": len(rows),
        "valid_samples": sum(
            row["status"] == "OK"
            for row in rows
        ),
        "unexpected_errors": sum(
            row["status"] == "ERROR"
            for row in rows
        ),
        "validation_failed": sum(
            row["status"] == "VALIDATION_FAILED"
            for row in rows
        ),
        "salt_check_failures": sum(
            not row["salt_check_passed"]
            for row in summary
        ),
        "hash_check_failures": sum(
            not row["hash_check_passed"]
            for row in summary
        ),
        "paired_salt_failures": paired_salt_failures
    })

    metadata_path.write_text(
        json.dumps(environment, indent=2),
        encoding="utf-8"
    )

    # --------------------------------------
    # CHARTS
    # --------------------------------------

    print(
        "\n[4] Generating charts..."
    )

    for metric, title in [
        (
            "hash_ms_median",
            "Salt Variation - Total Hashing Time"
        ),
        (
            "hash_core_ms_median",
            "Salt Variation - Hashing Without Salt Generation"
        ),
        (
            "verify_correct_ms_median",
            "Salt Variation - Correct Password Verification"
        ),
        (
            "verify_wrong_ms_median",
            "Salt Variation - Wrong Password Verification"
        )
    ]:

        plot_scenarios(
            summary,
            metric,
            title,
            args.out / f"chart_{metric}.png",
            args.repeats
        )

    plot_salt_generation(
        summary,
        args.out / "chart_salt_generation.png"
    )

    # --------------------------------------
    # FINAL REPORT
    # --------------------------------------

    print("\n" + "=" * 65)
    print("EXPERIMENT COMPLETED")
    print("=" * 65)

    for label, key in [
        ("Total attempts", "total_attempts"),
        ("Valid samples", "valid_samples"),
        ("Unexpected errors", "unexpected_errors"),
        ("Validation failures", "validation_failed"),
        ("Salt check failures", "salt_check_failures"),
        ("Hash check failures", "hash_check_failures"),
        ("Paired salt failures", "paired_salt_failures")
    ]:

        print(
            f"{label:<22}: "
            f"{environment[key]}"
        )

    print(
        f"{'Timed operations':<22}: "
        f"{environment['valid_samples'] * 3}"
    )

    print(
        f"{'Output directory':<22}: "
        f"{args.out.resolve()}"
    )

    print("=" * 65)

    if (
        environment["unexpected_errors"]
        or environment["validation_failed"]
        or environment["salt_check_failures"]
        or environment["hash_check_failures"]
        or environment["paired_salt_failures"]
    ):

        raise SystemExit(1)


if __name__ == "__main__":

    main()
