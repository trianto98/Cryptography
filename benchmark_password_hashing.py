
import argparse, base64, csv, hashlib, hmac, json, os, platform, secrets, ssl, statistics, time
from datetime import datetime
from importlib.metadata import version
from pathlib import Path
import bcrypt, psutil
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt

PASSWORD = b'ResearchLab@2026!'
WRONG = b'ResearchLab@2026?'

CONFIGS = [
    ('A1', 'Argon2id', 0),
    ('B1', 'bcrypt', 10),
    ('B2', 'bcrypt', 12),
    ('P1', 'PBKDF2-HMAC-SHA256', 600000),
    ('P2', 'PBKDF2-HMAC-SHA256', 1200000)
]

PH = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID
)


def enc(b):
    return base64.b64encode(b).decode('ascii')


def make(alg, param):
    if alg == 'Argon2id':
        return PH.hash(PASSWORD)

    if alg == 'bcrypt':
        return bcrypt.hashpw(
            PASSWORD,
            bcrypt.gensalt(rounds=param)
        ).decode('ascii')

    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        'sha256',
        PASSWORD,
        salt,
        param,
        dklen=32
    )

    return f'pbkdf2-sha256${param}${enc(salt)}${enc(digest)}'


def verify(alg, encoded, password):
    if alg == 'Argon2id':
        try:
            return PH.verify(encoded, password)
        except VerifyMismatchError:
            return False

    if alg == 'bcrypt':
        return bcrypt.checkpw(
            password,
            encoded.encode('ascii')
        )

    _, iterations, salt, digest = encoded.split('$')

    expected = base64.b64decode(digest)

    actual = hashlib.pbkdf2_hmac(
        'sha256',
        password,
        base64.b64decode(salt),
        int(iterations),
        dklen=len(expected)
    )

    return hmac.compare_digest(actual, expected)


def salt_of(alg, encoded):
    if alg == 'Argon2id':
        return encoded.split('$')[4]

    if alg == 'bcrypt':
        return encoded.split('$')[3][:22]

    return encoded.split('$')[2]


def timed(fn):
    start = time.perf_counter_ns()
    result = fn()

    return result, (time.perf_counter_ns() - start) / 1e6


def sample(code, alg, param, i):
    encoded, ht = timed(
        lambda: make(alg, param)
    )

    good, vt = timed(
        lambda: verify(alg, encoded, PASSWORD)
    )

    bad, wt = timed(
        lambda: verify(alg, encoded, WRONG)
    )

    return dict(
        config=code,
        algorithm=alg,
        parameter=param if param else 'm=19456,t=2,p=1',
        repetition=i,
        hash_ms=ht,
        verify_correct_ms=vt,
        verify_wrong_ms=wt,
        encoded_length=len(encoded),
        correct_accepted=good,
        wrong_rejected=not bad,
        salt=salt_of(alg, encoded),
        encoded_hash=encoded
    )


def write_csv(path, rows):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(
            f,
            fieldnames=list(rows[0])
        )

        w.writeheader()
        w.writerows(rows)


def main():
    p = argparse.ArgumentParser()

    p.add_argument(
        '--repeats',
        type=int,
        default=30
    )

    p.add_argument(
        '--out',
        type=Path,
        default=Path('results')
    )

    a = p.parse_args()

    if a.repeats < 20:
        p.error('At least 20 repetitions required')

    a.out.mkdir(parents=True, exist_ok=True)

    names = [
        'benchmark_raw.csv',
        'benchmark_summary.csv',
        'benchmark_environment.json',
        'chart_hashing_median.png',
        'chart_verification_median.png'
    ]

    if any((a.out / n).exists() for n in names):
        p.error(
            'Output already exists; use a new --out directory'
        )

    cpu = platform.processor()

    if Path('/proc/cpuinfo').exists():
        cpu = next(
            (
                l.split(':', 1)[1].strip()
                for l in Path('/proc/cpuinfo').read_text().splitlines()
                if l.startswith('model name')
            ),
            cpu
        )

    env = dict(
        start=datetime.now().astimezone().isoformat(),
        os=platform.platform(),
        os_release=platform.freedesktop_os_release()
        if hasattr(platform, 'freedesktop_os_release')
        and Path('/etc/os-release').exists()
        else {},
        cpu=cpu,
        architecture=platform.machine(),
        logical_cpu=os.cpu_count(),
        ram_bytes=psutil.virtual_memory().total,
        python=platform.python_version(),
        openssl=ssl.OPENSSL_VERSION,
        libraries={
            x: version(x)
            for x in [
                'argon2-cffi',
                'bcrypt',
                'matplotlib',
                'psutil'
            ]
        },
        repetitions=a.repeats,
        warmups_per_config=1,
        order=[c[0] for c in CONFIGS],
        password_length_bytes=len(PASSWORD),
        cpu_percent_before=psutil.cpu_percent(interval=1)
    )

    rows = []
    summary = []

    for code, alg, param in CONFIGS:

        print(
            f'{code} {alg}: warm-up + {a.repeats} repetitions',
            flush=True
        )

        warm = sample(code, alg, param, 0)

        if not (
            warm['correct_accepted']
            and warm['wrong_rejected']
        ):
            raise RuntimeError(
                'Warm-up validation failed'
            )

        group = [
            sample(code, alg, param, i)
            for i in range(1, a.repeats + 1)
        ]

        rows.extend(group)

        s = dict(
            config=code,
            algorithm=alg,
            parameter=group[0]['parameter'],
            n=len(group)
        )

        for key in [
            'hash_ms',
            'verify_correct_ms',
            'verify_wrong_ms'
        ]:

            vals = [r[key] for r in group]

            for label, fn in [
                ('mean', statistics.mean),
                ('median', statistics.median),
                ('stdev', statistics.stdev),
                ('min', min),
                ('max', max)
            ]:
                s[f'{key}_{label}'] = fn(vals)

        s.update(
            encoded_length_min=min(
                r['encoded_length'] for r in group
            ),
            encoded_length_max=max(
                r['encoded_length'] for r in group
            ),
            correct_accepted=sum(
                r['correct_accepted'] for r in group
            ),
            wrong_rejected=sum(
                r['wrong_rejected'] for r in group
            ),
            unique_salts=len(
                {r['salt'] for r in group}
            )
        )

        summary.append(s)

        print(
            f"  median hash={s['hash_ms_median']:.3f} ms; "
            f"correct={s['correct_accepted']}/{a.repeats}; "
            f"rejected={s['wrong_rejected']}/{a.repeats}; "
            f"unique salts={s['unique_salts']}/{a.repeats}",
            flush=True
        )

    env['end'] = datetime.now().astimezone().isoformat()

    write_csv(
        a.out / names[0],
        rows
    )

    write_csv(
        a.out / names[1],
        summary
    )

    (a.out / names[2]).write_text(
        json.dumps(env, indent=2),
        encoding='utf-8'
    )

    for key, title, name in [
        (
            'hash_ms_median',
            'Median waktu hashing',
            names[3]
        ),
        (
            'verify_correct_ms_median',
            'Median waktu verifikasi password benar',
            names[4]
        )
    ]:

        fig, ax = plt.subplots(figsize=(9, 5))

        bars = ax.bar(
            [s['config'] for s in summary],
            [s[key] for s in summary]
        )

        ax.bar_label(
            bars,
            fmt='%.2f',
            padding=3
        )

        ax.set_title(
            f'{title} (n={a.repeats} per konfigurasi)'
        )

        ax.set_ylabel('Milidetik (ms)')

        ax.set_xlabel(
            'Konfigurasi: A1 Argon2id | B1/B2 bcrypt | P1/P2 PBKDF2'
        )

        ax.margins(y=.15)

        fig.tight_layout()

        fig.savefig(
            a.out / name,
            dpi=200
        )

        plt.close(fig)

    print(
        f'Finished: {len(rows)} samples, '
        f'{len(rows) * 3} timed operations. '
        f'Output: {a.out.resolve()}'
    )


if __name__ == '__main__':
    main()

