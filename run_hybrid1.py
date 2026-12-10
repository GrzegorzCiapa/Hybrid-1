"""Hybryda 1 (EQRNG Odra 5 -> ML-KEM + ML-DSA -> HKDF-SHA256 -> AES-256-GCM): pelny przebieg pomiarow.

Uzycie:
    python run_hybrid1.py                 # pelne pomiary (N=1000, warmup=50, 256 MB)
    python run_hybrid1.py --quick         # szybki test dymny calego potoku
"""

from __future__ import annotations

import argparse
import datetime
import logging
import os
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.environ.setdefault("OQS_INSTALL_PATH", str(Path.home() / "_oqs"))

POOL_SPECS = {
    "3Q": {"files": ["eqrng_3q.bin"], "expected_streams": 1},
    "4Q": {"files": ["eqrng_4q.bin", "sq3_4Q_secret.txt"], "expected_streams": 2},
    "5Q": {"files": ["eqrng_5q.bin", "sq3_5Q_secret.txt", "sq4_5Q_secret.txt"], "expected_streams": 3},
}
BENCH_POOL = "5Q"


def setup_logging(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.INFO)
    console.setFormatter(fmt)
    file = logging.FileHandler(out_dir / "run.log", mode="w", encoding="utf-8")
    file.setLevel(logging.DEBUG)
    file.setFormatter(fmt)
    root.handlers[:] = [console, file]
    logging.getLogger("oqs").setLevel(logging.WARNING)
    logging.getLogger("matplotlib").setLevel(logging.WARNING)
    logging.getLogger("PIL").setLevel(logging.WARNING)


def load_pools(data_dir: Path):
    from hybrid1.entropy_pool import EQRNGEntropyPool

    pools, budget_in = {}, {}
    for name, spec in POOL_SPECS.items():
        paths = [data_dir / f for f in spec["files"]]
        present = [p for p in paths if p.exists()]
        if not present or present[0] != paths[0]:
            raise SystemExit(f"Brak pliku podstawowego puli {name}: {paths[0]}")
        pool = EQRNGEntropyPool(present, name)
        single = pool.segments[0].n_bytes
        complete = len(present) == spec["expected_streams"]
        budget_in[name] = {
            "acquisition_B": pool.size if complete else spec["expected_streams"] * single,
            "single_stream_B": single,
            "n_streams": spec["expected_streams"],
            "complete": complete,
        }
        if not complete:
            logging.warning("[%s] brak %d z %d strumieni - budzet entropii ekstrapolowany (k-1) x %d B",
                            name, spec["expected_streams"] - len(present), spec["expected_streams"], single)
        pools[name] = pool
    return pools, budget_in


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir", type=Path, default=BASE_DIR / "Data")
    ap.add_argument("--out", type=Path, default=BASE_DIR / "hybrid1_results")
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--n-rsa-keygen", type=int, default=100)
    ap.add_argument("--dataplane-mb", type=int, default=256)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--quick", action="store_true", help="szybki test dymny (male N, 16 MB)")
    ap.add_argument("--no-pin", action="store_true", help="bez przypinania do rdzenia P")
    ap.add_argument("--report-only", action="store_true",
                    help="bez pomiarow: odtworz CSV, LaTeX i wykresy z istniejacego results.json")
    args = ap.parse_args()

    if args.report_only:
        import json
        from hybrid1.reporting import export_all

        results = json.loads((args.out / "results.json").read_text(encoding="utf-8"))
        logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(name)s: %(message)s")
        export_all(results, args.out)
        return 0

    setup_logging(args.out)
    log = logging.getLogger("hybrid1")
    t_start = time.time()

    from hybrid1 import __version__
    from hybrid1.benchmarks import MB, BenchConfig, pin_to_performance_core, run_all
    from hybrid1.entropy_pool import EQRNGEntropyPool, liboqs_info
    from hybrid1.network_model import entropy_budget, measure_wire_sizes, network_model
    from hybrid1.reporting import collect_environment, export_all

    oqs_info = liboqs_info()
    missing = [a for a, ok in {**oqs_info["kem_supported"], **oqs_info["sig_supported"]}.items() if not ok]
    missing += [s for s, ok in oqs_info["symbols"].items() if not ok]
    if missing:
        raise SystemExit(f"Natywny liboqs niekompletny ({', '.join(missing)}) - przerwano, bez zastepowania "
                         "implementacja Pythona.")
    log.info("liboqs %s (%s), liboqs-python %s", oqs_info["liboqs_version"], oqs_info["library_path"],
             oqs_info["liboqs_python_version"])

    if args.quick:
        cfg = BenchConfig(n=30, warmup=5, n_rsa_keygen=5, warmup_rsa_keygen=1, n_frames=300, n_frames_pqc=100,
                          dataplane_bytes=16 * MB, dataplane_reps=1, rekey_periods=(None, 4 * MB, MB))
    else:
        cfg = BenchConfig(n=args.n, warmup=args.warmup, n_rsa_keygen=args.n_rsa_keygen,
                          dataplane_bytes=args.dataplane_mb * MB, dataplane_reps=args.reps)

    pinning = {"pinned": False} if args.no_pin else pin_to_performance_core()

    log.info("=== Pule EQRNG (IQM Odra 5) ===")
    pools, budget_in = load_pools(args.data_dir)
    for name, b in budget_in.items():
        log.info("  %s: akwizycja %d B (%d x ciag tajny, pojedynczy %d B)%s", name, b["acquisition_B"],
                 b["n_streams"], b["single_stream_B"], "" if b["complete"] else " [EKSTRAPOLACJA]")

    from hybrid1.crypto_schemes import build_suites, verify_eqrng_injection

    verify_pool = EQRNGEntropyPool([args.data_dir / f for f in POOL_SPECS[BENCH_POOL]["files"]
                                    if (args.data_dir / f).exists()], f"{BENCH_POOL}-weryfikacja")
    verification = verify_eqrng_injection(verify_pool)
    if not verification["all_passed"]:
        raise SystemExit("verify_eqrng_injection: test nie przeszedl - benchmarki przerwane")

    bench_pool = pools[BENCH_POOL]
    suites = build_suites(bench_pool)
    log.info("=== Benchmarki (pula %s, %d B) ===", bench_pool.name, bench_pool.size)
    bench = run_all(suites, bench_pool, cfg)

    log.info("=== Model sieci (Metryka 3) ===")
    sizes = measure_wire_sizes(suites)
    net = network_model(suites, bench["handshake"], bench["elementary"], sizes)
    log.info("=== Budzet entropii Odra 5 (Metryka 4) ===")
    budget = entropy_budget(budget_in, verification["draws_bytes"])

    results = {
        "meta": {
            "package": "hybrid1", "version": __version__,
            "generated": datetime.datetime.now().isoformat(timespec="seconds"),
            "runtime_s": None, "quick_mode": args.quick,
            "spec_note": "Pliki eqrng_certified_key.bin z Etapu 2 zawieraja pojedynczy ciag tajny S_Q2. Pelna "
                         "akwizycja: 3Q = 1 ciag, 4Q = S_Q2||S_Q3, 5Q = S_Q2||S_Q3||S_Q4 (kondycjoner SHA-256 "
                         "512->256 identyczny z Etapem 2).",
        },
        "environment": collect_environment(oqs_info, pinning),
        "pools": {n: {**p.stats(), **budget_in[n]} for n, p in pools.items()},
        "verification": verification,
        "benchmarks": bench,
        "network": net,
        "entropy_budget": budget,
    }
    results["meta"]["runtime_s"] = round(time.time() - t_start, 1)
    log.info("=== Eksport (%s) ===", args.out)
    export_all(results, args.out)
    log.info("Gotowe w %.1f s. Resetow puli benchmarkowej: %d %s", time.time() - t_start,
             bench_pool.reset_count, bench_pool.stats()["reset_reasons"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
