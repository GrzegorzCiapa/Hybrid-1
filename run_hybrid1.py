"""Hybryda 1 (EQRNG v2 Odra 5 -> ML-KEM + ML-DSA -> HKDF-SHA384 -> AES-256-GCM): pelny przebieg pomiarow.

Uzycie:
    python run_hybrid1.py                 # pelne pomiary (N=1000, warmup=50, 256 MiB)
    python run_hybrid1.py --quick         # szybki test dymny calego potoku
    python run_hybrid1.py --report-only   # eksport tabel i wykresow z istniejacego results.json
"""

from __future__ import annotations

import argparse
import datetime
import json
import logging
import os
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.environ.setdefault("OQS_INSTALL_PATH", str(Path.home() / "_oqs"))

POOL_SPECS = {
    "3Q": {
        "bin": "pool_3q.bin",
        "manifest": "pool_3q_manifest.json",
        "campaign": "A_3q",
        "expected_streams": 1,
    },
    "4Q": {
        "bin": "pool_4q.bin",
        "manifest": "pool_4q_manifest.json",
        "campaign": "C_4q",
        "expected_streams": 2,
    },
    "5Q": {
        "bin": "pool_5q.bin",
        "manifest": "pool_5q_manifest.json",
        "campaign": "B_5q",
        "expected_streams": 3,
    },
}
BENCH_POOL = "5Q"
VERIFY_SLICE_BYTES = 8192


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


def load_pools(data_dir: Path, *, allow_replay_for_bench: bool = True):
    """Wczytuje pule EQRNG v2 z twarda weryfikacja manifestow SHA-256 i metryk headline.json (bez ekstrapolacji)."""
    from hybrid1.entropy_pool import (
        EQRNGEntropyPool,
        extract_headline_metrics,
        sanitize_repo_path,
        verify_pool_manifest,
    )

    data_dir = Path(data_dir)
    headline_path = data_dir / "headline.json"
    if not headline_path.exists():
        raise SystemExit(f"Brak pliku metryk kampanii EQRNG v2: {sanitize_repo_path(headline_path, BASE_DIR)}")

    pools, budget_in = {}, {}
    for name, spec in POOL_SPECS.items():
        bin_path = data_dir / spec["bin"]
        manifest_path = data_dir / spec["manifest"]
        try:
            manifest_info = verify_pool_manifest(bin_path, manifest_path)
            if manifest_info["n_streams"] != spec["expected_streams"]:
                raise ValueError(
                    f"Liczba strumieni w manifescie {manifest_path.name} ({manifest_info['n_streams']}) "
                    f"!= oczekiwana ({spec['expected_streams']})"
                )
            headline_info = extract_headline_metrics(headline_path, spec["campaign"], manifest_info["streams"])
        except (FileNotFoundError, ValueError, KeyError, json.JSONDecodeError if "json" in globals() else Exception) as exc:
            raise SystemExit(f"Blad weryfikacji puli {name}: {exc}") from exc

        pool = EQRNGEntropyPool(
            bin_path,
            name,
            allow_replay=(allow_replay_for_bench and name == BENCH_POOL),
            manifest_info=manifest_info,
            headline_info=headline_info,
            base_dir=BASE_DIR,
        )
        single_B = manifest_info["streams"][0]["output_bytes"]
        budget_in[name] = {
            "campaign": spec["campaign"],
            "acquisition_B": pool.size,
            "single_stream_B": single_B,
            "n_streams": manifest_info["n_streams"],
            "discarded_bits": manifest_info["discarded_bits"],
            "manifest_verified": True,
            "complete": True,
            "headline": headline_info,
        }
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
    ap.add_argument("--quick", action="store_true", help="szybki test dymny (male N, 16 MiB)")
    ap.add_argument("--no-pin", action="store_true", help="bez przypinania do rdzenia P")
    ap.add_argument(
        "--report-only",
        action="store_true",
        help="bez pomiarow: odtworz CSV, LaTeX i wykresy z istniejacego results.json",
    )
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
    from hybrid1.benchmarks import MiB, BenchConfig, pin_to_performance_core, run_all
    from hybrid1.entropy_pool import liboqs_info, sanitize_repo_path
    from hybrid1.network_model import entropy_budget, measure_wire_sizes, network_model
    from hybrid1.reporting import collect_environment, export_all

    oqs_info = liboqs_info()
    missing = [a for a, ok in {**oqs_info["kem_supported"], **oqs_info["sig_supported"]}.items() if not ok]
    missing += [s for s, ok in oqs_info["symbols"].items() if not ok and s != "OQS_CPU_has_extension"]
    if missing:
        raise SystemExit(
            f"Natywny liboqs niekompletny ({', '.join(missing)}) - przerwano, bez zastepowania implementacja Pythona."
        )
    log.info(
        "liboqs %s (%s), liboqs-python %s",
        oqs_info["liboqs_version"], oqs_info["library_path"], oqs_info["liboqs_python_version"],
    )

    if args.quick:
        cfg = BenchConfig(
            n=30, warmup=5, n_rsa_keygen=5, warmup_rsa_keygen=1,
            n_x509_verify=1000, warmup_x509_verify=10,
            n_frames=300, n_frames_pqc=100,
            dataplane_bytes=16 * MiB, dataplane_reps=1,
            rekey_periods=(None, 4 * MiB, MiB),
        )
    else:
        cfg = BenchConfig(
            n=args.n, warmup=args.warmup, n_rsa_keygen=args.n_rsa_keygen,
            dataplane_bytes=args.dataplane_mb * MiB, dataplane_reps=args.reps,
        )

    pinning = {"pinned": False} if args.no_pin else pin_to_performance_core()

    log.info("=== Pule EQRNG v2 (IQM Odra 5, 14.12.2026) ===")
    pools, budget_in = load_pools(args.data_dir, allow_replay_for_bench=True)
    for name, b in budget_in.items():
        tm = b["headline"]["timing"]
        mc = b["headline"]["min_entropy_sp800_90b_mcv"]
        log.info(
            "  %s (%s): %d B (%d x S_priv, odrzucono %d b) | rata wall=%.2f b/s, QPU=%.2f b/s | min(512*H_min)=%.2f b",
            name, b["campaign"], b["acquisition_B"], b["n_streams"], b["discarded_bits"],
            tm["pool_bits_per_s_wall"], tm["pool_bits_per_s_server"], mc["min_hmin_per_512b_block"],
        )

    from hybrid1.crypto_schemes import build_suites, verify_eqrng_injection

    bench_pool = pools[BENCH_POOL]
    # Rozlaczny wycinek koncowy puli 5Q (allow_replay=False) dla testow weryfikacyjnych (AUD-11)
    v_start = bench_pool.size - VERIFY_SLICE_BYTES
    verify_pool = bench_pool.slice_subpool(v_start, VERIFY_SLICE_BYTES, f"{BENCH_POOL}-weryfikacja", allow_replay=False)
    verification = verify_eqrng_injection(verify_pool)
    verification["verify_pool_disjoint_range_B"] = [v_start, bench_pool.size]
    if not verification["all_passed"]:
        raise SystemExit("verify_eqrng_injection: test nie przeszedl - benchmarki przerwane")

    suites = build_suites(bench_pool)
    log.info(
        "=== Benchmarki (pula %s, %d B, reproducible_benchmark_mode=%s) ===",
        bench_pool.name, bench_pool.size, bench_pool.allow_replay,
    )
    bench = run_all(suites, bench_pool, cfg)

    log.info("=== Model analityczny sieci (Metryka 3) ===")
    sizes = measure_wire_sizes(suites, bench["handshake"], bench["x509_chains"])
    net = network_model(suites, bench["handshake"], bench["elementary"], sizes)
    log.info("=== Budzet entropii EQRNG v2 Odra 5 (Metryka 4) ===")
    budget = entropy_budget(budget_in, verification["draws_bytes"])

    results = {
        "meta": {
            "package": "hybrid1",
            "version": __version__,
            "generated": datetime.datetime.now().isoformat(timespec="seconds"),
            "runtime_s": None,
            "quick_mode": args.quick,
            "reproducible_benchmark_mode": True,
            "key_schedule": "HKDF-SHA384 (TLS_AES_256_GCM_SHA384, RFC 8446 7.1, model 1-RTT w stylu TLS 1.3)",
            "spec_note": (
                "Pule EQRNG v2 z 14.12.2026 (kampanie A_3q, C_4q, B_5q na procesorze IQM Spark Odra 5): "
                "klucz kondycjonowany (jawne dane testowe) wyprowadzony funkcja SHA-256 (bloki 512 -> 256 b) "
                "ze strumieni prywatnych S_priv_1..k z losowanymi rolami kubitow. "
                "Warianty D1 i D2 pobieraja 100% losowosci (ML-KEM, ML-DSA, ClientHello/ServerHello.random) "
                "z puli EQRNG; wariant D3 pobiera z EQRNG losowosc ML-KEM, ML-DSA i Hello.random, a udzial "
                "X25519 generuje przez DRBG OpenSSL."
            ),
        },
        "environment": collect_environment(oqs_info, pinning),
        "pools": {
            n: {
                **p.stats(),
                "campaign": budget_in[n]["campaign"],
                "acquisition_B": budget_in[n]["acquisition_B"],
                "single_stream_B": budget_in[n]["single_stream_B"],
                "n_streams": budget_in[n]["n_streams"],
                "manifest_verified": budget_in[n]["manifest_verified"],
                "complete": budget_in[n]["complete"],
            }
            for n, p in pools.items()
        },
        "verification": verification,
        "benchmarks": bench,
        "network": net,
        "entropy_budget": budget,
    }
    results["meta"]["runtime_s"] = round(time.time() - t_start, 1)
    log.info("=== Eksport (%s) ===", sanitize_repo_path(args.out, BASE_DIR))
    export_all(results, args.out)
    log.info(
        "Gotowe w %.1f s. Resetow puli benchmarkowej (tryb replay): %d %s",
        time.time() - t_start, bench_pool.reset_count, bench_pool.stats()["reset_reasons"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
