"""Modul 3: wydajnosc CPU (warstwy 1-3, X.509 v3), warstwa danych (KeyUpdate vs PFS ML-KEM), Smart Grid."""

from __future__ import annotations

import ctypes
import gc
import hashlib
import logging
import os
import platform
import sys
import time
from dataclasses import dataclass
from typing import Callable

import numpy as np
from scipy import stats as sp_stats

from . import crypto_schemes as _cs
from .crypto_schemes import (
    CV_PREFIX,
    ECDHKem,
    ECDSASigner,
    HybridECDSAMLDSA65,
    HybridX25519MLKEM768,
    OpenSSLMLDSASigner,
    OpenSSLMLKem,
    OQSKem,
    OQSSigner,
    OTPCipher,
    RecordProtector,
    RSAPSSSigner,
    SessionSuite,
    TrafficKeys,
    build_x509_chain_for_suite,
    pfs_mlkem_rekey,
    rng_context,
    tls13_handshake,
    tls13_key_update,
    tls13_traffic_keys,
    tls_record_aad,
    verify_x509_chain,
)
from .entropy_pool import EQRNGEntropyPool, eqrng_as_oqs_rng

log = logging.getLogger("hybrid1.bench")

AESGCM = _cs.AESGCM

KiB = 1024
MiB = 1024 * 1024
MB = MiB  # alias zachowany dla kompatybilnosci wstecznej
RECORD_16K = 16 * KiB
SMART_GRID_FRAME = 160
SMART_GRID_LIMIT_US = 3000.0
SMART_GRID_RATE_HZ = 1000

_RUN_EPOCH_COUNTER = 0


def _next_run_epoch() -> int:
    global _RUN_EPOCH_COUNTER
    _RUN_EPOCH_COUNTER += 1
    return _RUN_EPOCH_COUNTER


@dataclass
class BenchConfig:
    n: int = 1000
    warmup: int = 50
    n_rsa_keygen: int = 100
    warmup_rsa_keygen: int = 5
    n_x509_verify: int = 1000
    warmup_x509_verify: int = 25
    n_frames: int = 10000
    n_frames_pqc: int = 3000
    dataplane_bytes: int = 256 * MiB
    dataplane_reps: int = 5
    rekey_periods: tuple = (None, 64 * MiB, 16 * MiB, MiB)
    rekey_kems: tuple = ("ML-KEM-768", "ML-KEM-1024")


# Srodowisko pomiarowe

def pin_to_performance_core() -> dict:
    """Windows: przypina proces do jednego rdzenia o najwyzszej klasie wydajnosci (rdzen P) i podnosi priorytet."""
    info = {"pinned": False}
    if platform.system() != "Windows":
        return info
    k32 = ctypes.windll.kernel32
    length = ctypes.c_ulong(0)
    k32.GetLogicalProcessorInformationEx(0, None, ctypes.byref(length))
    buf = ctypes.create_string_buffer(length.value)
    if not k32.GetLogicalProcessorInformationEx(0, buf, ctypes.byref(length)):
        return info
    cores, off, raw = [], 0, buf.raw
    while off < length.value:
        size = int.from_bytes(raw[off + 4:off + 8], "little")
        eff_class = raw[off + 9]
        mask = int.from_bytes(raw[off + 32:off + 40], "little")
        group = int.from_bytes(raw[off + 40:off + 42], "little")
        if group == 0:
            cores.append((eff_class, mask))
        off += size
    if not cores:
        return info
    top = max(c[0] for c in cores)
    perf = [m for e, m in cores if e == top]
    chosen = perf[-1] & -perf[-1]
    proc = k32.GetCurrentProcess()
    k32.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    ok = bool(k32.SetProcessAffinityMask(proc, chosen))
    k32.SetPriorityClass(proc, 0x00000080)
    throttling = (ctypes.c_ulong * 3)(1, 0x1, 0x0)
    k32.SetProcessInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    ecoqos_off = bool(k32.SetProcessInformation(proc, 4, ctypes.byref(throttling), ctypes.sizeof(throttling)))
    info.update({
        "ecoqos_disabled": ecoqos_off,
        "pinned": ok,
        "affinity_mask": hex(chosen),
        "logical_cpu": chosen.bit_length() - 1,
        "efficiency_classes": sorted({c[0] for c in cores}),
        "n_cores_top_class": len(perf),
        "n_cores_total": len(cores),
        "priority": "HIGH_PRIORITY_CLASS",
    })
    log.info(
        "Przypieto proces do logicznego CPU %d (klasa wydajnosci %d; rdzeni P: %d z %d)",
        info["logical_cpu"], top, len(perf), len(cores),
    )
    return info


# Statystyka i petla pomiarowa

def summarize(ns: np.ndarray) -> dict:
    us = ns.astype(np.float64) / 1e3
    return {
        "n": int(us.size),
        "mean_us": float(us.mean()),
        "median_us": float(np.median(us)),
        "std_us": float(us.std(ddof=1)) if us.size > 1 else 0.0,
        "p95_us": float(np.percentile(us, 95)),
        "p99_us": float(np.percentile(us, 99)),
        "p99_9_us": float(np.percentile(us, 99.9)),
        "min_us": float(us.min()),
        "max_us": float(us.max()),
        "mean_ms": float(us.mean() / 1e3),
        "median_ms": float(np.median(us) / 1e3),
        "p95_ms": float(np.percentile(us, 95) / 1e3),
        "p99_ms": float(np.percentile(us, 99) / 1e3),
        "p99_9_ms": float(np.percentile(us, 99.9) / 1e3),
        "max_ms": float(us.max() / 1e3),
        "source": "measured",
    }


def measure_ns(
    fn: Callable[[], object],
    n: int,
    warmup: int,
    before: Callable[[], None] | None = None,
) -> np.ndarray:
    """Czas pojedynczego wywolania fn (perf_counter_ns); `before` wykonywane poza oknem pomiaru."""
    for _ in range(warmup):
        if before:
            before()
        fn()
    out = np.empty(n, dtype=np.int64)
    pc = time.perf_counter_ns
    gc_was = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for i in range(n):
            if before:
                before()
            t0 = pc()
            fn()
            out[i] = pc() - t0
    finally:
        if gc_was:
            gc.enable()
    return out


def ensure_entropy(pool: EQRNGEntropyPool | None, need: int, reason: str) -> Callable[[], None] | None:
    """Zwraca hak `before`: gdy w puli benchmarkowej (allow_replay=True) brakuje `need` B, jawny reset."""
    if not isinstance(pool, EQRNGEntropyPool):
        return None

    def before() -> None:
        if pool.bytes_remaining < need:
            pool.reset(0, reason=reason)

    return before


# Metryka 1a: operacje elementarne (warstwy 1-2)

def _row(layer, scheme, op, backend, rng, ns, note=""):
    r = {
        "layer": layer,
        "scheme": scheme,
        "operation": op,
        "backend": backend,
        "rng": rng,
        "note": note,
        "source": "measured",
    }
    r.update(summarize(ns))
    return r


def _bench_kem(kem, label: str, cfg: BenchConfig, rows: list) -> None:
    src = getattr(kem, "rng_source", None) or getattr(getattr(kem, "_m", None), "rng_source", None)
    with rng_context(src):
        before = ensure_entropy(src, 96, f"benchmark {label}")
        is_dh = isinstance(kem, ECDHKem)
        names = ("KeyGen", "Encaps (KeyGen + ECDH)", "Decaps (ECDH)") if is_dh else ("KeyGen", "Encaps", "Decaps")
        rows.append(_row("KEM/KA", label, names[0], kem.backend, kem.rng_label,
                         measure_ns(kem.keygen, cfg.n, cfg.warmup, before)))
        if before:
            before()
        pk, _ = kem.keygen()
        rows.append(_row("KEM/KA", label, names[1], kem.backend, kem.rng_label,
                         measure_ns(lambda: kem.encaps(pk), cfg.n, cfg.warmup, before)))
        if before:
            before()
        pk, st = kem.keygen()
        ct, _ = kem.encaps(pk)
        rows.append(_row("KEM/KA", label, names[2], kem.backend, kem.rng_label,
                         measure_ns(lambda: kem.decaps(st, ct), cfg.n, cfg.warmup)))


def _bench_signer(signer, label: str, cfg: BenchConfig, rows: list) -> None:
    src = getattr(signer, "rng_source", None) or getattr(getattr(signer, "_m", None), "rng_source", None)
    is_rsa = isinstance(signer, RSAPSSSigner)
    with rng_context(src):
        before = ensure_entropy(src, 32, f"benchmark {label}")
        n_kg, w_kg = (cfg.n_rsa_keygen, cfg.warmup_rsa_keygen) if is_rsa else (cfg.n, cfg.warmup)
        note = f"N={n_kg} (wolny KeyGen RSA)" if is_rsa else ""
        rows.append(_row("Podpis", label, "KeyGen", signer.backend, signer.rng_label,
                         measure_ns(signer.keygen, n_kg, w_kg, before), note))
        if before:
            before()
        pk = signer.keygen()
        msg = CV_PREFIX + os.urandom(48)
        rows.append(_row("Podpis", label, "Sign", signer.backend, signer.rng_label,
                         measure_ns(lambda: signer.sign(msg), cfg.n, cfg.warmup, before)))
        if before:
            before()
        sig = signer.sign(msg)
        assert signer.verify(msg, sig, pk)
        rows.append(_row("Podpis", label, "Verify", signer.backend, signer.rng_label,
                         measure_ns(lambda: signer.verify(msg, sig, pk), cfg.n, cfg.warmup)))


def bench_elementary(pool: EQRNGEntropyPool, cfg: BenchConfig) -> list[dict]:
    rows: list[dict] = []
    kems = [
        (ECDHKem("X25519"), "X25519"),
        (ECDHKem("ECDH P-256"), "ECDH P-256"),
        (ECDHKem("ECDH P-521"), "ECDH P-521"),
        (HybridX25519MLKEM768(OQSKem("ML-KEM-768")), "X25519 + ML-KEM-768"),
        (OQSKem("ML-KEM-768"), "ML-KEM-768"),
        (OQSKem("ML-KEM-1024"), "ML-KEM-1024"),
        (OQSKem("ML-KEM-768", pool), "ML-KEM-768"),
        (OQSKem("ML-KEM-1024", pool), "ML-KEM-1024"),
        (OpenSSLMLKem("ML-KEM-768"), "ML-KEM-768"),
        (OpenSSLMLKem("ML-KEM-1024"), "ML-KEM-1024"),
    ]
    for kem, label in kems:
        log.info("  KEM/KA: %-22s [%s, %s]", label, kem.backend, kem.rng_label)
        _bench_kem(kem, label, cfg, rows)
    signers = [
        (ECDSASigner(), "ECDSA P-256"),
        (RSAPSSSigner(3072), "RSA-3072 (PSS-SHA256)"),
        (RSAPSSSigner(4096), "RSA-4096 (PSS-SHA256)"),
        (HybridECDSAMLDSA65(), "ECDSA P-256 + ML-DSA-65"),
        (OQSSigner("ML-DSA-65"), "ML-DSA-65"),
        (OQSSigner("ML-DSA-87"), "ML-DSA-87"),
        (OQSSigner("ML-DSA-65", pool), "ML-DSA-65"),
        (OQSSigner("ML-DSA-87", pool), "ML-DSA-87"),
        (OpenSSLMLDSASigner("ML-DSA-65"), "ML-DSA-65"),
        (OpenSSLMLDSASigner("ML-DSA-87"), "ML-DSA-87"),
    ]
    for signer, label in signers:
        log.info("  Podpis: %-24s [%s, %s]", label, signer.backend, signer.rng_label)
        _bench_signer(signer, label, cfg, rows)
    return rows


# Metryka 1b: pelny handshake w stylu TLS 1.3 + walidacja realnego lancucha X.509 v3 DER (AUD-09)

def bench_handshakes(suites: dict[str, SessionSuite], cfg: BenchConfig) -> tuple[list[dict], dict, dict]:
    rows, samples, x509_chains = [], {}, {}
    # 64 B KeyGen + 32 B Encaps + 32 B Sign + 32 B client_random + 32 B server_random = 192 B
    need_hs = 192
    for sid, suite in suites.items():
        before_cert = ensure_entropy(suite.rng_source, 128, f"provision cert/x509 {sid}")
        with suite.rng():
            if before_cert:
                before_cert()
            suite.provision_server_certificate()
            if before_cert:
                before_cert()
            chain_bundle = build_x509_chain_for_suite(suite)
            assert verify_x509_chain(chain_bundle, suite), f"[{sid}] weryfikacja lancucha X.509 v3 nie powiodla sie"

            n_x509 = max(int(cfg.n_x509_verify), 1000)
            x509_ns = measure_ns(lambda: verify_x509_chain(chain_bundle, suite), n_x509, cfg.warmup_x509_verify)
            x509_st = summarize(x509_ns)

            before = ensure_entropy(suite.rng_source, need_hs, f"benchmark handshake {sid}")
            for _ in range(cfg.warmup):
                if before:
                    before()
                tls13_handshake(suite)
            kem_ns = np.empty(cfg.n, np.int64)
            kdf_ns = np.empty(cfg.n, np.int64)
            sig_ns = np.empty(cfg.n, np.int64)
            tot_ns = np.empty(cfg.n, np.int64)
            sig_sizes = np.empty(cfg.n, np.int64)
            gc.collect()
            gc.disable()
            try:
                pc = time.perf_counter_ns
                for i in range(cfg.n):
                    if before:
                        before()
                    t0 = pc()
                    r = tls13_handshake(suite)
                    tot_ns[i] = pc() - t0
                    kem_ns[i], kdf_ns[i], sig_ns[i] = r.t_kem_ns, r.t_kdf_aead_ns, r.t_sig_ns
                    sig_sizes[i] = r.signature_len
            finally:
                gc.enable()

        st = summarize(tot_ns)
        spki_len = suite.signer.spki_len(suite.server_pk)
        x509_info = {
            "suite": sid,
            "x509_mode": "real_der_x509v3",
            "cert_leaf_der_B": len(chain_bundle.leaf_der),
            "cert_inter_der_B": len(chain_bundle.inter_der),
            "cert_root_der_B": len(chain_bundle.root_der),
            "cert_chain_der_B": chain_bundle.cert_chain_der_B,
            "cert_chain_verify_us": x509_st["median_us"],
            "cert_chain_verify_mean_us": x509_st["mean_us"],
            "cert_chain_verify_p95_us": x509_st["p95_us"],
            "cert_chain_verify_p99_us": x509_st["p99_us"],
            "cert_chain_verify_n": x509_st["n"],
            "source": "measured",
        }
        x509_chains[sid] = x509_info
        row = {
            "suite": sid,
            "label": suite.label,
            "nist_level": suite.nist_level,
            "rng": suite.rng_label,
            "rng_architecture_note": suite.rng_architecture_note,
            "kem_backend": suite.kem.backend,
            "sig_backend": suite.signer.backend,
            "is_control": suite.is_control,
            "key_schedule": "HKDF-SHA384 (TLS_AES_256_GCM_SHA384)",
            "kem_median_us": float(np.median(kem_ns) / 1e3),
            "kem_mean_us": float(kem_ns.mean() / 1e3),
            "sig_median_us": float(np.median(sig_ns) / 1e3),
            "sig_mean_us": float(sig_ns.mean() / 1e3),
            "kdf_aead_median_us": float(np.median(kdf_ns) / 1e3),
            "kdf_aead_mean_us": float(kdf_ns.mean() / 1e3),
            "handshakes_per_s": 1e6 / st["mean_us"],
            "sign_keygen_us_once": suite.sign_keygen_ns / 1e3,
            "client_share_B": r.client_share_len,
            "server_share_B": r.server_share_len,
            "signature_B": int(r.signature_len),
            "signature_mean_B": float(sig_sizes.mean()),
            "spki_B": spki_len,
            "cert_chain_der_B": chain_bundle.cert_chain_der_B,
            "cert_chain_verify_us": x509_st["median_us"],
            "x509_mode": "real_der_x509v3",
            "source": "measured",
        }
        row.update(st)
        rows.append(row)
        samples[sid] = tot_ns
        log.info(
            "  Handshake %-8s mediana %8.1f us  p95 %8.1f us  %6.0f hs/s  X.509=%5d B (%6.1f us)  (%s)",
            sid, st["median_us"], st["p95_us"], row["handshakes_per_s"],
            chain_bundle.cert_chain_der_B, x509_st["median_us"], suite.label,
        )
    return rows, samples, x509_chains


def entropy_overhead(hs_rows: list[dict], samples_ns: dict[str, np.ndarray] | None = None) -> list[dict]:
    """Izolowany narzut zrodla entropii z bootstrapowym CI 95% (2000 prob, seed=42) i testem Manna-Whitneya."""
    by = {r["suite"]: r for r in hs_rows}
    rng = np.random.default_rng(42)
    n_boot = 2000
    out = []
    comparisons = (
        ("D1", "C1", "EQRNG vs os.urandom (L3)"),
        ("D2", "C2", "EQRNG vs os.urandom (L5)"),
        ("D3", "B", "EQRNG vs os.urandom (hybryda przejściowa)"),
        ("C1-CB", "C1", "sam mechanizm callbacku ctypes (os.urandom)"),
        ("D1", "C1-CB", "pula EQRNG vs os.urandom, oba przez callback"),
    )
    for d, c, desc in comparisons:
        if d not in by or c not in by:
            continue
        mw_p = None
        sd_us = sc_us = None
        if samples_ns is not None and d in samples_ns and c in samples_ns:
            sd_us = samples_ns[d].astype(np.float64) / 1e3
            sc_us = samples_ns[c].astype(np.float64) / 1e3
            mw_p = float(sp_stats.mannwhitneyu(sd_us, sc_us, alternative="two-sided").pvalue)

        for stat in ("median_us", "mean_us"):
            delta = by[d][stat] - by[c][stat]
            delta_pct = 100.0 * delta / by[c][stat]
            ci_lo_us = ci_hi_us = ci_lo_pct = ci_hi_pct = None
            if sd_us is not None and sc_us is not None:
                idx_d = rng.integers(0, sd_us.size, size=(n_boot, sd_us.size))
                idx_c = rng.integers(0, sc_us.size, size=(n_boot, sc_us.size))
                if stat == "median_us":
                    b_d = np.median(sd_us[idx_d], axis=1)
                    b_c = np.median(sc_us[idx_c], axis=1)
                else:
                    b_d = np.mean(sd_us[idx_d], axis=1)
                    b_c = np.mean(sc_us[idx_c], axis=1)
                b_diff = b_d - b_c
                b_pct = 100.0 * b_diff / b_c
                ci_lo_us, ci_hi_us = float(np.percentile(b_diff, 2.5)), float(np.percentile(b_diff, 97.5))
                ci_lo_pct, ci_hi_pct = float(np.percentile(b_pct, 2.5)), float(np.percentile(b_pct, 97.5))

            out.append({
                "variant": d,
                "reference": c,
                "description": desc,
                "statistic": stat,
                "variant_us": by[d][stat],
                "reference_us": by[c][stat],
                "delta_us": delta,
                "delta_pct": delta_pct,
                "ci95_low_us": ci_lo_us,
                "ci95_high_us": ci_hi_us,
                "ci95_low_pct": ci_lo_pct,
                "ci95_high_pct": ci_hi_pct,
                "mannwhitneyu_p": mw_p,
                "bootstrap_samples": n_boot if sd_us is not None else 0,
                "bootstrap_seed": 42 if sd_us is not None else None,
                "source": "derived",
            })
    return out


# Metryka 2: warstwa danych AES-256-GCM (TLS 1.3 KeyUpdate vs PFS ML-KEM re-keying)

def _stream_dataplane(
    init_keys: TrafficKeys,
    n_records: int,
    recs_per_key: int,
    mode: str,
    kem: OQSKem | None,
    rep_idx: int,
    payload: bytes,
    aad: bytes,
    out: bytearray,
) -> tuple[int, int]:
    cur_keys = init_keys
    aead = _cs.AESGCM(cur_keys.key)
    iv = int.from_bytes(cur_keys.iv, "big")
    rekeys = 0
    seq = 0
    pc = time.perf_counter_ns
    t0 = pc()
    for i in range(n_records):
        if recs_per_key and i and i % recs_per_key == 0:
            rekeys += 1
            if mode == "tls13_key_update":
                cur_keys = tls13_key_update(cur_keys)
            elif mode == "pfs_mlkem":
                cur_keys = pfs_mlkem_rekey(kem, cur_keys.secret, rep_idx=rep_idx, rekey_idx=rekeys)
            aead = _cs.AESGCM(cur_keys.key)
            iv = int.from_bytes(cur_keys.iv, "big")
            seq = 0
        aead.encrypt_into((iv ^ seq).to_bytes(12, "big"), payload, aad, out)
        seq += 1
    return pc() - t0, rekeys


def bench_dataplane(pool: EQRNGEntropyPool, cfg: BenchConfig) -> list[dict]:
    """Porownuje brak rotacji, standardowy TLS 1.3 KeyUpdate (0 B) oraz PFS ML-KEM re-keying ((rekeys+1)*96 B)."""
    epoch_id = _next_run_epoch()
    payload = os.urandom(RECORD_16K)
    aad = tls_record_aad(RECORD_16K + 16)
    out = bytearray(RECORD_16K + 16)
    n_records = cfg.dataplane_bytes // RECORD_16K
    rows = []

    configs: list[tuple[str, str, str | None, int | None]] = [
        ("none", "Brak rotacji", None, None),
    ]
    for p in cfg.rekey_periods:
        if p is not None:
            configs.append(("tls13_key_update", "TLS 1.3 KeyUpdate (RFC 8446 §4.6.3)", None, p))
    for alg in cfg.rekey_kems:
        for p in cfg.rekey_periods:
            if p is not None:
                configs.append(("pfs_mlkem", f"PFS {alg} re-keying (EQRNG)", alg, p))

    for cfg_idx, (mode, mech_label, alg, period) in enumerate(configs):
        recs_per_key = 0 if period is None else period // RECORD_16K
        expected_rekeys = 0 if period is None else (n_records - 1) // recs_per_key
        kem = OQSKem(alg, pool) if alg else None
        times, rekey_counts = [], []
        for rep in range(cfg.dataplane_reps + 1):
            anchor = hashlib.sha384(
                f"dp-epoch={epoch_id}-cfg={cfg_idx}-rep={rep}".encode("ascii") + os.urandom(16)
            ).digest()
            if kem is not None:
                with eqrng_as_oqs_rng(pool):
                    need_B = 96 * (expected_rekeys + 1)
                    if pool.bytes_remaining < need_B:
                        pool.reset(0, reason="benchmark data plane")
                    init_keys = pfs_mlkem_rekey(kem, anchor, rep_idx=epoch_id * 1000 + rep, rekey_idx=0)
                    gc.collect()
                    gc.disable()
                    try:
                        dt, rk = _stream_dataplane(
                            init_keys, n_records, recs_per_key, mode, kem,
                            epoch_id * 1000 + rep, payload, aad, out,
                        )
                    finally:
                        gc.enable()
            else:
                init_keys = tls13_traffic_keys(os.urandom(32), anchor, b"c ap traffic")
                gc.collect()
                gc.disable()
                try:
                    dt, rk = _stream_dataplane(
                        init_keys, n_records, recs_per_key, mode, None,
                        epoch_id * 1000 + rep, payload, aad, out,
                    )
                finally:
                    gc.enable()
            if rep > 0:
                times.append(dt)
                rekey_counts.append(rk)

        t = float(np.median(times)) / 1e9
        mibps = (cfg.dataplane_bytes / MiB) / t
        mbps = cfg.dataplane_bytes / t / 1e6
        gbps = cfg.dataplane_bytes * 8 / t / 1e9
        rk0 = int(rekey_counts[0])
        ent_used = (rk0 + 1) * 96 if mode == "pfs_mlkem" else 0
        period_mib = (period / MiB) if period else None
        rekey_lbl = "brak rotacji" if period is None else f"co {period // MiB} MiB"
        rows.append({
            "mode": mode,
            "mechanism": mech_label,
            "kem": alg or ("TLS 1.3 KeyUpdate" if mode == "tls13_key_update" else "-"),
            "rekey_period_MiB": period_mib,
            "rekey_period_MB": period_mib,
            "rekey_label": rekey_lbl,
            "stream_MiB": cfg.dataplane_bytes / MiB,
            "stream_MB": cfg.dataplane_bytes / MiB,
            "record_B": RECORD_16K,
            "records": n_records,
            "rekeys": rk0,
            "entropy_used_B": ent_used,
            "entropy_initial_key_B": 96 if mode == "pfs_mlkem" else 0,
            "entropy_rekeys_B": rk0 * 96 if mode == "pfs_mlkem" else 0,
            "reps": cfg.dataplane_reps,
            "median_s": t,
            "min_s": float(np.min(times)) / 1e9,
            "max_s": float(np.max(times)) / 1e9,
            "throughput_MiBps": mibps,
            "throughput_MBps": mbps,
            "throughput_Gbps": gbps,
            "cache_note": "pojedynczy bufor 16 KiB w pamieci podrecznej L1 (gorne oszacowanie CPU)",
            "source": "measured",
        })
        log.info(
            "  AES-256-GCM %-34s %-14s %7.1f MiB/s  %6.2f Gb/s  (rotacji: %d, entropia: %d B)",
            mech_label, rekey_lbl, mibps, gbps, rk0, ent_used,
        )
    return rows


def bench_otp(pool: EQRNGEntropyPool, cfg: BenchConfig) -> list[dict]:
    """Wariant E (OTP 1:1) na pelnej puli 5Q vs AES-256-GCM (rekordy 16 KiB) na tym samym rozmiarze bufora."""
    size = pool.size
    msg = os.urandom(size)
    otp = OTPCipher(pool)

    def reset_pool() -> None:
        pool.reset(0, reason="benchmark OTP (pelna pula na iteracje)")

    otp_ns = measure_ns(lambda: otp.encrypt(msg), cfg.n, cfg.warmup, reset_pool)

    th_otp = hashlib.sha384(b"otp-equal-buffer-ref-" + os.urandom(32)).digest()
    keys = tls13_traffic_keys(os.urandom(32), th_otp, b"c ap traffic")
    protector = RecordProtector(keys)
    chunks = [msg[i:i + RECORD_16K] for i in range(0, size, RECORD_16K)]
    aads = [tls_record_aad(len(c) + 16) for c in chunks]

    def gcm() -> None:
        # Ciagly licznik protector.seq przez wszystkie iteracje - zero powtorzen (key, nonce)
        for c, a in zip(chunks, aads):
            protector.seal(c, a)

    gcm_ns = measure_ns(gcm, cfg.n, cfg.warmup)
    rows = []
    for name, ns, ent in (
        ("OTP (XOR numpy, klucz EQRNG 1:1)", otp_ns, size),
        ("AES-256-GCM (rekordy 16 KiB, klucz aplikacyjny sesji)", gcm_ns, 0),
    ):
        st = summarize(ns)
        sec = st["median_us"] / 1e6
        mibps = (size / MiB) / sec
        mbps = size / sec / 1e6
        gbps = size * 8 / sec / 1e9
        rows.append({
            "cipher": name,
            "message_B": size,
            "entropy_used_B": ent,
            "throughput_MiBps": mibps,
            "throughput_MBps": mbps,
            "throughput_Gbps": gbps,
            **st,
        })
        log.info(
            "  %-52s %d B: mediana %8.1f us -> %7.1f MiB/s (%.2f Gb/s)",
            name, size, st["median_us"], mibps, gbps,
        )
    return rows


# Test czasu rzeczywistego OT / Smart Grid (IEC 61850, ramka 160 B, twardy limit 3 ms)

def bench_smart_grid(
    suites: dict[str, SessionSuite],
    pool: EQRNGEntropyPool,
    cfg: BenchConfig,
) -> tuple[list[dict], dict[str, list[float]]]:
    epoch_id = _next_run_epoch()
    d1 = suites["D1"]
    frame = os.urandom(SMART_GRID_FRAME)
    aad = tls_record_aad(SMART_GRID_FRAME + 16)
    rows = []
    before_hs = ensure_entropy(pool, 192, "benchmark Smart Grid handshake")
    before_pqc = ensure_entropy(pool, 128, "benchmark Smart Grid PQC per ramka")

    with d1.rng():
        if d1.server_pk is None:
            if before_hs:
                before_hs()
            d1.provision_server_certificate()
        if before_hs:
            before_hs()
        hs_res = tls13_handshake(d1)

        # Klucz aplikacyjny klienta (c ap traffic) do testu samego szyfrowania - ciagly seq
        tx_only = RecordProtector(hs_res.client_ap_keys)
        rx_check = RecordProtector(hs_res.client_ap_keys)
        ct = tx_only.seal(frame, aad)
        assert rx_check.open(ct, aad) == frame

        rows.append((
            "aes_seal_only",
            "AES-256-GCM: szyfrowanie + tag (klucz sesji Hybrydy 1)",
            measure_ns(lambda: tx_only.seal(frame, aad), cfg.n_frames, cfg.warmup),
            0,
            len(ct),
        ))

        # Niezalezny klucz aplikacyjny drugiego kierunku (s ap traffic) dla pary zsynchronizowanej tx_pair/rx_pair
        tx_pair = RecordProtector(hs_res.server_ap_keys)
        rx_pair = RecordProtector(hs_res.server_ap_keys)

        def seal_and_open() -> None:
            c_rec = tx_pair.seal(frame, aad)
            pt_rec = rx_pair.open(c_rec, aad)
            assert len(pt_rec) == SMART_GRID_FRAME

        rows.append((
            "aes_seal_and_open",
            "AES-256-GCM: nadawca + odbiorca (seal + open)",
            measure_ns(seal_and_open, cfg.n_frames, cfg.warmup),
            0,
            len(ct),
        ))

        signer, kem = d1.signer, d1.kem
        if before_pqc:
            before_pqc()
        sig_B = len(signer.sign(frame))
        ek_tmp, _ = kem.keygen()
        kem_ct_tmp, _ = kem.encaps(ek_tmp)
        kem_B = len(ek_tmp) + len(kem_ct_tmp)

        def sign_per_frame() -> None:
            assert signer.verify(frame, signer.sign(frame), d1.server_pk)

        rows.append((
            "mldsa_per_frame",
            "ML-DSA-65 Sign + Verify per ramka (EQRNG)",
            measure_ns(sign_per_frame, cfg.n_frames_pqc, cfg.warmup, before_pqc),
            32,
            SMART_GRID_FRAME + sig_B,
        ))

        frame_counter = 0

        def full_pqc_per_frame() -> None:
            nonlocal frame_counter
            frame_counter += 1
            ek, st = kem.keygen()
            c, _ = kem.encaps(ek)
            # Unikalny kontekst transkryptu ramki (ek || ct || epoch || frame_counter) gwarantuje unikalnosc KDF
            th_frame = hashlib.sha384(
                b"hybrid1-sg-frame\x00"
                + epoch_id.to_bytes(4, "big")
                + frame_counter.to_bytes(8, "big")
                + ek
                + c
            ).digest()
            k = tls13_traffic_keys(kem.decaps(st, c), th_frame, b"c ap traffic")
            sealed = RecordProtector(k).seal(frame, aad)
            sig = signer.sign(sealed)
            assert signer.verify(sealed, sig, d1.server_pk)

        rows.append((
            "full_pqc_per_frame",
            "ML-KEM-768 + ML-DSA-65 + AES-256-GCM per ramka (EQRNG)",
            measure_ns(full_pqc_per_frame, cfg.n_frames_pqc, cfg.warmup, before_pqc),
            128,
            len(ct) + sig_B + kem_B,
        ))

    out = []
    sg_samples_us: dict[str, list[float]] = {}
    for key_id, name, ns, ent, wire in rows:
        us = ns.astype(np.float64) / 1e3
        sg_samples_us[key_id] = us.tolist()
        st = summarize(ns)
        exceed_cnt = int(np.sum(us >= SMART_GRID_LIMIT_US))
        exceed_pct = float(100.0 * exceed_cnt / us.size)
        lifetime = pool.size / (ent * SMART_GRID_RATE_HZ) if ent else None
        mtu_ok = bool(wire <= 1500)
        # Analityczne oszacowanie czasu serializacji L2 na laczu stacyjnym 100 Mb/s i 1 Gb/s (source="model")
        wire_l2_bytes = wire + 26  # naglowek Ethernet + VLAN + FCS
        t_serial_100m_us = wire_l2_bytes * 8 / 100.0
        t_serial_1g_us = wire_l2_bytes * 8 / 1000.0
        out.append({
            "id": key_id,
            "method": name,
            "frame_B": SMART_GRID_FRAME,
            "frame_wire_B": wire,
            "l2_goose_mtu_compatible": mtu_ok,
            "l2_mtu_note": "zgodne z L2 Ethernet (<= 1500 B)" if mtu_ok else "NIEZGODNE z L2 GOOSE (> 1500 B MTU)",
            "entropy_per_frame_B": ent,
            "frame_rate_Hz": SMART_GRID_RATE_HZ,
            "pool_5q_B": pool.size,
            "pool_5q_lifetime_s": lifetime,
            "limit_us": SMART_GRID_LIMIT_US,
            "exceed_limit_count": exceed_cnt,
            "exceed_limit_pct": exceed_pct,
            "meets_limit_p99": bool(st["p99_us"] < SMART_GRID_LIMIT_US),
            "meets_limit_max": bool(st["max_us"] < SMART_GRID_LIMIT_US),
            "budget_share_p99_pct": 100.0 * st["p99_us"] / SMART_GRID_LIMIT_US,
            "budget_share_max_pct": 100.0 * st["max_us"] / SMART_GRID_LIMIT_US,
            "measurement_scope": "local_cpu_only",
            "model_l2_wire_100Mbps_us": t_serial_100m_us,
            "model_l2_wire_1Gbps_us": t_serial_1g_us,
            "model_e2e_max_100Mbps_us": st["max_us"] + t_serial_100m_us,
            "model_source": "model",
            **st,
        })
        log.info(
            "  %-56s med %7.2f us  p99 %7.2f us  max %8.2f us (n>3ms: %d)  ramka %5d B (%s)",
            name, st["median_us"], st["p99_us"], st["max_us"], exceed_cnt, wire,
            "MTU ok" if mtu_ok else ">1500 B!",
        )
    return out, sg_samples_us


def run_all(suites: dict[str, SessionSuite], pool: EQRNGEntropyPool, cfg: BenchConfig) -> dict:
    log.info(
        "--- Metryka 1a: operacje elementarne (N=%d, warmup=%d; RSA KeyGen N=%d) ---",
        cfg.n, cfg.warmup, cfg.n_rsa_keygen,
    )
    elem = bench_elementary(pool, cfg)
    log.info("--- Metryka 1b: pelny handshake TLS 1.3 (SHA-384) + walidacja lancucha X.509 v3 DER ---")
    hs, samples, x509_chains = bench_handshakes(suites, cfg)
    log.info("--- Metryka 2: warstwa danych (%d MiB, rekordy 16 KiB) ---", cfg.dataplane_bytes // MiB)
    dp = bench_dataplane(pool, cfg)
    otp = bench_otp(pool, cfg)
    log.info("--- Test OT / Smart Grid (ramka 160 B, twardy limit 3 ms) ---")
    sg, sg_samples = bench_smart_grid(suites, pool, cfg)
    return {
        "config": {k: (list(v) if isinstance(v, tuple) else v) for k, v in cfg.__dict__.items()},
        "elementary": elem,
        "handshake": hs,
        "x509_chains": x509_chains,
        "handshake_samples_us": {k: (v / 1e3).tolist() for k, v in samples.items()},
        "smart_grid_samples_us": sg_samples,
        "entropy_overhead": entropy_overhead(hs, samples),
        "dataplane": dp,
        "otp": otp,
        "smart_grid": sg,
        "python": sys.version.split()[0],
    }
