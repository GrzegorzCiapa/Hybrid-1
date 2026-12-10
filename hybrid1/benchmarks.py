"""Modul 3: wydajnosc CPU (warstwy 1-3), warstwa danych z cyklicznym rekeyingiem, test Smart Grid (IEC 61850)."""

from __future__ import annotations

import ctypes
import gc
import logging
import os
import platform
import sys
import time
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Callable, ContextManager

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_schemes import (
    MAIN_SUITES,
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
    rng_context,
    tls13_handshake,
    tls13_traffic_keys,
    tls_record_aad,
)
from .entropy_pool import EQRNGEntropyPool, eqrng_as_oqs_rng

log = logging.getLogger("hybrid1.bench")

MB = 1024 * 1024
RECORD_16K = 16 * 1024
SMART_GRID_FRAME = 160
SMART_GRID_LIMIT_US = 3000.0
SMART_GRID_RATE_HZ = 1000


@dataclass
class BenchConfig:
    n: int = 1000
    warmup: int = 50
    n_rsa_keygen: int = 100
    warmup_rsa_keygen: int = 5
    n_frames: int = 10000
    n_frames_pqc: int = 3000
    dataplane_bytes: int = 256 * MB
    dataplane_reps: int = 5
    rekey_periods: tuple = (None, 64 * MB, 16 * MB, MB)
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
    # PROCESS_POWER_THROTTLING_STATE {Version=1, ControlMask=EXECUTION_SPEED, StateMask=0}: wylacza EcoQoS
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
    log.info("Przypieto proces do logicznego CPU %d (klasa wydajnosci %d; rdzeni P: %d z %d)",
             info["logical_cpu"], top, len(perf), len(cores))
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
        "min_us": float(us.min()),
        "max_us": float(us.max()),
        "mean_ms": float(us.mean() / 1e3),
        "median_ms": float(np.median(us) / 1e3),
        "p95_ms": float(np.percentile(us, 95) / 1e3),
        "p99_ms": float(np.percentile(us, 99) / 1e3),
    }


def measure_ns(fn: Callable[[], object], n: int, warmup: int,
               before: Callable[[], None] | None = None) -> np.ndarray:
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
    """Zwraca hak `before`: gdy w puli brakuje `need` B, jawny reset (wylacznie benchmark wydajnosci)."""
    if not isinstance(pool, EQRNGEntropyPool):
        return None

    def before() -> None:
        if pool.bytes_remaining < need:
            pool.reset(0, reason=reason)
    return before


# Metryka 1: operacje elementarne (warstwy 1-2)

def _row(layer, scheme, op, backend, rng, ns, note=""):
    r = {"layer": layer, "scheme": scheme, "operation": op, "backend": backend, "rng": rng, "note": note}
    r.update(summarize(ns))
    return r


def _bench_kem(kem, label: str, pool, cfg: BenchConfig, rows: list) -> None:
    src = getattr(kem, "rng_source", None) or getattr(getattr(kem, "_m", None), "rng_source", None)
    with rng_context(src):
        before = ensure_entropy(src, 96, f"benchmark {label}")
        is_dh = isinstance(kem, ECDHKem)
        names = ("KeyGen", "Encaps (KeyGen + ECDH)", "Decaps (ECDH)") if is_dh else ("KeyGen", "Encaps", "Decaps")
        rows.append(_row("KEM/KA", label, names[0], kem.backend, kem.rng_label,
                         measure_ns(kem.keygen, cfg.n, cfg.warmup, before)))
        if before:
            before()
        pk, st = kem.keygen()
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
        msg = CV_PREFIX + os.urandom(32)
        rows.append(_row("Podpis", label, "Sign", signer.backend, signer.rng_label,
                         measure_ns(lambda: signer.sign(msg), cfg.n, cfg.warmup, before)))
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
        _bench_kem(kem, label, pool, cfg, rows)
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


# Metryka 1: pelny handshake (warstwa 3)

def bench_handshakes(suites: dict[str, SessionSuite], cfg: BenchConfig) -> tuple[list[dict], dict]:
    rows, samples = [], {}
    for sid, suite in suites.items():
        need = 64 + 32 + 32
        with suite.rng():
            suite.provision_server_certificate()
            before = ensure_entropy(suite.rng_source, need, f"benchmark handshake {sid}")
            for _ in range(cfg.warmup):
                if before:
                    before()
                tls13_handshake(suite)
            kem_ns = np.empty(cfg.n, np.int64)
            kdf_ns = np.empty(cfg.n, np.int64)
            sig_ns = np.empty(cfg.n, np.int64)
            tot_ns = np.empty(cfg.n, np.int64)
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
            finally:
                gc.enable()
        st = summarize(tot_ns)
        row = {
            "suite": sid, "label": suite.label, "nist_level": suite.nist_level, "rng": suite.rng_label,
            "kem_backend": suite.kem.backend, "sig_backend": suite.signer.backend, "is_control": suite.is_control,
            "kem_median_us": float(np.median(kem_ns) / 1e3), "kem_mean_us": float(kem_ns.mean() / 1e3),
            "sig_median_us": float(np.median(sig_ns) / 1e3), "sig_mean_us": float(sig_ns.mean() / 1e3),
            "kdf_aead_median_us": float(np.median(kdf_ns) / 1e3), "kdf_aead_mean_us": float(kdf_ns.mean() / 1e3),
            "handshakes_per_s": 1e6 / st["mean_us"],
            "sign_keygen_us_once": suite.sign_keygen_ns / 1e3,
            "client_share_B": r.client_share_len, "server_share_B": r.server_share_len, "signature_B": r.signature_len,
        }
        row.update(st)
        rows.append(row)
        samples[sid] = tot_ns
        log.info("  Handshake %-8s mediana %9.1f us  p95 %9.1f us  %8.0f hs/s  (%s)",
                 sid, st["median_us"], st["p95_us"], row["handshakes_per_s"], suite.label)
    return rows, samples


def entropy_overhead(hs_rows: list[dict]) -> list[dict]:
    """Izolowany narzut zrodla entropii: ten sam kod liboqs, rozne RNG."""
    by = {r["suite"]: r for r in hs_rows}
    out = []
    for d, c, desc in (("D1", "C1", "EQRNG vs os.urandom (L3)"),
                       ("D2", "C2", "EQRNG vs os.urandom (L5)"),
                       ("D3", "B", "EQRNG vs os.urandom (hybryda przejściowa)"),
                       ("C1-CB", "C1", "sam mechanizm callbacku ctypes (os.urandom)"),
                       ("D1", "C1-CB", "pula EQRNG vs os.urandom, oba przez callback")):
        if d in by and c in by:
            for stat in ("median_us", "mean_us"):
                delta = by[d][stat] - by[c][stat]
                out.append({"variant": d, "reference": c, "description": desc, "statistic": stat,
                            "variant_us": by[d][stat], "reference_us": by[c][stat],
                            "delta_us": delta, "delta_pct": 100.0 * delta / by[c][stat]})
    return out


# Metryka 2: warstwa danych AES-256-GCM z cyklicznym rekeyingiem ML-KEM (EQRNG)

def _rekey(kem: OQSKem, context: bytes):
    ek, st = kem.keygen()
    ct, ss = kem.encaps(ek)
    ss_c = kem.decaps(st, ct)
    keys = tls13_traffic_keys(ss_c, context)
    return AESGCM(keys.key), int.from_bytes(keys.iv, "big")


def _stream(aead: AESGCM, iv: int, n_records: int, recs_per_key: int, kem, payload: bytes,
            aad: bytes, out: bytearray) -> tuple[int, int]:
    rekeys = 0
    seq = 0
    pc = time.perf_counter_ns
    t0 = pc()
    for i in range(n_records):
        if recs_per_key and i and i % recs_per_key == 0:
            aead, iv = _rekey(kem, i.to_bytes(8, "big"))
            seq = 0
            rekeys += 1
        aead.encrypt_into((iv ^ seq).to_bytes(12, "big"), payload, aad, out)
        seq += 1
    return pc() - t0, rekeys


def bench_dataplane(pool: EQRNGEntropyPool, cfg: BenchConfig) -> list[dict]:
    payload = os.urandom(RECORD_16K)
    aad = tls_record_aad(RECORD_16K + 16)
    out = bytearray(RECORD_16K + 16)
    n_records = cfg.dataplane_bytes // RECORD_16K
    rows = []
    configs = [(None, None)] + [(k, p) for k in cfg.rekey_kems for p in cfg.rekey_periods if p]
    for alg, period in configs:
        recs_per_key = 0 if period is None else period // RECORD_16K
        expected_rekeys = 0 if period is None else (n_records - 1) // recs_per_key
        kem = OQSKem(alg, pool) if alg else None
        times, rekey_counts = [], []
        for rep in range(cfg.dataplane_reps + 1):
            ctx = eqrng_as_oqs_rng(pool) if kem else nullcontext()
            with ctx:
                if kem and pool.bytes_remaining < 96 * (expected_rekeys + 1):
                    pool.reset(0, reason="benchmark data plane")
                if kem:
                    aead, iv = _rekey(kem, b"init")
                else:
                    keys = tls13_traffic_keys(os.urandom(32), b"init")
                    aead, iv = AESGCM(keys.key), int.from_bytes(keys.iv, "big")
                gc.collect()
                gc.disable()
                try:
                    dt, rk = _stream(aead, iv, n_records, recs_per_key, kem, payload, aad, out)
                finally:
                    gc.enable()
            if rep > 0:
                times.append(dt)
                rekey_counts.append(rk)
        t = float(np.median(times)) / 1e9
        mbps = cfg.dataplane_bytes / t / 1e6
        rows.append({
            "kem": alg or "-", "rekey_period_MB": (period / MB) if period else None,
            "rekey_label": "brak rotacji" if period is None else f"co {period // MB} MB",
            "stream_MB": cfg.dataplane_bytes / MB, "record_B": RECORD_16K, "records": n_records,
            "rekeys": int(rekey_counts[0]), "entropy_used_B": int(rekey_counts[0]) * 96,
            "reps": cfg.dataplane_reps, "median_s": t,
            "min_s": float(np.min(times)) / 1e9, "max_s": float(np.max(times)) / 1e9,
            "throughput_MBps": mbps, "throughput_Gbps": mbps * 8 / 1e3,
        })
        log.info("  AES-256-GCM %-12s %-14s %8.1f MB/s  %6.2f Gb/s  (rotacji: %d)",
                 alg or "-", rows[-1]["rekey_label"], mbps, mbps * 8 / 1e3, rekey_counts[0])
    return rows


def bench_otp(pool: EQRNGEntropyPool, cfg: BenchConfig) -> list[dict]:
    """Wariant E (OTP 1:1) na pelnej puli vs AES-256-GCM (rekordy 16 KB) na tej samej wielkosci wiadomosci."""
    size = pool.size
    msg = os.urandom(size)
    otp = OTPCipher(pool)

    def reset_pool() -> None:
        pool.reset(0, reason="benchmark OTP (pelna pula na iteracje)")

    otp_ns = measure_ns(lambda: otp.encrypt(msg), cfg.n, cfg.warmup, reset_pool)
    keys = tls13_traffic_keys(os.urandom(32), b"otp-ref")
    aead, iv = AESGCM(keys.key), int.from_bytes(keys.iv, "big")
    chunks = [msg[i:i + RECORD_16K] for i in range(0, size, RECORD_16K)]
    aads = [tls_record_aad(len(c) + 16) for c in chunks]

    def gcm() -> None:
        for seq, (c, a) in enumerate(zip(chunks, aads)):
            aead.encrypt((iv ^ seq).to_bytes(12, "big"), c, a)

    gcm_ns = measure_ns(gcm, cfg.n, cfg.warmup)
    rows = []
    for name, ns, ent in (("OTP (XOR numpy, klucz EQRNG 1:1)", otp_ns, size),
                          ("AES-256-GCM (rekordy 16 KB, klucz z sesji)", gcm_ns, 0)):
        st = summarize(ns)
        mbps = size / (st["median_us"] / 1e6) / 1e6
        rows.append({"cipher": name, "message_B": size, "entropy_used_B": ent,
                     "throughput_MBps": mbps, "throughput_Gbps": mbps * 8 / 1e3, **st})
        log.info("  %-44s %d B: mediana %8.1f us -> %8.1f MB/s (%.2f Gb/s)",
                 name, size, st["median_us"], mbps, mbps * 8 / 1e3)
    return rows


# Test czasu rzeczywistego OT / Smart Grid (IEC 61850, ramka 160 B, limit 3 ms)

def bench_smart_grid(suites: dict[str, SessionSuite], pool: EQRNGEntropyPool, cfg: BenchConfig) -> list[dict]:
    d1 = suites["D1"]
    frame = os.urandom(SMART_GRID_FRAME)
    aad = tls_record_aad(SMART_GRID_FRAME + 16)
    rows = []
    before = ensure_entropy(pool, 128, "benchmark Smart Grid PQC per ramka")
    with d1.rng():
        before()
        if d1.server_pk is None:
            d1.provision_server_certificate()
        before()
        keys = tls13_handshake(d1).client_keys
        tx, rx = RecordProtector(keys), RecordProtector(keys)
        ct = tx.seal(frame, aad)
        assert rx.open(ct, aad) == frame

        rows.append(("AES-256-GCM: szyfrowanie + tag (klucz sesji Hybrydy 1)",
                     measure_ns(lambda: tx.seal(frame, aad), cfg.n_frames, cfg.warmup), 0, len(ct)))
        rx_ref = RecordProtector(keys)
        rows.append(("AES-256-GCM: nadawca + odbiorca (seal + open)",
                     measure_ns(lambda: rx_ref.open(rx_ref.seal(frame, aad), aad, rx_ref.seq - 1),
                                cfg.n_frames, cfg.warmup), 0, len(ct)))

        signer, kem = d1.signer, d1.kem
        before()
        sig_B = len(signer.sign(frame))
        ek, _ = kem.keygen()
        kem_ct, _ = kem.encaps(ek)
        kem_B = len(ek) + len(kem_ct)

        def sign_per_frame() -> None:
            assert signer.verify(frame, signer.sign(frame), d1.server_pk)

        rows.append(("ML-DSA-65 Sign + Verify per ramka (EQRNG)",
                     measure_ns(sign_per_frame, cfg.n_frames_pqc, cfg.warmup, before), 32,
                     SMART_GRID_FRAME + sig_B))

        def full_pqc_per_frame() -> None:
            ek, st = kem.keygen()
            c, ss = kem.encaps(ek)
            k = tls13_traffic_keys(kem.decaps(st, c), b"frame")
            sealed = RecordProtector(k).seal(frame, aad)
            sig = signer.sign(sealed)
            assert signer.verify(sealed, sig, d1.server_pk)

        rows.append(("ML-KEM-768 + ML-DSA-65 + AES-256-GCM per ramka (EQRNG)",
                     measure_ns(full_pqc_per_frame, cfg.n_frames_pqc, cfg.warmup, before), 128,
                     len(ct) + sig_B + kem_B))

    out = []
    for name, ns, ent, wire in rows:
        st = summarize(ns)
        lifetime = pool.size / (ent * SMART_GRID_RATE_HZ) if ent else None
        out.append({"method": name, "frame_B": SMART_GRID_FRAME, "frame_wire_B": wire, "entropy_per_frame_B": ent,
                    "frame_rate_Hz": SMART_GRID_RATE_HZ, "pool_5q_B": pool.size, "pool_5q_lifetime_s": lifetime,
                    "limit_us": SMART_GRID_LIMIT_US, "meets_limit_p99": st["p99_us"] < SMART_GRID_LIMIT_US,
                    "budget_share_p99_pct": 100.0 * st["p99_us"] / SMART_GRID_LIMIT_US, **st})
        log.info("  %-58s mediana %8.2f us  p99 %8.2f us  (%.2f%% limitu 3 ms)  ramka %5d B  pula 5Q: %s",
                 name, st["median_us"], st["p99_us"], out[-1]["budget_share_p99_pct"], wire,
                 "bez poboru" if lifetime is None else f"{lifetime:.2f} s")
    return out


def run_all(suites: dict[str, SessionSuite], pool: EQRNGEntropyPool, cfg: BenchConfig) -> dict:
    log.info("--- Metryka 1a: operacje elementarne (N=%d, warmup=%d; RSA KeyGen N=%d) ---",
             cfg.n, cfg.warmup, cfg.n_rsa_keygen)
    elem = bench_elementary(pool, cfg)
    log.info("--- Metryka 1b: pelny handshake TLS 1.3 ---")
    hs, samples = bench_handshakes(suites, cfg)
    log.info("--- Metryka 2: warstwa danych (%d MB, rekordy 16 KB) ---", cfg.dataplane_bytes // MB)
    dp = bench_dataplane(pool, cfg)
    otp = bench_otp(pool, cfg)
    log.info("--- Test OT / Smart Grid (ramka 160 B, limit 3 ms) ---")
    sg = bench_smart_grid(suites, pool, cfg)
    return {
        "config": {k: (list(v) if isinstance(v, tuple) else v) for k, v in cfg.__dict__.items()},
        "elementary": elem,
        "handshake": hs,
        "handshake_samples_us": {k: (v / 1e3).tolist() for k, v in samples.items()},
        "entropy_overhead": entropy_overhead(hs),
        "dataplane": dp,
        "otp": otp,
        "smart_grid": sg,
        "python": sys.version.split()[0],
    }
