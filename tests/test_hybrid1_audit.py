"""Pakiet testow regresyjnych Fazy 1 audytu repozytorium Hybryda 1 (AUD-01 .. AUD-32)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path
from unittest.mock import patch

import matplotlib.pyplot as plt
import numpy as np
import pytest
from cryptography.hazmat.primitives import hashes
from matplotlib.collections import LineCollection, PathCollection
from matplotlib.container import BarContainer, ErrorbarContainer

os.environ.setdefault("OQS_INSTALL_PATH", str(Path.home() / "_oqs"))

import run_hybrid1
from hybrid1.benchmarks import (
    BenchConfig,
    MiB,
    SMART_GRID_LIMIT_US,
    bench_dataplane,
    bench_handshakes,
    bench_otp,
    bench_smart_grid,
    entropy_overhead,
    run_all,
)
from hybrid1.crypto_schemes import (
    EXPECTED_DRAWS,
    RFC8448_VEC,
    NonceReuseError,
    NonceReuseGuard,
    OQSKem,
    RecordProtector,
    build_suites,
    pfs_mlkem_rekey,
    rng_context,
    tls13_derive_application_phase,
    tls13_derive_handshake_phase,
    tls13_handshake,
    tls13_key_update,
    tls13_traffic_keys,
    verify_client_side_transcript,
    verify_eqrng_injection,
)
from hybrid1.entropy_pool import (
    EQRNGEntropyPool,
    liboqs_info,
    verify_pool_manifest,
)
from hybrid1.network_model import entropy_budget, measure_wire_sizes, network_model
from hybrid1.reporting import (
    SUITE_ORDER,
    build_fig1_cpu,
    build_fig3_dataplane,
    collect_environment,
    export_all,
)

REPO_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_DIR / "Data"


@pytest.fixture(scope="module")
def loaded_pools():
    pools, budget_in = run_hybrid1.load_pools(DATA_DIR, allow_replay_for_bench=True)
    return pools, budget_in


@pytest.fixture(scope="module")
def quick_results_bundle(tmp_path_factory):
    """Jeden kompletny przebieg potoku (mikro) uzywany do testow geometrii wykresow, sieci i higieny."""
    out_dir = tmp_path_factory.mktemp("hybrid1_quick_audit")
    pools, budget_in = run_hybrid1.load_pools(DATA_DIR, allow_replay_for_bench=True)
    bench_pool = pools["5Q"]
    verify_pool = bench_pool.slice_subpool(bench_pool.size - 8192, 8192, "5Q-verify-fixture", allow_replay=False)
    verification = verify_eqrng_injection(verify_pool)
    suites = build_suites(bench_pool)
    cfg = BenchConfig(
        n=16, warmup=3, n_rsa_keygen=3, warmup_rsa_keygen=1,
        n_x509_verify=1000, warmup_x509_verify=5,
        n_frames=80, n_frames_pqc=30,
        dataplane_bytes=4 * MiB, dataplane_reps=1,
        rekey_periods=(None, 2 * MiB, MiB),
    )
    bench = run_all(suites, bench_pool, cfg)
    sizes = measure_wire_sizes(suites, bench["handshake"], bench["x509_chains"])
    net = network_model(suites, bench["handshake"], bench["elementary"], sizes)
    budget = entropy_budget(budget_in, verification["draws_bytes"])
    results = {
        "meta": {"package": "hybrid1", "version": "2.0.0", "quick_mode": True, "reproducible_benchmark_mode": True},
        "environment": collect_environment(liboqs_info(), {"pinned": False}),
        "pools": {
            n: {**p.stats(), **budget_in[n]}
            for n, p in pools.items()
        },
        "verification": verification,
        "benchmarks": bench,
        "network": net,
        "entropy_budget": budget,
    }
    export_all(results, out_dir)
    return results, out_dir


# 1. KAT harmonogramu RFC 8448 (SHA-256) oraz SHA-384 + separacja 4 kluczy (AUD-02, AUD-08)
def test_rfc8448_and_sha384_key_schedule(loaded_pools):
    hs_256, c_hs, s_hs = tls13_derive_handshake_phase(
        RFC8448_VEC["ecdhe"], RFC8448_VEC["th_hello"], hash_alg=hashes.SHA256(), key_len=16
    )
    ms_256, c_ap, s_ap = tls13_derive_application_phase(
        hs_256, RFC8448_VEC["th_sfin"], hash_alg=hashes.SHA256(), key_len=16
    )
    assert hs_256.hex() == RFC8448_VEC["hs_secret"]
    assert c_hs.secret.hex() == RFC8448_VEC["c_hs_secret"]
    assert c_hs.key.hex() == RFC8448_VEC["c_hs_key"]
    assert c_hs.iv.hex() == RFC8448_VEC["c_hs_iv"]
    assert s_hs.secret.hex() == RFC8448_VEC["s_hs_secret"]
    assert s_hs.key.hex() == RFC8448_VEC["s_hs_key"]
    assert s_hs.iv.hex() == RFC8448_VEC["s_hs_iv"]
    assert s_hs.finished_key.hex() == RFC8448_VEC["s_hs_finished_key"]
    assert ms_256.hex() == RFC8448_VEC["master_secret"]
    assert c_ap.secret.hex() == RFC8448_VEC["c_ap_secret"]
    assert s_ap.secret.hex() == RFC8448_VEC["s_ap_secret"]

    # Brak domyslnej etykiety w tls13_traffic_keys
    with pytest.raises(TypeError):
        tls13_traffic_keys(b"\x01" * 32, hashlib.sha384(b"x").digest())  # type: ignore[call-arg]

    # SHA-384 domyslnie dla TLS_AES_256_GCM_SHA384 + 4 rozne klucze i IV w zywym handshake
    pools, _ = loaded_pools
    pool = pools["5Q"].slice_subpool(0, 4096, "5Q-ks-test", allow_replay=False)
    suites = build_suites(pool)
    d1 = suites["D1"]
    with d1.rng():
        d1.provision_server_certificate()
        res = tls13_handshake(d1)
    assert res.client_ap_keys.hash_name == "SHA384"
    assert len(res.client_ap_keys.secret) == 48
    assert len(res.client_ap_keys.finished_key) == 48
    assert len(res.client_ap_keys.key) == 32
    keys_4 = {res.client_hs_keys.key, res.server_hs_keys.key, res.client_ap_keys.key, res.server_ap_keys.key}
    ivs_4 = {res.client_hs_keys.iv, res.server_hs_keys.iv, res.client_ap_keys.iv, res.server_ap_keys.iv}
    assert len(keys_4) == 4
    assert len(ivs_4) == 4


# 2. Wiazanie CertificateVerify w transkrypcie przed Finished (AUD-07)
def test_transcript_binding_cv_before_finished(loaded_pools):
    pools, _ = loaded_pools
    pool = pools["5Q"].slice_subpool(4096, 4096, "5Q-cv-test", allow_replay=False)
    d1 = build_suites(pool)["D1"]
    with d1.rng():
        d1.provision_server_certificate()
        _, msgs = tls13_handshake(d1, return_messages=True)

    ok_cv, ok_fin, _, _ = verify_client_side_transcript(
        msgs.ss_client, msgs.ch_msg, msgs.sh_msg, msgs.ee_msg,
        msgs.cert_msg, msgs.cv_msg, msgs.s_fin_record, msgs.s_fin_aad,
        d1.server_pk, d1.signer,
    )
    assert ok_cv and ok_fin

    # Zmiana 1 bajtu w CertificateVerify MUSI zostac wykryta przez sam HMAC server Finished
    bad_cv = bytearray(msgs.cv_msg)
    bad_cv[20] ^= 0x01
    _, ok_fin_bad, _, _ = verify_client_side_transcript(
        msgs.ss_client, msgs.ch_msg, msgs.sh_msg, msgs.ee_msg,
        msgs.cert_msg, bytes(bad_cv), msgs.s_fin_record, msgs.s_fin_aad,
        d1.server_pk, d1.signer,
        skip_signature_check=True,
    )
    assert not ok_fin_bad


# 3. Zero kolizji (key, nonce) we wszystkich benchmarkach (takze z wymuszonym resetem replay! AUD-01, 03, 04, 05)
def test_zero_nonce_reuse_all_benchmarks(loaded_pools):
    pools, _ = loaded_pools
    # Celowo mala pula replay (1024 B), aby wymusic wielokrotne pool.reset(0) w trakcie kazdego benchmarku!
    small_replay_pool = pools["5Q"].slice_subpool(8192, 2048, "5Q-forced-replay", allow_replay=True)
    verify_sub = pools["5Q"].slice_subpool(16384, 8192, "5Q-verify-sub", allow_replay=False)

    # Potwierdz, ze straznik faktycznie rzuca NonceReuseError przy powtorzeniu
    th = hashlib.sha384(b"guard-self-check").digest()
    k_dup = tls13_traffic_keys(b"\xaa" * 32, th, b"c ap traffic")
    with pytest.raises(NonceReuseError):
        with NonceReuseGuard(raise_on_reuse=True):
            RecordProtector(k_dup).seal(b"msg1")
            RecordProtector(k_dup).seal(b"msg2")

    cfg = BenchConfig(
        n=12, warmup=3, n_rsa_keygen=2, warmup_rsa_keygen=1,
        n_x509_verify=10, warmup_x509_verify=2,
        n_frames=40, n_frames_pqc=35,  # 38 * 128 B = 4864 B > 2048 B -> wymusza wielokrotny reset w full_pqc_per_frame!
        dataplane_bytes=4 * MiB, dataplane_reps=2,  # 3 powtorzenia z resetem puli 2048 B!
        rekey_periods=(None, MiB),
        rekey_kems=("ML-KEM-768",),
    )

    with NonceReuseGuard(raise_on_reuse=True) as guard:
        v_res = verify_eqrng_injection(verify_sub)
        assert v_res["all_passed"]

        suites = build_suites(small_replay_pool)
        d1 = suites["D1"]
        with d1.rng():
            d1.provision_server_certificate()
            for _ in range(25):  # 25 * 192 = 4800 B > 2048 B -> wymusza reset w petli handshake
                if small_replay_pool.bytes_remaining < 192:
                    small_replay_pool.reset(0, reason="test hs replay")
                tls13_handshake(d1)

        bench_dataplane(small_replay_pool, cfg)
        bench_otp(small_replay_pool, cfg)
        bench_smart_grid(suites, small_replay_pool, cfg)

    assert guard.collision_count == 0
    assert guard.total_encryptions > 1500
    assert small_replay_pool.reset_count >= 5


# 4. Weryfikacja wstrzykniecia bledu, poboru 32 B dla ML-DSA.Sign i braku os.urandom w D1/D2 (AUD-06, AUD-13)
def test_verify_eqrng_injection_catches_fault(loaded_pools):
    pools, _ = loaded_pools
    assert EXPECTED_DRAWS["ML-DSA-65.Sign"] == 32
    assert EXPECTED_DRAWS["ML-DSA-87.Sign"] == 32

    p_ok = pools["5Q"].slice_subpool(24576, 8192, "5Q-ok", allow_replay=False)
    res = verify_eqrng_injection(p_ok)
    assert res["all_passed"]
    assert res["draws_bytes"]["ML-DSA-65.Sign"]["bytes"] == 32
    assert res["draws_bytes"]["ML-DSA-87.Sign"]["bytes"] == 32

    # Celowe zrownanie client_keys = server_keys MUSI spowodowac FAIL weryfikacji
    p_fault = pools["5Q"].slice_subpool(32768, 8192, "5Q-fault", allow_replay=False)
    with pytest.raises(AssertionError, match="Separacja 4 kluczy"):
        verify_eqrng_injection(p_fault, _fault_equal_keys=True)

    # AUD-13: D1 i D2 nie moga wykonac zadnego wywolania os.urandom w tls13_handshake!
    p_pure = pools["5Q"].slice_subpool(40960, 4096, "5Q-pure-eqrng", allow_replay=False)
    suites = build_suites(p_pure)
    for sid in ("D1", "D2"):
        s = suites[sid]
        with s.rng():
            s.provision_server_certificate()
            with patch("hybrid1.crypto_schemes.os.urandom", side_effect=AssertionError("Zakazane os.urandom w D1/D2!")):
                hs = tls13_handshake(s)
                assert len(hs.client_ap_keys.key) == 32


# 5. Manifesty EQRNG v2, H_min, czasy headline.json i blokada reset() (AUD-11, AUD-12, AUD-30, AUD-31, AUD-32)
def test_pool_v2_manifests_and_reset_guard(tmp_path):
    expected_sizes = {"3Q": 75520, "4Q": 153536, "5Q": 216384}
    pools, budget_in = run_hybrid1.load_pools(DATA_DIR, allow_replay_for_bench=False)

    for name, exp_size in expected_sizes.items():
        p = pools[name]
        b = budget_in[name]
        assert p.size == exp_size
        assert b["manifest_verified"] is True
        assert p.discarded_bits is not None and p.discarded_bits > 0
        hl = b["headline"]
        assert hl["timing"]["wall_clock_s"] > 0
        assert hl["timing"]["server_execution_total_s"] > 0
        assert hl["timing"]["pool_bits_per_s_wall"] > 0
        mc = hl["min_entropy_sp800_90b_mcv"]
        assert mc["min_hmin_per_512b_block"] >= 320.0
        assert mc["all_streams_512_hmin_ge_320"] is True

        # Domyslna pula (allow_replay=False) MUSI rzucac RuntimeError przy probie reset()
        with pytest.raises(RuntimeError, match="allow_replay=False"):
            p.reset(0)

    # Brak pliku puli -> SystemExit
    empty_dir = tmp_path / "missing_data"
    empty_dir.mkdir()
    with pytest.raises(SystemExit):
        run_hybrid1.load_pools(empty_dir)

    # Zly hash SHA-256 -> SystemExit
    corrupt_dir = tmp_path / "corrupt_data"
    shutil.copytree(DATA_DIR, corrupt_dir)
    p3 = corrupt_dir / "pool_3q.bin"
    raw = bytearray(p3.read_bytes())
    raw[0] ^= 0xFF
    p3.write_bytes(bytes(raw))
    with pytest.raises(SystemExit):
        run_hybrid1.load_pools(corrupt_dir)

    # Brak wywolan .reset( w network_model.py
    nm_code = (REPO_DIR / "hybrid1" / "network_model.py").read_text(encoding="utf-8")
    for line in nm_code.splitlines():
        stripped = line.split("#", 1)[0]
        assert ".reset(" not in stripped


# 6. KeyUpdate (0 B entropii) vs PFS ML-KEM re-keying (zaleznosc od secret_N, 96 B; AUD-10, AUD-14)
def test_keyupdate_vs_pfs_rekey(loaded_pools):
    pools, _ = loaded_pools
    p = pools["5Q"].slice_subpool(45056, 1024, "5Q-rekey-test", allow_replay=True)

    th = hashlib.sha384(b"initial-session").digest()
    k0 = tls13_traffic_keys(b"\x11" * 32, th, b"c ap traffic")
    off_before = p.offset
    k1 = tls13_key_update(k0)
    assert p.offset == off_before  # 0 B pobranej entropii
    assert k1.key != k0.key and k1.iv != k0.iv

    kem = OQSKem("ML-KEM-768", p)
    secret_a = b"\xaa" * 48
    secret_b = b"\xbb" * 48
    with rng_context(p):
        p.reset(0, reason="test secret_N A")
        pfs_a = pfs_mlkem_rekey(kem, secret_a, rep_idx=0, rekey_idx=1)
        consumed_a = p.offset
        p.reset(0, reason="test secret_N B (te same bajty EQRNG, inny secret_N)")
        pfs_b = pfs_mlkem_rekey(kem, secret_b, rep_idx=0, rekey_idx=1)

    assert consumed_a == 96
    assert pfs_a.key != pfs_b.key
    assert pfs_a.iv != pfs_b.iv


# 7. Bezposrednia weryfikacja geometrii obiektow matplotlib na Rys. 1 i Rys. 3 (AUD-15, AUD-16, AUD-17)
def test_fig1_and_fig3_geometry(quick_results_bundle):
    res, _ = quick_results_bundle
    hs_by = {r["suite"]: r for r in res["benchmarks"]["handshake"]}

    fig1 = build_fig1_cpu(res)
    try:
        # ax_bot jest drugim subplotem (gs[1, 0]) i zawiera pelny zestaw 12 slupkow oraz wasow
        ax_bot = fig1.axes[1]
        tick_labels = [t.get_text() for t in ax_bot.get_xticklabels()]
        assert tuple(tick_labels) == SUITE_ORDER
        assert len(tick_labels) == 12

        bar_containers = [c for c in ax_bot.containers if isinstance(c, BarContainer)]
        err_containers = [c for c in ax_bot.containers if isinstance(c, ErrorbarContainer)]
        assert len(bar_containers) == 3
        assert len(err_containers) == 1

        top_bars = bar_containers[2]  # 3. warstwa skumulowana (bottom = kem + sig, height = kdf)
        err_bar = err_containers[0]
        # W ErrorbarContainer: lines[2][0] to LineCollection pionowych odcinkow wasow
        barline_col = next(col for col in err_bar[2] if isinstance(col, LineCollection))
        segments = barline_col.get_segments()
        assert len(segments) == 12

        for idx, sid in enumerate(SUITE_ORDER):
            expected_med_ms = hs_by[sid]["median_us"] / 1e3
            expected_p95_ms = hs_by[sid]["p95_us"] / 1e3

            rect = top_bars.patches[idx]
            actual_bar_top = rect.get_y() + rect.get_height()
            actual_whisker_top = float(segments[idx][1, 1])

            assert abs(actual_bar_top - expected_med_ms) <= 1e-9, (
                f"Rys. 1 [{sid}]: wysokosc slupka {actual_bar_top} != median {expected_med_ms}"
            )
            assert abs(actual_whisker_top - expected_p95_ms) <= 1e-9, (
                f"Rys. 1 [{sid}]: koniec wasa {actual_whisker_top} != p95 {expected_p95_ms}"
            )
    finally:
        plt.close(fig1)

    fig3 = build_fig3_dataplane(res)
    try:
        ax_a, ax_b = fig3.axes[0], fig3.axes[1]
        _, leg_labels_a = ax_a.get_legend_handles_labels()
        joined_labels = " | ".join(leg_labels_a)
        assert "216 384 B" in joined_labels
        assert any("AES-256-GCM" in lbl and "216 384 B" in lbl for lbl in leg_labels_a)
        assert any("OTP" in lbl and "216 384 B" in lbl for lbl in leg_labels_a)

        # Panel (b) posiada serie scatter z wartosciami max_us
        scatters = [c for c in ax_b.collections if isinstance(c, PathCollection)]
        assert len(scatters) >= 1
        max_plotted = scatters[0].get_offsets()[:, 0]
        expected_max = np.array([r["max_us"] for r in res["benchmarks"]["smart_grid"]])
        assert np.allclose(max_plotted, expected_max, rtol=0, atol=1e-9)
    finally:
        plt.close(fig3)


# 8. Smart Grid: twardy limit max < 3 ms oraz kompatybilnosc z MTU L2 GOOSE (AUD-18, AUD-19)
def test_smart_grid_hard_limit_and_mtu(quick_results_bundle):
    res, _ = quick_results_bundle
    sg = res["benchmarks"]["smart_grid"]
    assert len(sg) == 4
    assert "smart_grid_samples_us" in res["benchmarks"]

    for row in sg:
        assert "max_us" in row
        assert "p99_9_us" in row
        assert "exceed_limit_count" in row
        assert "meets_limit_max" in row
        assert "l2_goose_mtu_compatible" in row
        assert row["meets_limit_max"] is (row["max_us"] < SMART_GRID_LIMIT_US)
        if row["frame_wire_B"] > 1500:
            assert row["l2_goose_mtu_compatible"] is False
        else:
            assert row["l2_goose_mtu_compatible"] is True

    # Sprawdzenie reguly dla syntetycznego przekroczenia max >= 3000 us (np. 10 632,6 us)
    synthetic_max = 10632.6
    assert (synthetic_max < SMART_GRID_LIMIT_US) is False


# 9. Model sieciowy: kolumny Delta TTLB i Delta Goodput, pole source oraz realizm strat (AUD-20, AUD-21, AUD-23)
def test_network_model_metrics_and_loss_realism(quick_results_bundle):
    res, _ = quick_results_bundle
    rows = res["network"]["rows"]
    assert len(rows) > 0

    for r in rows:
        assert r["source"] == "model"
        assert "overhead_vs_A2_pct" in r
        assert "goodput_drop_vs_A2_pct" in r
        assert "goodput_with_data_loss_Mbps" in r
        # Tozsamosc algebraiczna w trybie handshake_only: dGP = 100 * dTTLB / (100 + dTTLB)
        d_ttlb = r["overhead_vs_A2_pct"]
        expected_d_gp = 100.0 * d_ttlb / (100.0 + d_ttlb)
        assert abs(r["goodput_drop_vs_A2_pct"] - expected_d_gp) < 1e-7

    # Przy 5% strat dla 100 MiB na laczu 1 Gb/s (RTT 2 ms) model ze stratami w fazie danych daje < 100 Mb/s
    loss5_100m = [
        r for r in rows
        if r["link"] == "1 Gb/s (RTT 2 ms)"
        and r["scenario"] == "II"
        and r["loss_pct"] == 5.0
        and r["data_B"] == 100 * MiB
    ]
    assert len(loss5_100m) == 9
    for r in loss5_100m:
        assert r["goodput_with_data_loss_Mbps"] < 100.0

    # Sprawdzenie bootstrap CI 95% i testu Manna-Whitneya w entropy_overhead (AUD-25)
    for ov in res["benchmarks"]["entropy_overhead"]:
        assert ov["ci95_low_us"] is not None and ov["ci95_high_us"] is not None
        assert ov["mannwhitneyu_p"] is not None and 0.0 <= ov["mannwhitneyu_p"] <= 1.0


# 10. Higiena sciezek (brak C:\Users), naglowek kodowania LaTeX i brak duplikatu README-1.md (AUD-28, AUD-29)
def test_hygiene_paths_and_encoding(quick_results_bundle):
    _, out_dir = quick_results_bundle
    json_text = (out_dir / "results.json").read_text(encoding="utf-8")
    assert "c:\\users" not in json_text.lower()
    assert "c:/users" not in json_text.lower()

    tex_lines = (out_dir / "tables_latex.tex").read_text(encoding="utf-8").splitlines()
    assert tex_lines[0].strip() == "% !TEX encoding = UTF-8"

    assert not (REPO_DIR / "README-1.md").exists()
    assert (REPO_DIR / "requirements.txt").exists()

    launch_text = (REPO_DIR / ".vscode" / "launch.json").read_text(encoding="utf-8")
    assert "${command:python.interpreterPath}" in launch_text
    assert "c:\\users" not in launch_text.lower()
