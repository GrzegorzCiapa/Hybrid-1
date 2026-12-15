"""Modul 4: model analityczny TCP/TLS 1.3 (TTLB, Goodput, straty) oraz budzet entropii EQRNG v2 Odra 5.

Rozmiary udzialow KEM, podpisow, kluczy publicznych (SPKI DER) oraz lancuchow certyfikatow X.509 v3 DER
sa mierzone na zywych obiektach z Modulu 2 i 3 (bez cofania offsetu puli w tym module).
Kazdy wiersz posiada jawne oznaczenie pochodzenia `source` ('measured' | 'model' | 'derived').
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass

import numpy as np

from .crypto_schemes import MAIN_SUITES, SessionSuite, build_x509_chain_for_suite

log = logging.getLogger("hybrid1.network")

KiB, MiB, GiB = 1024, 1024 ** 2, 1024 ** 3
KB, MB, GB = KiB, MiB, GiB  # aliasy kompatybilnosci

MTU = 1500
MSS = 1460
TCPIP_HDR = MTU - MSS
INITCWND_SEG = 10
INITCWND_B = INITCWND_SEG * MSS
RTO_MIN_S = 0.200
CHAIN_SIGNATURES = 2
LOSS_RATES = (0.0, 0.01, 0.03, 0.05, 0.10)
DATA_SIZES = (250, KiB, 10 * KiB, 50 * KiB, 200 * KiB, MiB, 10 * MiB, 100 * MiB)
LINKS = (
    {"name": "1 Mb/s (RTT 20 ms)", "bw_bps": 1e6, "rtt_s": 0.020, "role": "waskopasmowe / literatura"},
    {"name": "100 Mb/s (RTT 10 ms)", "bw_bps": 100e6, "rtt_s": 0.010, "role": "telemedycyna / WAN"},
    {"name": "1 Gb/s (RTT 2 ms)", "bw_bps": 1e9, "rtt_s": 0.002, "role": "siec miejska / literatura"},
    {"name": "10 Gb/s (RTT 1 ms)", "bw_bps": 10e9, "rtt_s": 0.001, "role": "DCI"},
)

TLS_ASSUMPTIONS = {
    "record_header_B": 5,
    "aead_overhead_B": 17,
    "handshake_header_B": 4,
    "max_record_plaintext_B": 16384,
    "client_hello_base_B": 175,
    "server_hello_base_B": 88,
    "change_cipher_spec_B": 6,
    "encrypted_extensions_B": 16,
    "finished_body_B": 48,  # TLS_AES_256_GCM_SHA384 -> HMAC-SHA384 (48 B)
    "certificate_verify_framing_B": 4,
    "cached_certificate_ref_B": 40,
    "certificate_msg_framing_B": 4,
    "certificate_entry_framing_B": 5,
    "x509_leaf_tbs_base_B": 450,
    "x509_intermediate_tbs_base_B": 350,
    "x509_sigalg_and_der_framing_B": 43,
    "tcp_ip_header_B": TCPIP_HDR,
    "mss_B": MSS,
    "initcwnd_segments": INITCWND_SEG,
    "rto_min_s": RTO_MIN_S,
    "rtt_timeline": {
        "step_1_tcp_3whs_rtt": 1.0,
        "step_2_tls13_hello_and_server_flight_rtt": "1.0 + extra_rtt (gdy lot serwera > initcwnd = 14 600 B)",
        "step_3_client_finished_and_request_rtt": (
            "1.0 RTT w transfer_time_s (0.5 RTT wyslanie Finished+Request + 0.5 RTT odbior pierwszego okna danych); "
            "lacznie bez przekroczenia initcwnd: 3.0 RTT od SYN do odbioru pierwszego okna odpowiedzi "
            "(2.5 RTT do rozpoczecia nadawania odpowiedzi przez serwer przy piggybackingu Request z ClientFinished)."
        ),
    },
    "loss_models": {
        "handshake_only": (
            "Wariant referencyjny (porownywalny z ocena promotora): kara oczekiwana P_loss * max(RTO_min, 2*RTT) "
            "naliczana wylacznie dla segmentow handshake; faza danych bez strat."
        ),
        "handshake_plus_padhye_data_loss": (
            "Wariant realistyczny dla p > 0: faza danych ograniczona stacjonarna przepustowoscia TCP Reno/Padhye "
            "(SIGCOMM '98, z uwzglednieniem timeoutow RTO_min) — eliminuje niefizyczny goodput ~919 Mb/s przy 5% strat."
        ),
    },
    "notes": [
        "Scenariusz I: ClientHello/ServerHello z udzialami KEM, EncryptedExtensions, odwolanie do "
        "zbuforowanego certyfikatu (RFC 7924, 40 B), CertificateVerify (1 podpis), Finished x2 (SHA-384, 48 B).",
        "Scenariusz II: prywatne PKI komunikacji krytycznej — komunikat Certificate zawiera realny, "
        "zserializowany w DER lancuch X.509 v3 (leaf + intermediate) oraz zmierzony czas weryfikacji 2 certyfikatow.",
        "Liczba segmentow TCP: suma osobnych lotow (ClientHello, lot serwera, Finished klienta).",
        "Wszystkie wielkosci TTLB i Goodput pochodza z deterministycznego modelu analitycznego (source='model').",
    ],
}


@dataclass(frozen=True)
class WireSizes:
    suite: str
    label: str
    client_share_B: int
    server_share_B: int
    signature_B: float
    spki_B: int
    cert_chain_der_B: int | None = None
    x509_mode: str = "real_der_x509v3"
    source: str = "measured"


def measure_wire_sizes(
    suites: dict[str, SessionSuite],
    hs_rows: list[dict] | None = None,
    x509_chains: dict[str, dict] | None = None,
) -> dict[str, WireSizes]:
    """Zbiera zmierzone rozmiary struktur bez zadnego wywolania cofania offsetu puli."""
    hs_by = {r["suite"]: r for r in (hs_rows or [])}
    out = {}
    for sid in MAIN_SUITES:
        s = suites[sid]
        if sid in hs_by:
            r = hs_by[sid]
            cs = int(r["client_share_B"])
            ss = int(r["server_share_B"])
            sig_b = float(r.get("signature_mean_B", r["signature_B"]))
            spki_b = int(r["spki_B"])
            chain_b = int(r["cert_chain_der_B"]) if r.get("cert_chain_der_B") else None
            mode = str(r.get("x509_mode", "real_der_x509v3"))
        else:
            with s.rng():
                if s.server_pk is None:
                    s.provision_server_certificate()
                pk, st = s.kem.keygen()
                ct, _ = s.kem.encaps(pk)
                _ = s.kem.decaps(st, ct)
                sig = s.signer.sign(b"wire-size-probe" * 4)
                chain = build_x509_chain_for_suite(s)
            cs, ss, sig_b = len(pk), len(ct), float(len(sig))
            spki_b = s.signer.spki_len(s.server_pk)
            chain_b = chain.cert_chain_der_B
            mode = "real_der_x509v3"
        if x509_chains and sid in x509_chains and chain_b is None:
            chain_b = int(x509_chains[sid]["cert_chain_der_B"])
            mode = str(x509_chains[sid].get("x509_mode", "real_der_x509v3"))
        out[sid] = WireSizes(sid, s.label, cs, ss, sig_b, spki_b, chain_b, mode, "measured")
    return out


def _records_overhead(plaintext: float) -> float:
    a = TLS_ASSUMPTIONS
    n = max(1, math.ceil(plaintext / a["max_record_plaintext_B"]))
    return n * (a["record_header_B"] + a["aead_overhead_B"])


def handshake_bytes(w: WireSizes, scenario: str) -> dict:
    a = TLS_ASSUMPTIONS
    hs = a["handshake_header_B"]
    ch = a["record_header_B"] + hs + a["client_hello_base_B"] + w.client_share_B
    sh = a["record_header_B"] + hs + a["server_hello_base_B"] + w.server_share_B
    cv = hs + a["certificate_verify_framing_B"] + w.signature_B
    fin = hs + a["finished_body_B"]
    if scenario == "I":
        cert = a["cached_certificate_ref_B"]
        x509_mode = "rfc7924_cached_ref"
    else:
        if w.cert_chain_der_B is not None:
            cert = hs + a["certificate_msg_framing_B"] + 2 * a["certificate_entry_framing_B"] + w.cert_chain_der_B
            x509_mode = w.x509_mode
        else:
            leaf = a["x509_leaf_tbs_base_B"] + w.spki_B + a["x509_sigalg_and_der_framing_B"] + w.signature_B
            inter = a["x509_intermediate_tbs_base_B"] + w.spki_B + a["x509_sigalg_and_der_framing_B"] + w.signature_B
            cert = hs + a["certificate_msg_framing_B"] + 2 * a["certificate_entry_framing_B"] + leaf + inter
            x509_mode = "analytical_model"
    enc_plain = a["encrypted_extensions_B"] + cert + cv + fin
    server = sh + a["change_cipher_spec_B"] + enc_plain + _records_overhead(enc_plain)
    client2 = a["change_cipher_spec_B"] + fin + _records_overhead(fin)
    total = ch + server + client2
    return {
        "client_hello_B": ch,
        "server_flight_B": server,
        "client_finished_B": client2,
        "total_B": total,
        "cert_payload_B": cert,
        "x509_mode": x509_mode,
        "signatures_in_handshake": 1 if scenario == "I" else 1 + CHAIN_SIGNATURES,
        "public_keys_in_handshake": 0 if scenario == "I" else 2,
    }


def tcp_profile(hb: dict) -> dict:
    n_total = (
        math.ceil(hb["client_hello_B"] / MSS)
        + math.ceil(hb["server_flight_B"] / MSS)
        + math.ceil(hb["client_finished_B"] / MSS)
    )
    n_server = math.ceil(hb["server_flight_B"] / MSS)
    rounds, sent, cwnd = 0, 0, INITCWND_SEG
    while sent < n_server:
        sent += cwnd
        cwnd *= 2
        rounds += 1
    return {
        "segments_total": n_total,
        "segments_server_flight": n_server,
        "exceeds_initcwnd": hb["server_flight_B"] > INITCWND_B,
        "extra_rtt": rounds - 1,
    }


def p_loss(n_segments: int, p: float) -> float:
    return 1.0 - (1.0 - p) ** n_segments


def data_wire_bytes(size: int) -> float:
    records = max(1, math.ceil(size / TLS_ASSUMPTIONS["max_record_plaintext_B"]))
    payload = size + records * 22
    return payload + math.ceil(payload / MSS) * TCPIP_HDR


def transfer_time_s(size: int, bw: float, rtt: float) -> float:
    """Faza danych bez strat: zadanie + odpowiedz (1 RTT) oraz slow start TCP od initcwnd do BDP."""
    remaining = data_wire_bytes(size)
    bdp_B = bw * rtt / 8
    t, cwnd = rtt, INITCWND_SEG
    while True:
        burst_B = cwnd * MTU
        if burst_B >= bdp_B or remaining <= burst_B:
            return t + remaining * 8 / bw
        remaining -= burst_B
        t += rtt
        cwnd *= 2


def padhye_tcp_throughput_bps(bw: float, rtt: float, p: float) -> float:
    """Stacjonarna przepustowosc TCP przy losowej stracie segmentow p > 0 (model Padhye et al., SIGCOMM '98)."""
    if p <= 0.0:
        return bw
    t0 = max(RTO_MIN_S, 4.0 * rtt)
    b_ack = 1.0
    denom = (
        rtt * math.sqrt(2.0 * b_ack * p / 3.0)
        + t0 * min(1.0, 3.0 * math.sqrt(3.0 * b_ack * p / 8.0)) * p * (1.0 + 32.0 * p * p)
    )
    if denom <= 0.0:
        return bw
    return min(bw, (MTU * 8.0) / denom)


def transfer_time_with_loss_s(size: int, bw: float, rtt: float, p: float) -> float:
    """Czas fazy danych z uwzglednieniem degradacji okna TCP przy p > 0 (AUD-20)."""
    t_no_loss = transfer_time_s(size, bw, rtt)
    if p <= 0.0:
        return t_no_loss
    eff_bw = padhye_tcp_throughput_bps(bw, rtt, p)
    wire_bits = data_wire_bytes(size) * 8.0
    n_seg = math.ceil(data_wire_bytes(size) / MTU)
    # Dla bardzo krotkich wiadomosci (< initcwnd) dodajemy oczekiwana kare RTO przy stracie segmentu danych
    short_flow_t = rtt + wire_bits / bw + p_loss(n_seg, p) * max(RTO_MIN_S, 2.0 * rtt)
    steady_t = rtt + wire_bits / eff_bw
    return max(t_no_loss, short_flow_t if n_seg <= INITCWND_SEG else steady_t)


def _chain_verify_us_for(
    sid: str,
    suite: SessionSuite,
    hs_by: dict[str, dict],
    elementary: list[dict],
) -> tuple[float, str]:
    if sid in hs_by and hs_by[sid].get("cert_chain_verify_us") is not None:
        return float(hs_by[sid]["cert_chain_verify_us"]), "measured"
    name = suite.signer.name
    for r in elementary:
        if r["operation"] == "Verify" and r["scheme"].startswith(name) and r["backend"] == suite.signer.backend:
            return CHAIN_SIGNATURES * float(r["median_us"]), "derived"
    raise KeyError(f"brak pomiaru Verify dla {name}")


def network_model(
    suites: dict[str, SessionSuite],
    hs_rows: list[dict],
    elementary: list[dict],
    sizes: dict[str, WireSizes],
) -> dict:
    hs_row_by = {r["suite"]: r for r in hs_rows}
    cpu = {r["suite"]: float(r["median_us"]) for r in hs_rows}
    handshakes, rows = [], []
    for sid in MAIN_SUITES:
        w = sizes[sid]
        chain_v_us, chain_src = _chain_verify_us_for(sid, suites[sid], hs_row_by, elementary)
        for scen in ("I", "II"):
            hb = handshake_bytes(w, scen)
            tcp = tcp_profile(hb)
            extra_cpu = 0.0 if scen == "I" else chain_v_us
            handshakes.append({
                "suite": sid,
                "label": w.label,
                "scenario": scen,
                **hb,
                **tcp,
                "client_share_B": w.client_share_B,
                "server_share_B": w.server_share_B,
                "signature_B": w.signature_B,
                "spki_B": w.spki_B,
                "cert_chain_der_B": w.cert_chain_der_B if scen == "II" else None,
                "cpu_handshake_us": cpu[sid],
                "cpu_chain_verify_us": extra_cpu,
                "cpu_chain_verify_source": "none" if scen == "I" else chain_src,
                **{f"P_loss_{int(p * 100)}pct": p_loss(tcp["segments_total"], p) for p in LOSS_RATES},
                "source": "model",
            })
    hs_by = {(h["suite"], h["scenario"]): h for h in handshakes}

    for link in LINKS:
        bw, rtt = link["bw_bps"], link["rtt_s"]
        for scen in ("I", "II"):
            for p in LOSS_RATES:
                for size in DATA_SIZES:
                    t_data_no_loss = transfer_time_s(size, bw, rtt)
                    t_data_with_loss = transfer_time_with_loss_s(size, bw, rtt, p)
                    ttlb_hs_only = {}
                    ttlb_full_loss = {}
                    for sid in MAIN_SUITES:
                        h = hs_by[(sid, scen)]
                        wire = h["total_B"] + h["segments_total"] * TCPIP_HDR
                        t_hs = (
                            (2 + h["extra_rtt"]) * rtt
                            + wire * 8 / bw
                            + (h["cpu_handshake_us"] + h["cpu_chain_verify_us"]) / 1e6
                            + p_loss(h["segments_total"], p) * max(RTO_MIN_S, 2 * rtt)
                        )
                        ttlb_hs_only[sid] = (t_hs, t_hs + t_data_no_loss)
                        ttlb_full_loss[sid] = (t_hs, t_hs + t_data_with_loss)

                    gp_a1 = size * 8 / ttlb_hs_only["A1"][1] / 1e6
                    gp_a2 = size * 8 / ttlb_hs_only["A2"][1] / 1e6
                    gp_loss_a2 = size * 8 / ttlb_full_loss["A2"][1] / 1e6

                    for sid in MAIN_SUITES:
                        t_hs, total_hs_only = ttlb_hs_only[sid]
                        _, total_full_loss = ttlb_full_loss[sid]
                        gp = size * 8 / total_hs_only / 1e6
                        gp_full_loss = size * 8 / total_full_loss / 1e6
                        rows.append({
                            "link": link["name"],
                            "bandwidth_Mbps": bw / 1e6,
                            "rtt_ms": rtt * 1e3,
                            "scenario": scen,
                            "loss_pct": p * 100,
                            "loss_scope": "handshake_only",
                            "data_B": size,
                            "suite": sid,
                            "handshake_B": hs_by[(sid, scen)]["total_B"],
                            "segments": hs_by[(sid, scen)]["segments_total"],
                            "t_handshake_ms": t_hs * 1e3,
                            "t_data_ms": t_data_no_loss * 1e3,
                            "ttlb_ms": total_hs_only * 1e3,
                            "goodput_Mbps": gp,
                            "overhead_vs_A1_pct": 100.0 * (total_hs_only - ttlb_hs_only["A1"][1]) / ttlb_hs_only["A1"][1],
                            "overhead_vs_A2_pct": 100.0 * (total_hs_only - ttlb_hs_only["A2"][1]) / ttlb_hs_only["A2"][1],
                            "goodput_drop_vs_A1_pct": 100.0 * (1.0 - gp / gp_a1),
                            "goodput_drop_vs_A2_pct": 100.0 * (1.0 - gp / gp_a2),
                            "t_data_with_loss_ms": t_data_with_loss * 1e3,
                            "ttlb_with_data_loss_ms": total_full_loss * 1e3,
                            "goodput_with_data_loss_Mbps": gp_full_loss,
                            "goodput_drop_with_data_loss_vs_A2_pct": 100.0 * (1.0 - gp_full_loss / gp_loss_a2),
                            "source": "model",
                        })
    for h in handshakes:
        log.info(
            "  %-3s scen. %-2s handshake %7.0f B  segm. %2d  initcwnd %s (+%d RTT) [%s]",
            h["suite"], h["scenario"], h["total_B"], h["segments_total"],
            "PRZEKROCZONE" if h["exceeds_initcwnd"] else "ok", h["extra_rtt"], h["x509_mode"],
        )
    return {
        "assumptions": TLS_ASSUMPTIONS,
        "x509_mode": "real_der_x509v3",
        "links": list(LINKS),
        "loss_rates": list(LOSS_RATES),
        "data_sizes_B": list(DATA_SIZES),
        "wire_sizes": {k: v.__dict__ for k, v in sizes.items()},
        "handshakes": handshakes,
        "rows": rows,
        "source": "model",
    }


# Metryka 4: budzet entropii EQRNG v2 Odra 5, podzial per wezel oraz bilans czasowy (AUD-14, AUD-31, AUD-32)

ROTATION_PERIODS = (("64 MiB", 64 * MiB), ("256 MiB", 256 * MiB), ("1 GiB", GiB))
AES_GCM_KEY_LIMIT_RECORDS = 2 ** 24.5
REQUIRED_10G_1GIB_PFS_BPS = (96 * 8) / ((GiB * 8) / 10e9)  # 894.0696716308594 bit/s


def entropy_budget(pools: dict[str, dict], draws: dict) -> dict:
    """Budzet pul 3Q/4Q/5Q: rozdzial klient/serwer, sesje PQC vs pelne TLS, KLR oraz czasy z headline.json."""
    rows = []
    for level, kem, dsa in (("L3 (D1)", "ML-KEM-768", "ML-DSA-65"), ("L5 (D2)", "ML-KEM-1024", "ML-DSA-87")):
        kg = int(draws[f"{kem}.KeyGen"]["bytes"])     # klient: 64 B
        enc = int(draws[f"{kem}.Encaps"]["bytes"])    # serwer: 32 B
        sig = int(draws[f"{dsa}.Sign"]["bytes"])      # serwer: 32 B
        hello_rand = 32

        client_pqc_B = kg
        server_pqc_B = enc + sig
        session_pqc_B = client_pqc_B + server_pqc_B   # 128 B (same prymitywy PQC)

        client_tls_B = kg + hello_rand                # 96 B (KeyGen + ClientHello.random)
        server_tls_B = enc + sig + hello_rand         # 96 B (Encaps + Sign + ServerHello.random)
        session_tls_B = client_tls_B + server_tls_B   # 192 B (pelny handshake bez os.urandom)

        pfs_client_B = kg                             # 64 B
        pfs_server_B = enc                            # 32 B
        pfs_joint_B = pfs_client_B + pfs_server_B     # 96 B
        static_B = enc                                # 32 B

        for name, p in pools.items():
            size = int(p["acquisition_B"])
            n_sessions_pqc_128B = size // session_pqc_B
            n_sessions_tls_192B = size // session_tls_B
            n_sess_client = size // client_tls_B
            n_sess_server = size // server_tls_B
            n_pfs = size // pfs_joint_B
            n_pfs_client = size // pfs_client_B
            n_pfs_server = size // pfs_server_B
            n_static = size // static_B

            hl = p.get("headline", {})
            tm = hl.get("timing", {})
            mc = hl.get("min_entropy_sp800_90b_mcv", {})

            row = {
                "pool": name,
                "campaign": p.get("campaign"),
                "level": level,
                "kem": kem,
                "dsa": dsa,
                "acquisition_B": size,
                "n_streams": p["n_streams"],
                "discarded_bits": p.get("discarded_bits"),
                "hmin_mcv_min_bit": mc.get("min_hmin_per_bit"),
                "hmin_mcv_min_512b_block": mc.get("min_hmin_per_512b_block"),
                "sp800_90b_320b_ok": mc.get("all_streams_512_hmin_ge_320"),
                "wall_clock_s": tm.get("wall_clock_s"),
                "server_execution_total_s": tm.get("server_execution_total_s"),
                "pool_bits_per_s_wall": tm.get("pool_bits_per_s_wall"),
                "pool_bytes_per_s_wall": tm.get("pool_bytes_per_s_wall"),
                "pool_bits_per_s_server": tm.get("pool_bits_per_s_server"),
                "pool_bytes_per_s_server": tm.get("pool_bytes_per_s_server"),
                "required_bits_per_s_10g_1gib_pfs": tm.get("required_bits_per_s_10g_1gib_pfs", REQUIRED_10G_1GIB_PFS_BPS),
                "meets_10g_1gib_pfs_wall": tm.get("meets_10g_1gib_pfs_wall"),
                "meets_10g_1gib_pfs_server": tm.get("meets_10g_1gib_pfs_server"),
                "max_sustained_link_Gbps_wall": tm.get("max_sustained_link_Gbps_wall"),
                "max_sustained_link_Gbps_server": tm.get("max_sustained_link_Gbps_server"),
                "client_pqc_B": client_pqc_B,
                "server_pqc_B": server_pqc_B,
                "session_pqc_B": session_pqc_B,
                "client_full_tls_B": client_tls_B,
                "server_full_tls_B": server_tls_B,
                "session_full_tls_B": session_tls_B,
                "session_B": session_pqc_B,
                "pfs_rotation_client_B": pfs_client_B,
                "pfs_rotation_server_B": pfs_server_B,
                "pfs_rotation_B": pfs_joint_B,
                "static_rotation_B": static_B,
                "keyupdate_rotation_B": 0,
                "sessions_pqc_joint": n_sessions_pqc_128B,
                "sessions_full_tls_joint": n_sessions_tls_192B,
                "sessions_full_tls_single_node_client": n_sess_client,
                "sessions_full_tls_single_node_server": n_sess_server,
                # Alias zachowany dla kompatybilnosci wstecznej schematu/testow:
                # sessions_full == sesje PQC (128 B), natomiast pelne sesje TLS z Hello.random (192 B) to sessions_full_tls_joint.
                "sessions_full": n_sessions_pqc_128B,
                "rotations_pfs": n_pfs,
                "rotations_pfs_client_node": n_pfs_client,
                "rotations_pfs_server_node": n_pfs_server,
                "rotations_static": n_static,
                "otp_volume_B": size,
                "otp_klr": 1.0,
                "source": "derived",
            }
            for label, period in ROTATION_PERIODS:
                row[f"volume_pfs_{label}_B"] = n_pfs * period
                row[f"volume_static_{label}_B"] = n_static * period
                row[f"klr_pfs_{label}"] = (n_pfs * period) / (n_pfs * pfs_joint_B)
                row[f"klr_static_{label}"] = (n_static * period) / (n_static * static_B)
            rows.append(row)
            log.info(
                "  %s %-7s %7d B: sesji PQC=%4d (pelne TLS=%4d) | rot. PFS=%4d (klient=%4d, serwer=%4d) | "
                "PFS@1GiB %.2f TiB vs OTP %.2f KiB | rata wall=%.1f b/s (wymagane %.2f b/s)",
                name, level, size, n_sessions_pqc_128B, n_sessions_tls_192B, n_pfs, n_pfs_client, n_pfs_server,
                row["volume_pfs_1 GiB_B"] / (1024 ** 4), size / 1024,
                row["pool_bits_per_s_wall"] or 0.0, row["required_bits_per_s_10g_1gib_pfs"],
            )
    return {
        "rows": rows,
        "rotation_periods": [lbl for lbl, _ in ROTATION_PERIODS],
        "required_10g_1gib_pfs_bits_per_s": REQUIRED_10G_1GIB_PFS_BPS,
        "required_10g_1gib_pfs_client_bits_per_s": REQUIRED_10G_1GIB_PFS_BPS * (64.0 / 96.0),
        "required_10g_1gib_pfs_server_bits_per_s": REQUIRED_10G_1GIB_PFS_BPS * (32.0 / 96.0),
        "aes_gcm_key_limit": {
            "records": AES_GCM_KEY_LIMIT_RECORDS,
            "bytes_16KiB_records": AES_GCM_KEY_LIMIT_RECORDS * 16 * KiB,
            "note": (
                "RFC 8446 5.5: maks. 2^24.5 rekordow pelnej dlugosci (16 KiB) na klucz AES-GCM (~362 GiB); "
                "rotacja <= 1 GiB lezy ponad 300-krotnie ponizej limitu bezpieczenstwa AEAD."
            ),
        },
        "source": "derived",
    }
