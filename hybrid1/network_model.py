"""Modul 4: Goodput, TTLB, fragmentacja MTU/TCP oraz budzet entropii Odra 5 (Key Leverage Ratio).

Rozmiary udzialow KEM, podpisow i kluczy publicznych (SPKI DER) sa mierzone na obiektach z Modulu 2.
Stale struktury TLS 1.3 / X.509 sa jawnie opisane w TLS_ASSUMPTIONS i eksportowane do results.json.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass

import numpy as np

from .crypto_schemes import MAIN_SUITES, SessionSuite, tls13_handshake

log = logging.getLogger("hybrid1.network")

KB, MB, GB = 1024, 1024 ** 2, 1024 ** 3

MTU = 1500
MSS = 1460
TCPIP_HDR = MTU - MSS
INITCWND_SEG = 10
INITCWND_B = INITCWND_SEG * MSS
RTO_MIN_S = 0.200
CHAIN_SIGNATURES = 2
LOSS_RATES = (0.0, 0.01, 0.03, 0.05, 0.10)
DATA_SIZES = (250, KB, 10 * KB, 50 * KB, 200 * KB, MB, 10 * MB, 100 * MB)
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
    "finished_body_B": 32,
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
    "notes": [
        "Scenariusz I: ClientHello/ServerHello z udzialami KEM, EncryptedExtensions, odwolanie do "
        "zbuforowanego certyfikatu (RFC 7924, 40 B), CertificateVerify (1 podpis), Finished x2.",
        "Scenariusz II: prywatne PKI komunikacji krytycznej (bez WebPKI Certificate Transparency, brak "
        "SCT): komunikat Certificate z lancuchem leaf + intermediate, czyli 2 klucze publiczne SPKI i "
        "2 podpisy X.509, plus CertificateVerify - lacznie 3 podpisy. Dla ML-DSA-65 daje to ok. 14-19 KB, "
        "zgodnie z zakresem z literatury.",
        "Wszystkie podpisy w lancuchu (X.509) wykonane algorytmem podpisu danego wariantu; klient "
        "weryfikuje 2 podpisy X.509 ponad zmierzony handshake (kotwica zaufania zainstalowana lokalnie).",
        "Pole bazowe TBS (DN, waznosc, rozszerzenia) kalibrowane na typowym certyfikacie X.509 v3.",
        "Liczba segmentow TCP: suma osobnych lotow (ClientHello, lot serwera, Finished klienta) - "
        "loty nie moga dzielic segmentu.",
        "Czas nadawania: dokladna liczba bajtow na lacze (ostatni segment nie jest dopelniany do MTU).",
        "Strata segmentu w handshake: oczekiwana kara P_loss * RTO_min (brak duplikatow ACK przy "
        "krotkich lotach); w fazie danych straty pominieto (identyczne dla wszystkich wariantow).",
        "Faza danych: zadanie + odpowiedz (1 RTT), TCP slow start od initcwnd do BDP, "
        "rekordy TLS 16 KB (+22 B), naglowki TCP/IP 40 B na segment.",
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


def measure_wire_sizes(suites: dict[str, SessionSuite], samples: int = 64) -> dict[str, WireSizes]:
    """Rozmiary mierzone na zywych obiektach: udzialy KEM z handshake, sredni podpis (DER ECDSA ma zmienna dlugosc)."""
    out = {}
    for sid in MAIN_SUITES:
        s = suites[sid]
        sig_lens, cs, ss = [], 0, 0
        with s.rng():
            if s.server_pk is None:
                s.provision_server_certificate()
            for _ in range(samples):
                if s.rng_source is not None and s.rng_source.bytes_remaining < 128:
                    s.rng_source.reset(0, reason="pomiar rozmiarow (model sieci)")
                r = tls13_handshake(s)
                cs, ss = r.client_share_len, r.server_share_len
                sig_lens.append(r.signature_len)
        out[sid] = WireSizes(sid, s.label, cs, ss, float(np.mean(sig_lens)), s.signer.spki_len(s.server_pk))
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
    else:
        leaf = a["x509_leaf_tbs_base_B"] + w.spki_B + a["x509_sigalg_and_der_framing_B"] + w.signature_B
        inter = a["x509_intermediate_tbs_base_B"] + w.spki_B + a["x509_sigalg_and_der_framing_B"] + w.signature_B
        cert = hs + a["certificate_msg_framing_B"] + 2 * a["certificate_entry_framing_B"] + leaf + inter
    enc_plain = a["encrypted_extensions_B"] + cert + cv + fin
    server = sh + a["change_cipher_spec_B"] + enc_plain + _records_overhead(enc_plain)
    client2 = a["change_cipher_spec_B"] + fin + _records_overhead(fin)
    total = ch + server + client2
    return {"client_hello_B": ch, "server_flight_B": server, "client_finished_B": client2,
            "total_B": total, "signatures_in_handshake": 1 if scenario == "I" else 1 + CHAIN_SIGNATURES,
            "public_keys_in_handshake": 0 if scenario == "I" else 2}


def tcp_profile(hb: dict) -> dict:
    n_total = (math.ceil(hb["client_hello_B"] / MSS) + math.ceil(hb["server_flight_B"] / MSS)
               + math.ceil(hb["client_finished_B"] / MSS))
    n_server = math.ceil(hb["server_flight_B"] / MSS)
    rounds, sent, cwnd = 0, 0, INITCWND_SEG
    while sent < n_server:
        sent += cwnd
        cwnd *= 2
        rounds += 1
    return {"segments_total": n_total, "segments_server_flight": n_server,
            "exceeds_initcwnd": hb["server_flight_B"] > INITCWND_B, "extra_rtt": rounds - 1}


def p_loss(n_segments: int, p: float) -> float:
    return 1.0 - (1.0 - p) ** n_segments


def data_wire_bytes(size: int) -> float:
    records = max(1, math.ceil(size / TLS_ASSUMPTIONS["max_record_plaintext_B"]))
    payload = size + records * 22
    return payload + math.ceil(payload / MSS) * TCPIP_HDR


def transfer_time_s(size: int, bw: float, rtt: float) -> float:
    """Zadanie + odpowiedz (1 RTT) oraz slow start TCP od initcwnd do zapelnienia BDP."""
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


def _verify_us_for(suite: SessionSuite, elementary: list[dict]) -> float:
    name = suite.signer.name
    for r in elementary:
        if r["operation"] == "Verify" and r["scheme"].startswith(name) and r["backend"] == suite.signer.backend:
            return r["median_us"]
    raise KeyError(f"brak pomiaru Verify dla {name}")


def network_model(suites: dict[str, SessionSuite], hs_rows: list[dict], elementary: list[dict],
                  sizes: dict[str, WireSizes]) -> dict:
    cpu = {r["suite"]: r["median_us"] for r in hs_rows}
    handshakes, rows = [], []
    for sid in MAIN_SUITES:
        w = sizes[sid]
        verify_us = _verify_us_for(suites[sid], elementary)
        for scen in ("I", "II"):
            hb = handshake_bytes(w, scen)
            tcp = tcp_profile(hb)
            extra_cpu = 0.0 if scen == "I" else CHAIN_SIGNATURES * verify_us
            handshakes.append({"suite": sid, "label": w.label, "scenario": scen, **hb, **tcp,
                               "client_share_B": w.client_share_B, "server_share_B": w.server_share_B,
                               "signature_B": w.signature_B, "spki_B": w.spki_B,
                               "cpu_handshake_us": cpu[sid], "cpu_chain_verify_us": extra_cpu,
                               **{f"P_loss_{int(p * 100)}pct": p_loss(tcp["segments_total"], p) for p in LOSS_RATES}})
    hs_by = {(h["suite"], h["scenario"]): h for h in handshakes}

    for link in LINKS:
        bw, rtt = link["bw_bps"], link["rtt_s"]
        for scen in ("I", "II"):
            for p in LOSS_RATES:
                for size in DATA_SIZES:
                    t_data = transfer_time_s(size, bw, rtt)
                    ttlb = {}
                    for sid in MAIN_SUITES:
                        h = hs_by[(sid, scen)]
                        wire = h["total_B"] + h["segments_total"] * TCPIP_HDR
                        t_hs = (2 + h["extra_rtt"]) * rtt + wire * 8 / bw \
                            + (h["cpu_handshake_us"] + h["cpu_chain_verify_us"]) / 1e6 \
                            + p_loss(h["segments_total"], p) * max(RTO_MIN_S, 2 * rtt)
                        ttlb[sid] = (t_hs, t_hs + t_data)
                    for sid in MAIN_SUITES:
                        t_hs, total = ttlb[sid]
                        rows.append({
                            "link": link["name"], "bandwidth_Mbps": bw / 1e6, "rtt_ms": rtt * 1e3,
                            "scenario": scen, "loss_pct": p * 100, "data_B": size, "suite": sid,
                            "handshake_B": hs_by[(sid, scen)]["total_B"],
                            "segments": hs_by[(sid, scen)]["segments_total"],
                            "t_handshake_ms": t_hs * 1e3, "t_data_ms": t_data * 1e3, "ttlb_ms": total * 1e3,
                            "goodput_Mbps": size * 8 / total / 1e6,
                            "overhead_vs_A1_pct": 100 * (total - ttlb["A1"][1]) / ttlb["A1"][1],
                            "overhead_vs_A2_pct": 100 * (total - ttlb["A2"][1]) / ttlb["A2"][1],
                        })
    for h in handshakes:
        log.info("  %-3s scen. %-2s handshake %7.0f B  segm. %2d  initcwnd %s (+%d RTT)",
                 h["suite"], h["scenario"], h["total_B"], h["segments_total"],
                 "PRZEKROCZONE" if h["exceeds_initcwnd"] else "ok", h["extra_rtt"])
    return {"assumptions": TLS_ASSUMPTIONS, "links": list(LINKS), "loss_rates": list(LOSS_RATES),
            "data_sizes_B": list(DATA_SIZES), "wire_sizes": {k: v.__dict__ for k, v in sizes.items()},
            "handshakes": handshakes, "rows": rows}


# Metryka 4: budzet entropii Odra 5 i Key Leverage Ratio

ROTATION_PERIODS = (("64 MB", 64 * MB), ("256 MB", 256 * MB), ("1 GB", GB))
AES_GCM_KEY_LIMIT_RECORDS = 2 ** 24.5


def entropy_budget(pools: dict[str, dict], draws: dict) -> dict:
    """pools: {nazwa: {acquisition_B, single_stream_B, n_streams, complete}}; draws: pobor z verify_eqrng_injection."""
    rows = []
    for level, kem, dsa in (("L3 (D1)", "ML-KEM-768", "ML-DSA-65"), ("L5 (D2)", "ML-KEM-1024", "ML-DSA-87")):
        kg = draws[f"{kem}.KeyGen"]["bytes"]
        enc = draws[f"{kem}.Encaps"]["bytes"]
        sig = draws[f"{dsa}.Sign"]["bytes"]
        for name, p in pools.items():
            size = p["acquisition_B"]
            session, pfs, static = kg + enc + sig, kg + enc, enc
            n_sess, n_pfs, n_static = size // session, size // pfs, size // static
            row = {
                "pool": name, "level": level, "kem": kem, "dsa": dsa,
                "acquisition_B": size, "single_stream_B": p["single_stream_B"], "n_streams": p["n_streams"],
                "budget_complete": p["complete"],
                "session_B": session, "pfs_rotation_B": pfs, "static_rotation_B": static,
                "sessions_full": n_sess, "rotations_pfs": n_pfs, "rotations_static": n_static,
                "otp_volume_B": size, "otp_klr": 1.0,
            }
            for label, period in ROTATION_PERIODS:
                row[f"volume_pfs_{label}_B"] = n_pfs * period
                row[f"volume_static_{label}_B"] = n_static * period
                row[f"klr_pfs_{label}"] = n_pfs * period / (n_pfs * pfs)
                row[f"klr_static_{label}"] = n_static * period / (n_static * static)
            rows.append(row)
            log.info("  %s %-6s %7d B: sesji %5d | rotacji PFS %5d / static %5d | PFS@1GB %.2f TB vs OTP %.1f KB",
                     name, level, size, n_sess, n_pfs, n_static, row["volume_pfs_1 GB_B"] / 1e12, size / 1e3)
    return {
        "rows": rows,
        "rotation_periods": [lbl for lbl, _ in ROTATION_PERIODS],
        "aes_gcm_key_limit": {
            "records": AES_GCM_KEY_LIMIT_RECORDS,
            "bytes_16KB_records": AES_GCM_KEY_LIMIT_RECORDS * 16 * KB,
            "note": "RFC 8446 5.5: maks. 2^24.5 rekordow pelnej dlugosci na klucz AES-GCM; rotacja <= 1 GB "
                    "lezy wiele rzedow wielkosci ponizej limitu.",
        },
    }
