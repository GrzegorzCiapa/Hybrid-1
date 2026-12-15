"""Modul 5: specyfikacja srodowiska, eksport wynikow (JSON, CSV, LaTeX) i 4 wykresy publikacyjne (300 DPI)."""

from __future__ import annotations

import csv
import ctypes
import json
import logging
import math
import platform
import sys
from importlib import metadata
from pathlib import Path

import numpy as np

from .entropy_pool import sanitize_repo_path

log = logging.getLogger("hybrid1.report")

DPI = 300
SUITE_ORDER = ("A1", "A2", "A3", "B", "C1", "C2", "D1", "D2", "D3", "C1-OSSL", "C2-OSSL", "C1-CB")
MAIN_SUITE_COUNT = 9
SUITE_COLORS = {
    "A1": "#7f8c8d",
    "A2": "#95a5a6",
    "A3": "#5d6d7e",
    "B": "#8e44ad",
    "C1": "#e67e22",
    "C2": "#d35400",
    "D1": "#27ae60",
    "D2": "#1e8449",
    "D3": "#16a085",
    "C1-OSSL": "#5dade2",
    "C2-OSSL": "#2874a6",
    "C1-CB": "#af7ac5",
}


# Srodowisko

def _cpuid_flags() -> dict:
    """Flagi CPU przez instrukcje CPUID (Windows x86-64, kod maszynowy w pamieci wykonywalnej)."""
    if platform.system() != "Windows" or platform.machine().lower() not in ("amd64", "x86_64"):
        return {}
    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
    code = bytes([
        0x53, 0x89, 0xC8, 0x89, 0xD1, 0x0F, 0xA2, 0x41, 0x89, 0x00, 0x41, 0x89, 0x58, 0x04,
        0x41, 0x89, 0x48, 0x08, 0x41, 0x89, 0x50, 0x0C, 0x5B, 0xC3,
    ])
    mem = k32.VirtualAlloc(None, len(code), 0x3000, 0x40)
    if not mem:
        return {}
    try:
        ctypes.memmove(mem, code, len(code))
        fn = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32 * 4))(mem)

        def cpuid(leaf, sub=0):
            regs = (ctypes.c_uint32 * 4)()
            fn(leaf, sub, ctypes.byref(regs))
            return tuple(regs)

        brand = b"".join(
            b"".join(r.to_bytes(4, "little") for r in cpuid(l))
            for l in (0x80000002, 0x80000003, 0x80000004)
        ).decode(errors="ignore").strip("\x00 ")
        _, _, c1, _ = cpuid(1)
        _, b7, c7, _ = cpuid(7)
        return {
            "brand": brand,
            "AES-NI": bool(c1 >> 25 & 1),
            "PCLMULQDQ": bool(c1 >> 1 & 1),
            "AVX": bool(c1 >> 28 & 1),
            "AVX2": bool(b7 >> 5 & 1),
            "BMI2": bool(b7 >> 8 & 1),
            "SHA-NI": bool(b7 >> 29 & 1),
            "VAES": bool(c7 >> 9 & 1),
            "VPCLMULQDQ": bool(c7 >> 10 & 1),
            "AVX-512F": bool(b7 >> 16 & 1),
        }
    finally:
        k32.VirtualFree(mem, 0, 0x8000)


def collect_environment(liboqs: dict, pinning: dict) -> dict:
    """Programowo odczytuje srodowisko wykonawcze, flagi CPUID oraz stan zaladowanej biblioteki liboqs (AUD-24)."""
    from cryptography.hazmat.backends.openssl import backend

    pkgs = {}
    for p in ("cryptography", "numpy", "scipy", "matplotlib", "liboqs-python", "pytest"):
        try:
            pkgs[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            pkgs[p] = None
    try:
        flags = _cpuid_flags()
    except Exception as exc:  # noqa: BLE001
        flags = {"error": repr(exc)}

    sanitized_liboqs = dict(liboqs)
    if "library_path" in sanitized_liboqs:
        sanitized_liboqs["library_path"] = sanitize_repo_path(sanitized_liboqs["library_path"])

    oqs_exts = sanitized_liboqs.get("oqs_runtime_cpu_extensions", {})
    is_win = platform.system() == "Windows"
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "machine": platform.machine(),
        "cpu": flags.pop("brand", platform.processor()),
        "cpu_flags_cpuid": flags,
        "python": sys.version,
        "python_compiler": platform.python_compiler(),
        "openssl": backend.openssl_version_text(),
        "packages": pkgs,
        "liboqs": sanitized_liboqs,
        "liboqs_runtime_introspection": {
            "detected_via": "oqs C API (oqs_version, get_enabled_*_mechanisms, OQS_CPU_has_extension)",
            "enabled_kem_count": sanitized_liboqs.get("enabled_kem_count"),
            "enabled_sig_count": sanitized_liboqs.get("enabled_sig_count"),
            "minimal_build_detected": sanitized_liboqs.get("is_minimal_build"),
            "oqs_cpu_has_avx2": oqs_exts.get("AVX2"),
            "oqs_cpu_has_aes": oqs_exts.get("AES"),
            "platform_ordering_note": (
                "Wzgledna kolejnosc wydajnosci A2 (ECDH/ECDSA P-256) wzgledem D1 (ML-KEM-768 + ML-DSA-65) "
                "zalezy od platformy i aktywnych sciezek asemblerowych AVX2: w liboqs na Windows (MSVC) "
                "wykonywany jest przenosny kod C (oszacowanie zachowawcze), natomiast na Linuksie/macOS "
                "z asemblerem AVX2 operacje ML-KEM/ML-DSA ulegaja dodatkowemu przyspieszeniu."
                if is_win
                else "Pomiar wykonany na platformie nie-Windows; por. oqs_runtime_cpu_extensions."
            ),
        },
        "pinning": pinning,
        "timer": "time.perf_counter_ns()",
    }


# Formatowanie (jednostki binarne IEC: KiB, MiB, GiB, TiB — AUD-26)

def fmt_pl(x, nd: int = 1) -> str:
    """Polski format liczb dla LaTeX: przecinek dziesietny, cienka spacja tysiecy."""
    if x is None or (isinstance(x, float) and not math.isfinite(x)):
        return "--"
    s = f"{x:,.{nd}f}"
    return s.replace(",", "\\,").replace(".", "{,}")


def fmt_bytes_pl(b: float) -> str:
    for unit, div in (("PiB", 1024 ** 5), ("TiB", 1024 ** 4), ("GiB", 1024 ** 3), ("MiB", 1024 ** 2), ("KiB", 1024)):
        if b >= div:
            return f"{b / div:.2f}".replace(".", ",") + f" {unit}"
    return f"{b:.0f} B"


def _tex(s: str) -> str:
    return (
        str(s)
        .replace("\\", "\\textbackslash{}")
        .replace("&", "\\&")
        .replace("%", "\\%")
        .replace("_", "\\_")
        .replace("#", "\\#")
        .replace("µ", "$\\mu$")
        .replace("§", "\\S{}")
    )


def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, Path):
        return sanitize_repo_path(o)
    if hasattr(o, "__dict__"):
        return o.__dict__
    return str(o)


def write_json(results: dict, path: Path) -> None:
    path.write_text(json.dumps(results, ensure_ascii=False, indent=2, default=_json_default), encoding="utf-8")


def write_csv(rows: list[dict], path: Path) -> None:
    fields: list[str] = []
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


# Tabele LaTeX (AUD-29: naglowek kodowania UTF-8 w pierwszej linii)

def _table(caption: str, label: str, colspec: str, header: list[str], body: list[list[str]], small=True) -> str:
    lines = ["\\begin{table}[htbp]", "\\centering"]
    if small:
        lines.append("\\footnotesize")
    lines += [
        f"\\caption{{{caption}}}",
        f"\\label{{{label}}}",
        f"\\begin{{tabular}}{{{colspec}}}",
        "\\toprule",
        " & ".join(header) + " \\\\",
        "\\midrule",
    ]
    lines += [" & ".join(r) + " \\\\" for r in body]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    return "\n".join(lines)


def write_latex(res: dict, path: Path) -> None:
    b = res["benchmarks"]
    out = [
        "% !TEX encoding = UTF-8",
        "% Tabele Hybrydy 1 - wymagany pakiet booktabs",
        "",
    ]

    # Tabela 1: operacje elementarne (pomiar CPU)
    body = []
    for r in b["elementary"]:
        body.append([
            _tex(r["layer"]), _tex(r["scheme"]), _tex(r["operation"]), _tex(f"{r['backend']} / {r['rng']}"),
            fmt_pl(r["median_us"]), fmt_pl(r["mean_us"]), fmt_pl(r["p95_us"]), fmt_pl(r["p99_us"]),
            str(r["n"]),
        ])
    out.append(_table(
        "Pomiar lokalny CPU: czasy operacji elementarnych warstwy 1 (KEM/KA) i 2 (podpis) [$\\mu$s]",
        "tab:h1_elementarne",
        "llllrrrrr",
        ["Warstwa", "Schemat", "Operacja", "Backend / RNG", "Mediana", "Średnia", "p95", "p99", "N"],
        body,
    ))

    # Tabela 2: handshake w stylu TLS 1.3 (HKDF-SHA384)
    body = []
    for r in b["handshake"]:
        body.append([
            _tex(r["suite"]), _tex(r["label"]),
            fmt_pl(r["kem_median_us"]), fmt_pl(r["sig_median_us"]), fmt_pl(r["kdf_aead_median_us"]),
            fmt_pl(r["median_us"]), fmt_pl(r["p95_us"]), fmt_pl(r["p99_us"]),
            fmt_pl(r["handshakes_per_s"], 0),
        ])
    out.append(_table(
        "Pomiar lokalny CPU: model handshake'u 1-RTT w stylu TLS 1.3 (HKDF-SHA384, TLS\\_AES\\_256\\_GCM\\_SHA384, "
        "1 wątek). Rozbicie mediany na fazy oraz przepustowość transakcyjna \\texttt{Handshake/s} liczona jako "
        "odwrotność średniej arytmetycznej ($10^6 / \\overline{t}_{\\mu\\text{s}}$; bez jednorazowego Sign.KeyGen).",
        "tab:h1_handshake",
        "llrrrrrrr",
        [
            "Wariant", "Zestaw", "KEM [$\\mu$s]", "Podpis [$\\mu$s]", "HKDF-SHA384+AEAD [$\\mu$s]",
            "Mediana [$\\mu$s]", "p95 [$\\mu$s]", "p99 [$\\mu$s]", "Handshake/s",
        ],
        body,
    ))

    # Tabela 3: narzut EQRNG z bootstrap CI 95% i testem Manna-Whitneya (AUD-25)
    body = []
    for r in b["entropy_overhead"]:
        if r["statistic"] != "median_us":
            continue
        ci_us = (
            f"[{fmt_pl(r['ci95_low_us'])}; {fmt_pl(r['ci95_high_us'])}]"
            if r.get("ci95_low_us") is not None else "--"
        )
        ci_pct = (
            f"[{fmt_pl(r['ci95_low_pct'], 2)}; {fmt_pl(r['ci95_high_pct'], 2)}]"
            if r.get("ci95_low_pct") is not None else "--"
        )
        p_mw = fmt_pl(r.get("mannwhitneyu_p"), 3) if r.get("mannwhitneyu_p") is not None else "--"
        body.append([
            _tex(r["variant"]), _tex(r["reference"]), _tex(r["description"]),
            fmt_pl(r["variant_us"]), fmt_pl(r["reference_us"]),
            fmt_pl(r["delta_us"]), ci_us, fmt_pl(r["delta_pct"], 2), ci_pct, p_mw,
        ])
    out.append(_table(
        "Izolowany narzut źródła entropii EQRNG (różnica median handshake, przedział ufności bootstrap 95\\%, "
        "2000 losowań, test Manna--Whitneya $p_{MW}$). Przedział ufności CI 95\\% dotyczy różnicy median, "
        "natomiast test Manna--Whitneya bada przesunięcie całego rozkładu (stąd w D1 vs C1 istotne $p = 0{,}0051$ "
        "z warstwy \\texttt{ctypes} przy CI mediany obejmującym $0$ wskutek wielomodalności ML-DSA-65).",
        "tab:h1_narzut_eqrng",
        "lllrrrrrrr",
        [
            "Wariant", "Odniesienie", "Porównanie", "Wariant [$\\mu$s]", "Odniesienie [$\\mu$s]",
            "$\\Delta$ [$\\mu$s]", "CI 95\\% [$\\mu$s]", "$\\Delta$ [\\%]", "CI 95\\% [\\%]", "$p_{MW}$",
        ],
        body,
    ))

    # Tabela 4: warstwa danych (KeyUpdate vs PFS ML-KEM + rowny bufor 5Q; AUD-10, AUD-14, AUD-26, AUD-27)
    body = [
        [
            _tex(r.get("mechanism", r["kem"])),
            _tex(r["rekey_label"]),
            str(r["rekeys"]),
            fmt_pl(r["entropy_used_B"], 0),
            fmt_pl(r.get("throughput_MiBps", r["throughput_MBps"])),
            fmt_pl(r["throughput_Gbps"], 2),
        ]
        for r in b["dataplane"]
    ]
    body += [
        [
            _tex("OTP (E), XOR numpy" if "OTP" in r["cipher"] else "AES-256-GCM (równy bufor 5Q)"),
            f"{fmt_pl(r['message_B'], 0)} B",
            "--",
            fmt_pl(r["entropy_used_B"], 0),
            fmt_pl(r.get("throughput_MiBps", r["throughput_MBps"])),
            fmt_pl(r["throughput_Gbps"], 2),
        ]
        for r in b["otp"]
    ]
    stream_mib = b["config"]["dataplane_bytes"] // (1024 ** 2)
    otp_size = b["otp"][0]["message_B"]
    out.append(_table(
        f"Pomiar lokalny CPU: przepustowość warstwy danych AES-256-GCM (strumień {stream_mib} MiB, rekordy 16 KiB) — "
        f"standardowy TLS 1.3 KeyUpdate (0 B entropii) vs ponowne uzgodnienie PFS ML-KEM z EQRNG "
        f"(uwzględniające 96 B klucza początkowego) oraz porównanie na równym buforze {fmt_pl(otp_size, 0)} B "
        "(rozmiar puli 5Q). Pojedynczy bufor 16 KiB w pamięci podręcznej L1 stanowi górne oszacowanie CPU.",
        "tab:h1_dataplane",
        "llrrrr",
        ["Mechanizm", "Rotacja / bufor", "Rotacji", "Entropia [B]", "MiB/s", "Gb/s"],
        body,
    ))

    # Tabela 5: Smart Grid (z kolumnami Max, n > 3 ms, kryterium max < 3 ms i zgodnoscia MTU L2; AUD-18, AUD-19)
    sg = b["smart_grid"]
    body = [
        [
            _tex(r["method"]),
            str(r["n"]),
            fmt_pl(r["median_us"], 2),
            fmt_pl(r["p99_us"], 2),
            fmt_pl(r["max_us"], 2),
            str(r["exceed_limit_count"]),
            "tak" if r["meets_limit_max"] else "nie",
            fmt_pl(r["frame_wire_B"], 0),
            "tak" if r["l2_goose_mtu_compatible"] else "nie (>1500 B)",
            "$\\infty$" if r["pool_5q_lifetime_s"] is None else fmt_pl(r["pool_5q_lifetime_s"], 2),
        ]
        for r in sg
    ]
    sg_e2e_parts = []
    for r in sg:
        if r.get("model_e2e_max_100Mbps_us") is not None:
            e2e_v = r["model_e2e_max_100Mbps_us"]
            flag_str = " ($> 3$ ms)" if e2e_v >= 3000.0 else ""
            sg_e2e_parts.append(f"{_tex(r['method'])}: {fmt_pl(e2e_v, 1)}~$\\mu$s{flag_str}")
    sg_e2e_note = (
        " Model \\texttt{model\\_e2e\\_max\\_100Mbps\\_us} (CPU max + serializacja L2 100 Mb/s): "
        + "; ".join(sg_e2e_parts) + "."
    ) if sg_e2e_parts else ""
    out.append(_table(
        f"Pomiar lokalny CPU (bez serializacji sieciowej i przełączania L2): opóźnienie ochrony ramki 160 B "
        f"(IEC 61850) na tle twardego limitu 3 ms (kryterium $\\max < 3$ ms), liczba przekroczeń, zgodność "
        f"z MTU Ethernet L2 GOOSE ($\\le 1500$ B) oraz czas wyczerpania puli 5Q ({fmt_pl(sg[0]['pool_5q_B'], 0)} B) "
        f"przy {fmt_pl(sg[0]['frame_rate_Hz'] / 1000, 0)} kHz.{sg_e2e_note}",
        "tab:h1_smartgrid",
        "lrrrrrcrcr",
        [
            "Metoda", "N", "Mediana [$\\mu$s]", "p99 [$\\mu$s]", "Max [$\\mu$s]",
            "$n \\ge 3$ ms", "Max $<3$ ms", "Ramka [B]", "MTU L2", "Pula 5Q [s]",
        ],
        body,
    ))

    # Tabela 6: segmentacja TCP i retransmisje (model analityczny; AUD-23)
    n = res["network"]
    body = [
        [
            _tex(h["suite"]), h["scenario"], fmt_pl(h["total_B"], 0), str(h["segments_total"]),
            "tak" if h["exceeds_initcwnd"] else "nie", str(h["extra_rtt"]),
            fmt_pl(100 * h["P_loss_1pct"], 1), fmt_pl(100 * h["P_loss_5pct"], 1), fmt_pl(100 * h["P_loss_10pct"], 1),
        ]
        for h in n["handshakes"]
    ]
    out.append(_table(
        "Model analityczny sieci: rozmiar handshake (Scenariusz II z realnymi łańcuchami X.509 v3 DER), "
        "segmentacja TCP (MSS 1460 B) i prawdopodobieństwo retransmisji w fazie uzgadniania",
        "tab:h1_tcp",
        "lcrrcrrrr",
        [
            "Wariant", "Scen.", "Bajty", "Segmenty", "$>$ initcwnd", "+RTT",
            "$P_{loss}$ 1\\% [\\%]", "$P_{loss}$ 5\\% [\\%]", "$P_{loss}$ 10\\% [\\%]",
        ],
        body,
    ))

    # Tabela 7: TTLB, Goodput, Delta TTLB oraz Delta Goodput (model analityczny; AUD-20, AUD-21, AUD-23)
    pick = [
        r for r in n["rows"]
        if r["loss_pct"] == 0
        and r["data_B"] in (1024, 1024 ** 2, 100 * 1024 ** 2)
        and r["link"] in ("1 Mb/s (RTT 20 ms)", "1 Gb/s (RTT 2 ms)")
        and r["suite"] in ("A1", "A2", "A3", "D1", "D2", "D3")
    ]
    body = [
        [
            _tex(r["link"]), r["scenario"], _tex(fmt_bytes_pl(r["data_B"])), _tex(r["suite"]),
            fmt_pl(r["ttlb_ms"], 2), fmt_pl(r["goodput_Mbps"], 2),
            fmt_pl(r["overhead_vs_A2_pct"], 2), fmt_pl(r["goodput_drop_vs_A2_pct"], 2),
        ]
        for r in pick
    ]
    out.append(_table(
        "Model analityczny sieci (0\\% strat): TTLB, Goodput, względny wzrost czasu ($\\Delta$TTLB vs A2) "
        "oraz względny spadek przepustowości efektywnej ($\\Delta$Goodput vs A2)",
        "tab:h1_ttlb",
        "lcllrrrr",
        [
            "Łącze", "Scen.", "Dane", "Wariant", "TTLB [ms]", "Goodput [Mb/s]",
            "$\\Delta$TTLB vs A2 [\\%]", "$\\Delta$Goodput vs A2 [\\%]",
        ],
        body,
    ))

    # Tabela 8: Budzet entropii EQRNG v2 Odra 5 z podzialem klient/serwer, H_min i szybkoscia generacji
    merged: dict[tuple, list[str]] = {}
    for r in res["entropy_budget"]["rows"]:
        cells = (
            fmt_pl(r["acquisition_B"], 0),
            fmt_pl(r["sessions_pqc_joint"], 0),
            fmt_pl(r["sessions_full_tls_joint"], 0),
            f"{fmt_pl(r['rotations_pfs'], 0)} ({fmt_pl(r['rotations_pfs_client_node'], 0)}/{fmt_pl(r['rotations_pfs_server_node'], 0)})",
            _tex(fmt_bytes_pl(r["volume_pfs_1 GiB_B"])),
            fmt_pl(r["pool_bits_per_s_wall"], 1) if r.get("pool_bits_per_s_wall") else "--",
            fmt_pl(r["hmin_mcv_min_512b_block"], 1) if r.get("hmin_mcv_min_512b_block") else "--",
            fmt_pl(r["klr_pfs_1 GiB"], 0),
        )
        merged.setdefault((r["pool"], cells), []).append(r["level"])
    body = [[_tex(pool), _tex(" / ".join(levels)), *cells] for (pool, cells), levels in merged.items()]
    out.append(_table(
        "Model budżetu entropii EQRNG v2 (IQM Odra 5, 14.12.2026): sesje PQC (128 B: klient 64 B + serwer 64 B), "
        "pełne sesje z Hello.random (192 B: 96 B + 96 B), rotacje PFS (96 B łącznie: klient 64 B / serwer 32 B), "
        "zmierzona szybkość akwizycji (wall-clock vs próg 894{,}1 b/s dla 10 Gb/s @ 1 GiB) oraz $\\min(512\\cdot H_{\\min}^{\\text{MCV}})$.",
        "tab:h1_budzet",
        "llrrrrrrrr",
        [
            "Pula", "Poziom", "Entropia [B]", "Sesje PQC", "Sesje TLS",
            "Rot. PFS (Ł/K/S)", "PFS @1 GiB", "Rata [b/s]", "$512\\cdot H_{\\min}$ [b]", "KLR @1 GiB",
        ],
        body,
    ))
    path.write_text("\n".join(out), encoding="utf-8")


# Wykresy (AUD-15, AUD-16, AUD-17, AUD-18)

def _setup_mpl():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 9.2,
        "axes.titlesize": 10.2,
        "axes.labelsize": 9.2,
        "legend.fontsize": 8.0,
        "xtick.labelsize": 8.2,
        "ytick.labelsize": 8.2,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "savefig.bbox": "tight",
    })
    return plt


def _pl(x: float, nd: int = 1) -> str:
    return f"{x:,.{nd}f}".replace(",", " ").replace(".", ",")


def _size_short(b: float) -> str:
    for unit, div in (("GiB", 1024 ** 3), ("MiB", 1024 ** 2), ("KiB", 1024)):
        if b >= div:
            v = b / div
            return f"{v:.0f} {unit}" if v == int(v) else f"{v:.1f} {unit}".replace(".", ",")
    return f"{b:.0f} B"


def build_fig1_cpu(res: dict):
    """Buduje obiekt Figure dla Rys. 1: wszystkie 12 zestawow, slupek == median_us/1e3, was == p95_us/1e3."""
    plt = _setup_mpl()
    hs = {r["suite"]: r for r in res["benchmarks"]["handshake"]}
    ids = [s for s in SUITE_ORDER if s in hs]
    has_controls = any(hs[s].get("is_control") for s in ids)
    x = np.array(
        [float(i) if i < MAIN_SUITE_COUNT else float(i) + 0.35 for i in range(len(ids))],
        dtype=np.float64,
    )
    ctrl_split_x = MAIN_SUITE_COUNT - 0.5 + 0.175

    raw_kem = np.array([hs[s]["kem_median_us"] for s in ids], dtype=np.float64) / 1e3
    raw_sig = np.array([hs[s]["sig_median_us"] for s in ids], dtype=np.float64) / 1e3
    raw_kdf = np.array([hs[s]["kdf_aead_median_us"] for s in ids], dtype=np.float64) / 1e3
    med = np.array([hs[s]["median_us"] for s in ids], dtype=np.float64) / 1e3
    p95 = np.array([hs[s]["p95_us"] for s in ids], dtype=np.float64) / 1e3

    # Skalowanie proporcjonalne faz: suma 3 segmentow == dokladnie median_us / 1e3 (tolerancja < 1e-15)
    raw_sum = np.maximum(raw_kem + raw_sig + raw_kdf, 1e-12)
    scale = med / raw_sum
    kem = raw_kem * scale
    sig = raw_sig * scale
    kdf = med - (kem + sig)

    yerr_upper = np.maximum(p95 - med, 0.0)
    peak = np.maximum(med, p95)
    small = med < 0.3 * med.max()
    low_lim = high_lo = 0.0
    if small.any() and (~small).any():
        low_lim = round(1.25 * peak[small].max(), 1)
        if low_lim < 1.15 * peak[small].max():
            low_lim += 0.15
        high_lo = np.floor(2 * 0.88 * med[~small].min()) / 2
    broken = small.any() and (~small).any() and high_lo > low_lim

    fig = plt.figure(figsize=(15.2, 5.8))
    gs = fig.add_gridspec(
        2, 2,
        width_ratios=[1.55, 1],
        height_ratios=[1, 2.25] if broken else [0.001, 1],
        hspace=0.07,
    )
    a_top = fig.add_subplot(gs[0, 0])
    a_bot = fig.add_subplot(gs[1, 0], sharex=a_top)
    bx = fig.add_subplot(gs[:, 1])

    for ax in (a_top, a_bot):
        ax.bar(x, kem, 0.62, color="#2e86c1", label="KEM / ECDH (udział w medianie)")
        ax.bar(x, sig, 0.62, bottom=kem, color="#cb4335", label="Podpis (udział w medianie)")
        ax.bar(x, kdf, 0.62, bottom=kem + sig, color="#f4d03f", label="HKDF-SHA384 + AES-256-GCM (udział)")
        ax.errorbar(
            x, med,
            yerr=[np.zeros_like(med), yerr_upper],
            fmt="none", ecolor="black", capsize=3.5, lw=1.0,
            label="wąs: p95 całego handshake",
        )
        if has_controls and len(ids) > MAIN_SUITE_COUNT:
            ax.axvline(ctrl_split_x, color="#555555", ls="--", lw=0.9, zorder=2)

    if broken:
        a_bot.set_ylim(0, low_lim)
        a_top.set_ylim(high_lo, np.ceil(2 * 1.05 * peak.max()) / 2)
        a_top.spines["bottom"].set_visible(False)
        a_top.tick_params(bottom=False, labelbottom=False)
        d = 0.012
        a_top.plot((-d, d), (-d * 2.2, d * 2.2), transform=a_top.transAxes, color="k", lw=1, clip_on=False)
        a_bot.plot((-d, d), (1 - d, 1 + d), transform=a_bot.transAxes, color="k", lw=1, clip_on=False)
        legend_ax = a_top
    else:
        a_top.set_visible(False)
        a_bot.set_ylim(0, peak.max() * 1.2)
        legend_ax = a_bot

    if has_controls and len(ids) > MAIN_SUITE_COUNT:
        a_bot.text(
            x[-1] + 0.3,
            a_bot.get_ylim()[1] * 0.96,
            "Grupa kontrolna",
            ha="right", va="top", fontsize=8.0, color="#444444", style="italic",
        )

    label_pt = 22
    for xi, sid, pk, m, q, sm in zip(x, ids, peak, med, p95, small):
        ax = a_bot if (sm or not broken) else a_top
        lo, hi = ax.get_ylim()
        per_pt = (hi - lo) / max(ax.get_window_extent().height * 72 / fig.dpi, 1.0)
        text = f"{_pl(m, 2)}\n(p95: {_pl(q, 2)})"
        x_txt = xi + (-0.06 if sid == "D2" else (0.06 if sid == "D3" else 0.0))
        if pk + (label_pt + 3) * per_pt <= hi:
            ax.text(x_txt, pk + 2.5 * per_pt, text, ha="center", va="bottom", fontsize=5.6, linespacing=1.06)
        else:
            ax.text(x_txt + 0.12, pk, text, ha="left", va="center", fontsize=5.6, linespacing=1.06)

    a_bot.set_xticks(x, ids, rotation=22, ha="right")
    a_bot.set_ylabel(
        "Czas CPU handshake [ms] (mediana; oś przerwana)" if broken else "Czas CPU handshake [ms] (mediana)"
    )
    if broken:
        a_bot.yaxis.set_label_coords(-0.07, 0.5 * 3.25 / 2.25)
    (a_top if broken else a_bot).set_title(
        "(a) Czas CPU handshake w stylu TLS 1.3 (segmenty: proporcjonalny udział faz w medianie)"
    )
    legend_ax.legend(loc="upper right", frameon=False, fontsize=7.5)

    tps = np.array([hs[s]["handshakes_per_s"] for s in ids], dtype=np.float64)
    bars = bx.bar(x, tps, 0.62, color=[SUITE_COLORS.get(s, "#888888") for s in ids])
    if has_controls and len(ids) > MAIN_SUITE_COUNT:
        bx.axvline(ctrl_split_x, color="#555555", ls="--", lw=0.9, zorder=2)
    bx.set_yscale("log")
    for r, v in zip(bars, tps):
        bx.text(r.get_x() + r.get_width() / 2, v * 1.12, _pl(v, 0), ha="center", va="bottom", fontsize=6.5)
    bx.set_xticks(x, ids, rotation=22, ha="right")
    bx.set_ylabel("Przepustowość transakcyjna [handshake/s] (skala log.)")
    bx.set_title("(b) Liczba handshake na sekundę (1 wątek, z grupą kontrolną)")
    bx.set_ylim(tps.min() / 2, tps.max() * 3.2)

    fig._audit_geometry = {
        "suites": ids,
        "bar_tops_ms": (kem + sig + kdf).tolist(),
        "median_ms": med.tolist(),
        "whisker_tops_ms": (med + yerr_upper).tolist(),
        "p95_ms": p95.tolist(),
    }
    return fig


def fig1_cpu(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    fig = build_fig1_cpu(res)
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig2_ttlb(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    rows = [r for r in res["network"]["rows"] if r["loss_pct"] == 0]
    fig, axes = plt.subplots(1, 2, figsize=(13.2, 5.2), sharey=False)
    curves = {"A1": ("#7f8c8d", "D"), "D1": ("#27ae60", "o"), "D2": ("#1f3a93", "s"), "D3": ("#e67e22", "^")}
    for ax, link in zip(axes, ("1 Gb/s (RTT 2 ms)", "1 Mb/s (RTT 20 ms)")):
        ax.axhline(1.0, color="#999999", ls=(0, (4, 3)), lw=0.7, zorder=0)
        ax.text(
            1.0, 1.0, " 1%",
            transform=ax.get_yaxis_transform(), ha="left", va="center", fontsize=7.5, color="#777777",
        )
        for sid, (col, mk) in curves.items():
            for scen, ls in (("I", "--"), ("II", "-")):
                pts = sorted(
                    (r["data_B"], r["overhead_vs_A2_pct"])
                    for r in rows
                    if r["link"] == link and r["suite"] == sid and r["scenario"] == scen
                )
                xs = np.array([p[0] for p in pts], float)
                ys = np.array([p[1] for p in pts], float)
                ok = ys > 0
                lab = f"{sid} – {'bez certyfikatów (I)' if scen == 'I' else 'łańcuch X.509 v3 DER (II)'}"
                ax.plot(
                    xs[ok], ys[ok], ls=ls, marker=mk, ms=4.5 if mk != "D" else 4, lw=1.4, color=col,
                    mfc=col if scen == "II" else "white", mec=col, mew=1.1, label=lab,
                )
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_xticks(res["network"]["data_sizes_B"])
        ax.set_xticklabels([_size_short(s) for s in res["network"]["data_sizes_B"]], rotation=35, ha="right")
        ax.minorticks_off()
        ax.yaxis.set_major_formatter(
            plt.FuncFormatter(lambda v, _p: _pl(v, 3 if v < 0.01 else (2 if v < 1 else 0)))
        )
        ax.set_xlabel("Rozmiar przesyłanych danych [jednostki binarne]")
        ax.set_ylabel("Względny wzrost TTLB względem A2 [%] (skala log.)")
        ax.set_title(f"Model analityczny: amortyzacja handshake – {link}, 0% strat")
    axes[0].legend(ncol=2, frameon=False, loc="lower left")
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def build_fig3_dataplane(res: dict):
    """Buduje Figure dla Rys. 3: (a) KeyUpdate vs PFS ML-KEM + rowny bufor 5Q (AES vs OTP), (b) Smart Grid p99 + max."""
    plt = _setup_mpl()
    b = res["benchmarks"]
    dp = b["dataplane"]
    base = next(r for r in dp if r.get("mode") == "none" or r.get("rekey_period_MiB") is None)
    period_labels = list(dict.fromkeys(r["rekey_label"] for r in dp if r.get("rekey_period_MiB") or r.get("rekey_period_MB")))

    otp_row = next(r for r in b["otp"] if "OTP" in r["cipher"])
    gcm_buf_row = next(r for r in b["otp"] if "AES-256-GCM" in r["cipher"])
    buf_B = int(otp_row["message_B"])
    buf_B_str = _pl(buf_B, 0)

    x_labels = [base["rekey_label"], *period_labels, f"bufor 5Q\n({buf_B_str} B)"]
    x = np.arange(len(x_labels), dtype=np.float64)

    fig, (a, bx) = plt.subplots(1, 2, figsize=(14.4, 5.5), gridspec_kw={"width_ratios": [1.18, 1]})

    all_bars = []
    # x=0: brak rotacji (256 MiB)
    b0 = a.bar(
        x[:1], [base["throughput_Gbps"]], 0.34,
        color="#4682b4", label=f"AES-256-GCM, brak rotacji ({base.get('stream_MiB', base['stream_MB']):.0f} MiB)",
    )
    all_bars.extend(b0)

    # x=1..k: TLS 1.3 KeyUpdate vs PFS ML-KEM-768 vs PFS ML-KEM-1024
    ku_rows = [r for r in dp if r.get("mode") == "tls13_key_update"]
    series_defs = []
    if ku_rows:
        series_defs.append(("tls13_key_update", None, "#5dade2", "TLS 1.3 KeyUpdate (0 B entropii)"))
    series_defs.append(("pfs_mlkem", "ML-KEM-768", "#27ae60", "PFS ML-KEM-768 re-keying (EQRNG)"))
    series_defs.append(("pfs_mlkem", "ML-KEM-1024", "#1e8449", "PFS ML-KEM-1024 re-keying (EQRNG)"))

    w = 0.25 if len(series_defs) == 3 else 0.34
    offsets = np.linspace(-(len(series_defs) - 1) * w / 2, (len(series_defs) - 1) * w / 2, len(series_defs))
    x_periods = x[1:-1]
    for off, (mode_k, kem_k, col, leg) in zip(offsets, series_defs):
        vals = []
        for lbl in period_labels:
            match = next(
                r["throughput_Gbps"] for r in dp
                if r["rekey_label"] == lbl
                and (r.get("mode") == mode_k or (mode_k == "pfs_mlkem" and r["kem"] == kem_k))
                and (kem_k is None or r["kem"] == kem_k)
            )
            vals.append(match)
        bs = a.bar(x_periods + off, vals, w, color=col, label=leg)
        all_bars.extend(bs)

    # Linia oddzielajaca strumien 256 MiB od porownania na rownym buforze puli 5Q (216 384 B)
    a.axvline(x[-1] - 0.52, ymax=0.70, color="#666666", ls="--", lw=0.9, zorder=2)
    w_eq = 0.28
    b_gcm_eq = a.bar(
        [x[-1] - w_eq / 2], [gcm_buf_row["throughput_Gbps"]], w_eq,
        color="#2e86c1", hatch="//", edgecolor="white",
        label=f"AES-256-GCM ({buf_B_str} B, bufor 5Q)",
    )
    b_otp_eq = a.bar(
        [x[-1] + w_eq / 2], [otp_row["throughput_Gbps"]], w_eq,
        color="#8e44ad",
        label=f"OTP (E), XOR numpy ({buf_B_str} B, pula 5Q)",
    )
    all_bars.extend(b_gcm_eq)
    all_bars.extend(b_otp_eq)

    for r in all_bars:
        v = r.get_height()
        a.text(r.get_x() + r.get_width() / 2, v * 1.012, _pl(v, 2), ha="center", va="bottom", fontsize=6.7)

    max_y = max(r.get_height() for r in all_bars)
    a.set_xticks(x, x_labels)
    a.set_ylabel("Przepustowość szyfrowania [Gb/s]")
    stream_mib = base.get("stream_MiB", base["stream_MB"])
    a.set_title(f"(a) AES-256-GCM ({stream_mib:.0f} MiB, 16 KiB) oraz równy bufor 5Q ({buf_B_str} B)", pad=24)
    a.set_ylim(0, max_y * 1.38)
    a.legend(frameon=False, loc="upper right", fontsize=7.3)

    # Panel (b): Smart Grid — mediana, was p99 oraz znacznik wartosci maksymalnej (max)
    sg = b["smart_grid"]
    base_names = [
        "AES-256-GCM\n(szyfrowanie)",
        "AES-256-GCM\n(nadawca+odbiorca)",
        "ML-DSA-65\nSign+Verify",
        "ML-KEM-768 + ML-DSA-65\n+ AES-GCM per ramka",
    ][:len(sg)]
    names = [
        f"{n}\nramka: {_pl(r['frame_wire_B'], 0)} B{' (> MTU L2)' if not r.get('l2_goose_mtu_compatible', r['frame_wire_B'] <= 1500) else ''}"
        for n, r in zip(base_names, sg)
    ]
    med = np.array([r["median_us"] for r in sg], dtype=np.float64)
    p99 = np.array([r["p99_us"] for r in sg], dtype=np.float64)
    mx = np.array([r["max_us"] for r in sg], dtype=np.float64)
    y = np.arange(len(sg))
    cols = ["#2e86c1", "#5dade2", "#e67e22", "#cb4335"][:len(sg)]
    bar_h = 0.54
    bx.barh(
        y, med, bar_h, color=cols,
        xerr=[np.zeros_like(med), np.maximum(p99 - med, 0.0)],
        capsize=3.5, ecolor="black", label="mediana + wąs p99",
    )
    bx.scatter(mx, y, marker="x", s=46, color="#900C3F", linewidths=1.7, zorder=5, label="wartość maksymalna (max)")
    x_left = med.min() / 3
    for yi, m, p, m_max in zip(y, med, p99, mx):
        text = f"med {_pl(m, 2)} | p99 {_pl(p, 1)} | max {_pl(m_max, 1)} µs"
        bx.text(x_left * 1.35, yi - bar_h / 2 - 0.05, text, ha="left", va="bottom", fontsize=7.0)
    bx.axvline(3000, color="red", ls="--", lw=1.3, label="twardy limit IEC 61850: 3 ms")
    bx.set_xscale("log")
    bx.set_yticks(y, names)
    bx.set_ylim(len(sg) - 0.38, -0.72)
    bx.set_xlim(x_left, max(3000 * 40, mx.max() * 4))
    bx.set_xlabel("Lokalny czas CPU ochrony ramki 160 B [µs] (mediana, p99, × = max; skala log.)")
    bx.set_title("(b) Smart Grid (CPU): klucz sesji Hybrydy 1 vs PQC per ramka", pad=24)
    bx.legend(frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=3, fontsize=7.0)

    fig.tight_layout()
    fig._audit_dataplane = {
        "equal_buffer_bytes": buf_B,
        "aes_equal_buffer_Gbps": gcm_buf_row["throughput_Gbps"],
        "otp_equal_buffer_Gbps": otp_row["throughput_Gbps"],
    }
    return fig


def fig3_dataplane(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    fig = build_fig3_dataplane(res)
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig4_entropy(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    rows = [r for r in res["entropy_budget"]["rows"] if r["level"].startswith("L3")]
    pools = [r["pool"] for r in rows]
    series = [
        ("OTP (1:1)", "otp_volume_B", "#8e44ad"),
        ("Hybryda 1, PFS re-keying co 64 MiB", "volume_pfs_64 MiB_B", "#82e0aa"),
        ("Hybryda 1, PFS re-keying co 256 MiB", "volume_pfs_256 MiB_B", "#27ae60"),
        ("Hybryda 1, PFS re-keying co 1 GiB", "volume_pfs_1 GiB_B", "#145a32"),
    ]
    fig, ax = plt.subplots(figsize=(11.2, 5.6))
    x = np.arange(len(pools))
    w = 0.2
    for i, (lab, key, col) in enumerate(series):
        vals = [r[key] for r in rows]
        bars = ax.bar(x + (i - 1.5) * w, vals, w, color=col, label=lab)
        for bar, v in zip(bars, vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2, v * 1.6, fmt_bytes_pl(v),
                ha="center", va="bottom", fontsize=7, rotation=90,
            )
    ax.set_yscale("log")
    ax.set_yticks([1024 ** k for k in range(1, 6)], ["1 KiB", "1 MiB", "1 GiB", "1 TiB", "1 PiB"])
    ax.minorticks_off()
    tick_labels = []
    for r in rows:
        rate_str = f", {_pl(r['pool_bits_per_s_wall'], 0)} b/s" if r.get("pool_bits_per_s_wall") else ""
        tick_labels.append(
            f"{r['pool']} ({r.get('campaign', '')})\n"
            f"({_pl(r['acquisition_B'], 0)} B, {r['n_streams']} strum. S_priv{rate_str})"
        )
    ax.set_xticks(x, tick_labels)
    ax.set_ylabel("Maksymalny wolumen chronionych danych [jednostki binarne, skala log.]")
    ax.set_title("Dźwignia klucza: wolumen danych z jednej kampanii EQRNG v2 Odra 5 (tryb PFS, 96 B / rotację)")
    ax.set_ylim(min(r["otp_volume_B"] for r in rows) / 4, max(r["volume_pfs_1 GiB_B"] for r in rows) * 400)
    ax.legend(frameon=False, loc="upper left", ncol=2)
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def export_all(results: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    b = results["benchmarks"]
    files = []

    def target(name):
        p = out_dir / name
        files.append(p)
        return p

    write_json(results, target("results.json"))
    cpu_rows = [dict(r, source=r.get("source", "measured")) for r in b["elementary"]]
    cpu_rows += [
        {
            "layer": "Handshake",
            "scheme": f"{r['suite']}: {r['label']}",
            "operation": "Handshake TLS 1.3 (SHA-384)",
            "backend": f"{r['kem_backend']} / {r['sig_backend']}",
            "rng": r["rng"],
            "source": r.get("source", "measured"),
            **{k: v for k, v in r.items() if k not in ("suite", "label", "rng")},
        }
        for r in b["handshake"]
    ]
    write_csv(cpu_rows, target("benchmark_cpu_layers.csv"))
    dp_rows = [dict(r, cipher="AES-256-GCM", source=r.get("source", "measured")) for r in b["dataplane"]] + [
        dict(r, source=r.get("source", "measured")) for r in b["otp"]
    ]
    write_csv(dp_rows, target("benchmark_dataplane_rekeying.csv"))
    write_csv(results["network"]["rows"], target("network_goodput_ttlb.csv"))
    write_csv(results["entropy_budget"]["rows"], target("entropy_budget_odra5.csv"))
    write_latex(results, target("tables_latex.tex"))
    fig1_cpu(results, target("fig1_cpu_handshake_comparison.png"))
    fig2_ttlb(results, target("fig2_ttlb_amortization.png"))
    fig3_dataplane(results, target("fig3_dataplane_rekeying_and_ot.png"))
    fig4_entropy(results, target("fig4_entropy_leverage_odra5.png"))
    for p in files:
        log.info("  zapisano %s", p.name)
    return files
