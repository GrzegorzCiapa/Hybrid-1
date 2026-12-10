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

log = logging.getLogger("hybrid1.report")

DPI = 300
SUITE_ORDER = ("A1", "A2", "A3", "B", "C1", "C2", "D1", "D2", "D3")
SUITE_COLORS = {"A1": "#7f8c8d", "A2": "#95a5a6", "A3": "#5d6d7e", "B": "#8e44ad",
                "C1": "#e67e22", "C2": "#d35400", "D1": "#27ae60", "D2": "#1e8449", "D3": "#16a085"}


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
    code = bytes([0x53, 0x89, 0xC8, 0x89, 0xD1, 0x0F, 0xA2, 0x41, 0x89, 0x00, 0x41, 0x89, 0x58, 0x04,
                  0x41, 0x89, 0x48, 0x08, 0x41, 0x89, 0x50, 0x0C, 0x5B, 0xC3])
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

        brand = b"".join(b"".join(r.to_bytes(4, "little") for r in cpuid(l))
                         for l in (0x80000002, 0x80000003, 0x80000004)).decode(errors="ignore").strip("\x00 ")
        _, _, c1, _ = cpuid(1)
        _, b7, c7, _ = cpuid(7)
        return {
            "brand": brand,
            "AES-NI": bool(c1 >> 25 & 1), "PCLMULQDQ": bool(c1 >> 1 & 1), "AVX": bool(c1 >> 28 & 1),
            "AVX2": bool(b7 >> 5 & 1), "BMI2": bool(b7 >> 8 & 1), "SHA-NI": bool(b7 >> 29 & 1),
            "VAES": bool(c7 >> 9 & 1), "VPCLMULQDQ": bool(c7 >> 10 & 1), "AVX-512F": bool(b7 >> 16 & 1),
        }
    finally:
        k32.VirtualFree(mem, 0, 0x8000)


def collect_environment(liboqs: dict, pinning: dict) -> dict:
    from cryptography.hazmat.backends.openssl import backend
    pkgs = {}
    for p in ("cryptography", "numpy", "scipy", "matplotlib", "liboqs-python"):
        try:
            pkgs[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            pkgs[p] = None
    try:
        flags = _cpuid_flags()
    except Exception as exc:  # noqa: BLE001
        flags = {"error": repr(exc)}
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "machine": platform.machine(),
        "cpu": flags.pop("brand", platform.processor()),
        "cpu_flags": flags,
        "python": sys.version,
        "openssl": backend.openssl_version_text(),
        "packages": pkgs,
        "liboqs": liboqs,
        "liboqs_build": {
            "compiler": "MSVC (VS 2022 Build Tools)" if platform.system() == "Windows" else "systemowy",
            "options": "Release, BUILD_SHARED_LIBS=ON, OQS_DIST_BUILD=ON, OQS_USE_OPENSSL=OFF, "
                       "OQS_MINIMAL_BUILD=ML-KEM-768/1024, ML-DSA-65/87",
            "implementation_note": "liboqs 0.16.0 wlacza warianty AVX2 ML-KEM/ML-DSA/SHA3 tylko dla Linux/Darwin; "
                                   "na Windows mierzona jest przenosna implementacja C (wbudowana jako natywna DLL). "
                                   "Kontrola backendu: ML-KEM/ML-DSA z OpenSSL 3.5 (warianty *-OSSL).",
        },
        "pinning": pinning,
        "timer": "time.perf_counter_ns()",
    }


# Formatowanie

def fmt_pl(x, nd: int = 1) -> str:
    """Polski format liczb dla LaTeX: przecinek dziesietny, cienka spacja tysiecy."""
    if x is None or (isinstance(x, float) and not math.isfinite(x)):
        return "--"
    s = f"{x:,.{nd}f}"
    return s.replace(",", "\\,").replace(".", "{,}")


def fmt_bytes_pl(b: float) -> str:
    for unit, div in (("PB", 1024 ** 5), ("TB", 1024 ** 4), ("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if b >= div:
            return f"{b / div:.2f}".replace(".", ",") + f" {unit}"
    return f"{b:.0f} B"


def _tex(s: str) -> str:
    return (str(s).replace("\\", "\\textbackslash{}").replace("&", "\\&").replace("%", "\\%")
            .replace("_", "\\_").replace("#", "\\#").replace("µ", "$\\mu$"))


def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, Path):
        return str(o)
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


# Tabele LaTeX

def _table(caption: str, label: str, colspec: str, header: list[str], body: list[list[str]], small=True) -> str:
    lines = ["\\begin{table}[htbp]", "\\centering"]
    if small:
        lines.append("\\footnotesize")
    lines += [f"\\caption{{{caption}}}", f"\\label{{{label}}}", f"\\begin{{tabular}}{{{colspec}}}", "\\toprule",
              " & ".join(header) + " \\\\", "\\midrule"]
    lines += [" & ".join(r) + " \\\\" for r in body]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    return "\n".join(lines)


def write_latex(res: dict, path: Path) -> None:
    b = res["benchmarks"]
    out = ["% Tabele Hybrydy 1 - wymagany pakiet booktabs", ""]

    body = []
    for r in b["elementary"]:
        body.append([_tex(r["layer"]), _tex(r["scheme"]), _tex(r["operation"]), _tex(f"{r['backend']} / {r['rng']}"),
                     fmt_pl(r["median_us"]), fmt_pl(r["mean_us"]), fmt_pl(r["p95_us"]), fmt_pl(r["p99_us"]),
                     str(r["n"])])
    out.append(_table("Czasy operacji elementarnych warstwy 1 (KEM/KA) i 2 (podpis) [$\\mu$s]",
                      "tab:h1_elementarne", "llllrrrrr",
                      ["Warstwa", "Schemat", "Operacja", "Backend / RNG", "Mediana", "Średnia", "p95", "p99", "N"], body))

    body = []
    for r in b["handshake"]:
        body.append([_tex(r["suite"]), _tex(r["label"]), fmt_pl(r["kem_median_us"]), fmt_pl(r["sig_median_us"]),
                     fmt_pl(r["kdf_aead_median_us"]), fmt_pl(r["median_us"]), fmt_pl(r["p95_us"]),
                     fmt_pl(r["p99_us"]), fmt_pl(r["handshakes_per_s"], 0)])
    out.append(_table("Pełny handshake TLS 1.3 (1 wątek): rozbicie mediany na fazy oraz przepustowość transakcyjna. "
                      "Czas Sign.KeyGen certyfikatu serwera nie jest wliczany.",
                      "tab:h1_handshake", "llrrrrrrr",
                      ["Wariant", "Zestaw", "KEM [$\\mu$s]", "Podpis [$\\mu$s]", "HKDF+AEAD [$\\mu$s]",
                       "Mediana [$\\mu$s]", "p95 [$\\mu$s]", "p99 [$\\mu$s]", "Handshake/s"], body))

    body = [[_tex(r["variant"]), _tex(r["reference"]), _tex(r["description"]), fmt_pl(r["variant_us"]),
             fmt_pl(r["reference_us"]), fmt_pl(r["delta_us"]), fmt_pl(r["delta_pct"], 2)]
            for r in b["entropy_overhead"] if r["statistic"] == "median_us"]
    out.append(_table("Izolowany narzut źródła entropii EQRNG (mediana handshake)", "tab:h1_narzut_eqrng",
                      "lllrrrr", ["Wariant", "Odniesienie", "Porównanie", "Wariant [$\\mu$s]",
                                  "Odniesienie [$\\mu$s]", "$\\Delta$ [$\\mu$s]", "$\\Delta$ [\\%]"], body))

    body = [[_tex(r["kem"]), _tex(r["rekey_label"]), str(r["rekeys"]), fmt_pl(r["entropy_used_B"], 0),
             fmt_pl(r["throughput_MBps"]), fmt_pl(r["throughput_Gbps"], 2)] for r in b["dataplane"]]
    body += [[_tex("OTP (E)" if "OTP" in r["cipher"] else "AES-256-GCM"), f"{fmt_pl(r['message_B'], 0)} B", "--",
              fmt_pl(r["entropy_used_B"], 0), fmt_pl(r["throughput_MBps"]), fmt_pl(r["throughput_Gbps"], 2)]
             for r in b["otp"]]
    stream_mb = b["config"]["dataplane_bytes"] // 1024 ** 2
    out.append(_table(f"Przepustowość warstwy danych AES-256-GCM (strumień {stream_mb} MB, rekordy 16 KB) przy "
                      "cyklicznym rekeyingu ML-KEM z EQRNG oraz porównanie z OTP na pełnej puli 5Q",
                      "tab:h1_dataplane", "llrrrr",
                      ["KEM", "Rotacja / wiadomość", "Rotacji", "Entropia [B]", "MB/s", "Gb/s"], body))

    sg = b["smart_grid"]
    body = [[_tex(r["method"]), str(r["n"]), fmt_pl(r["median_us"], 2), fmt_pl(r["p95_us"], 2),
             fmt_pl(r["p99_us"], 2), fmt_pl(r["budget_share_p99_pct"], 2), "tak" if r["meets_limit_p99"] else "nie",
             fmt_pl(r["frame_wire_B"], 0),
             "$\\infty$" if r["pool_5q_lifetime_s"] is None else fmt_pl(r["pool_5q_lifetime_s"], 2)]
            for r in sg]
    out.append(_table(f"Opóźnienie ochrony ramki 160 B (IEC 61850) na tle limitu 3 ms, rozmiar zabezpieczonej "
                      f"ramki oraz czas wyczerpania puli 5Q ({fmt_pl(sg[0]['pool_5q_B'], 0)} B) przy "
                      f"{fmt_pl(sg[0]['frame_rate_Hz'] / 1000, 0)} kHz. AES-256-GCM używa klucza sesji "
                      "Hybrydy 1 i nie pobiera entropii per ramka.",
                      "tab:h1_smartgrid", "lrrrrrcrr",
                      ["Metoda", "N", "Mediana [$\\mu$s]", "p95 [$\\mu$s]", "p99 [$\\mu$s]",
                       "p99 / limit [\\%]", "$<3$ ms", "Ramka [B]", "Pula 5Q [s]"], body))

    n = res["network"]
    body = [[_tex(h["suite"]), h["scenario"], fmt_pl(h["total_B"], 0), str(h["segments_total"]),
             "tak" if h["exceeds_initcwnd"] else "nie", str(h["extra_rtt"]),
             fmt_pl(100 * h["P_loss_1pct"], 1), fmt_pl(100 * h["P_loss_5pct"], 1), fmt_pl(100 * h["P_loss_10pct"], 1)]
            for h in n["handshakes"]]
    out.append(_table("Rozmiar handshake, segmentacja TCP (MSS 1460 B) i prawdopodobieństwo retransmisji",
                      "tab:h1_tcp", "lcrrcrrrr",
                      ["Wariant", "Scen.", "Bajty", "Segmenty", "$>$ initcwnd", "+RTT",
                       "$P_{loss}$ 1\\% [\\%]", "$P_{loss}$ 5\\% [\\%]", "$P_{loss}$ 10\\% [\\%]"], body))

    pick = [r for r in n["rows"] if r["loss_pct"] == 0 and r["data_B"] in (1024, 1024 ** 2, 100 * 1024 ** 2)
            and r["link"] in ("1 Mb/s (RTT 20 ms)", "1 Gb/s (RTT 2 ms)")]
    body = [[_tex(r["link"]), r["scenario"], _tex(fmt_bytes_pl(r["data_B"])), _tex(r["suite"]),
             fmt_pl(r["ttlb_ms"], 2), fmt_pl(r["goodput_Mbps"], 2), fmt_pl(r["overhead_vs_A2_pct"], 2)]
            for r in pick]
    out.append(_table("TTLB, Goodput i względny narzut czasu względem A2 (bez strat)", "tab:h1_ttlb",
                      "lcllrrr", ["Łącze", "Scen.", "Dane", "Wariant", "TTLB [ms]", "Goodput [Mb/s]",
                                  "Narzut vs A2 [\\%]"], body))

    merged: dict[tuple, list[str]] = {}
    for r in res["entropy_budget"]["rows"]:
        cells = (fmt_pl(r["acquisition_B"], 0), fmt_pl(r["sessions_full"], 0),
                 fmt_pl(r["rotations_pfs"], 0), fmt_pl(r["rotations_static"], 0),
                 _tex(fmt_bytes_pl(r["volume_pfs_64 MB_B"])), _tex(fmt_bytes_pl(r["volume_pfs_1 GB_B"])),
                 _tex(fmt_bytes_pl(r["otp_volume_B"])), fmt_pl(r["klr_pfs_1 GB"], 0))
        merged.setdefault((r["pool"], cells), []).append(r["level"])
    body = [[_tex(pool), _tex(" / ".join(levels)), *cells] for (pool, cells), levels in merged.items()]
    r0 = res["entropy_budget"]["rows"][0]
    identical = len(merged) == len({r["pool"] for r in res["entropy_budget"]["rows"]})
    note = (f" Pobór entropii jest identyczny dla obu poziomów NIST (ML-KEM-768/1024: KeyGen "
            f"{r0['pfs_rotation_B'] - r0['static_rotation_B']} B + Encaps {r0['static_rotation_B']} B; "
            f"ML-DSA-65/87: Sign {r0['session_B'] - r0['pfs_rotation_B']} B), dlatego L3 (D1) i L5 (D2) "
            "dzielą wiersz.") if identical else ""
    out.append(_table("Budżet entropii jednej akwizycji Odra 5 i współczynnik dźwigni klucza (KLR)." + note,
                      "tab:h1_budzet", "llrrrrrrrr",
                      ["Pula", "Poziom", "Entropia [B]", "Sesje", "Rot. PFS", "Rot. static", "PFS @64 MB",
                       "PFS @1 GB", "OTP", "KLR @1 GB"], body))
    path.write_text("\n".join(out), encoding="utf-8")


# Wykresy

def _setup_mpl():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 9.5, "axes.titlesize": 10.5, "axes.labelsize": 9.5,
        "legend.fontsize": 8.2, "xtick.labelsize": 8.5, "ytick.labelsize": 8.5, "axes.spines.top": False,
        "axes.spines.right": False, "axes.grid": True, "grid.alpha": 0.25, "savefig.bbox": "tight",
    })
    return plt


def _pl(x: float, nd: int = 1) -> str:
    return f"{x:,.{nd}f}".replace(",", " ").replace(".", ",")


def _size_short(b: float) -> str:
    for unit, div in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if b >= div:
            v = b / div
            return f"{v:.0f} {unit}" if v == int(v) else f"{v:.1f} {unit}".replace(".", ",")
    return f"{b:.0f} B"


def fig1_cpu(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    hs = {r["suite"]: r for r in res["benchmarks"]["handshake"]}
    ids = [s for s in SUITE_ORDER if s in hs]
    x = np.arange(len(ids))
    kem = np.array([hs[s]["kem_median_us"] for s in ids]) / 1e3
    sig = np.array([hs[s]["sig_median_us"] for s in ids]) / 1e3
    kdf = np.array([hs[s]["kdf_aead_median_us"] for s in ids]) / 1e3
    med = np.array([hs[s]["median_us"] for s in ids]) / 1e3
    p95 = np.array([hs[s]["p95_us"] for s in ids]) / 1e3

    top = kem + sig + kdf
    peak = np.maximum(top, p95)
    small = top < 0.3 * top.max()
    low_lim = high_lo = 0.0
    if small.any():
        low_lim = round(1.1 * peak[small].max(), 1)
        if low_lim < 1.03 * peak[small].max():
            low_lim += 0.1
        high_lo = np.floor(2 * 0.9 * kem[~small].min()) / 2
    broken = small.any() and high_lo > low_lim

    fig = plt.figure(figsize=(13, 5.6))
    gs = fig.add_gridspec(2, 2, width_ratios=[1.45, 1], height_ratios=[1, 2.2] if broken else [0.001, 1],
                          hspace=0.07)
    a_top = fig.add_subplot(gs[0, 0])
    a_bot = fig.add_subplot(gs[1, 0], sharex=a_top)
    bx = fig.add_subplot(gs[:, 1])
    for ax in (a_top, a_bot):
        ax.bar(x, kem, 0.62, color="#2e86c1", label="KEM / ECDH (KeyGen + Encaps + Decaps)")
        ax.bar(x, sig, 0.62, bottom=kem, color="#cb4335", label="Podpis (Sign + Verify)")
        ax.bar(x, kdf, 0.62, bottom=kem + sig, color="#f4d03f", label="HKDF-SHA256 + AES-256-GCM")
        ax.errorbar(x, top, yerr=[np.zeros_like(top), np.maximum(p95 - med, 0)], fmt="none", ecolor="black",
                    capsize=4, lw=1, label="wąs: p95 całego handshake")
    if broken:
        a_bot.set_ylim(0, low_lim)
        a_top.set_ylim(high_lo, np.ceil(2 * 1.02 * peak.max()) / 2)
        a_top.spines["bottom"].set_visible(False)
        a_top.tick_params(bottom=False, labelbottom=False)
        d = 0.012
        a_top.plot((-d, d), (-d * 2.2, d * 2.2), transform=a_top.transAxes, color="k", lw=1, clip_on=False)
        a_bot.plot((-d, d), (1 - d, 1 + d), transform=a_bot.transAxes, color="k", lw=1, clip_on=False)
        legend_ax = a_top
    else:
        a_top.set_visible(False)
        a_bot.set_ylim(0, peak.max() * 1.18)
        legend_ax = a_bot
    label_pt = 24
    for xi, pk, m, q, sm in zip(x, peak, med, p95, small):
        ax = a_bot if (sm or not broken) else a_top
        lo, hi = ax.get_ylim()
        per_pt = (hi - lo) / (ax.get_window_extent().height * 72 / fig.dpi)
        text = f"{_pl(m, 2)}\n(p95: {_pl(q, 2)})"
        if pk + (label_pt + 3) * per_pt <= hi:
            ax.text(xi, pk + 3 * per_pt, text, ha="center", va="bottom", fontsize=6.8, linespacing=1.1)
        else:
            ax.text(xi + 0.12, pk, text, ha="left", va="center", fontsize=6.8, linespacing=1.1)
    a_bot.set_xticks(x, ids)
    a_bot.set_ylabel("Czas CPU handshake [ms] (mediana; oś przerwana)" if broken else
                     "Czas CPU handshake [ms] (mediana)")
    if broken:
        a_bot.yaxis.set_label_coords(-0.075, 0.5 * 3.2 / 2.2)
    (a_top if broken else a_bot).set_title("(a) Czas CPU pełnego handshake TLS 1.3 (1 wątek)")
    legend_ax.legend(loc="upper right", frameon=False, fontsize=7.8)

    tps = np.array([hs[s]["handshakes_per_s"] for s in ids])
    bars = bx.bar(x, tps, 0.62, color=[SUITE_COLORS[s] for s in ids])
    bx.set_yscale("log")
    for r, v in zip(bars, tps):
        bx.text(r.get_x() + r.get_width() / 2, v * 1.12, _pl(v, 0), ha="center", va="bottom", fontsize=7.5)
    bx.set_xticks(x, ids)
    bx.set_ylabel("Przepustowość transakcyjna [handshake/s] (skala log.)")
    bx.set_title("(b) Liczba handshake na sekundę (1 wątek)")
    bx.set_ylim(tps.min() / 2, tps.max() * 3)
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig2_ttlb(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    rows = [r for r in res["network"]["rows"] if r["loss_pct"] == 0]
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.2), sharey=False)
    curves = {"A1": ("#7f8c8d", "D"), "D1": ("#27ae60", "o"), "D2": ("#1f3a93", "s"), "D3": ("#e67e22", "^")}
    for ax, link in zip(axes, ("1 Gb/s (RTT 2 ms)", "1 Mb/s (RTT 20 ms)")):
        ax.axhline(1.0, color="#999999", ls=(0, (4, 3)), lw=0.7, zorder=0)
        ax.text(1.0, 1.0, " 1%", transform=ax.get_yaxis_transform(), ha="left", va="center",
                fontsize=7.5, color="#777777")
        for sid, (col, mk) in curves.items():
            for scen, ls in (("I", "--"), ("II", "-")):
                pts = sorted((r["data_B"], r["overhead_vs_A2_pct"]) for r in rows
                             if r["link"] == link and r["suite"] == sid and r["scenario"] == scen)
                xs = np.array([p[0] for p in pts], float)
                ys = np.array([p[1] for p in pts], float)
                ok = ys > 0
                lab = f"{sid} – {'bez certyfikatów (I)' if scen == 'I' else 'pełny łańcuch PKI (II)'}"
                ax.plot(xs[ok], ys[ok], ls=ls, marker=mk, ms=4.5 if mk != "D" else 4, lw=1.4, color=col,
                        mfc=col if scen == "II" else "white", mec=col, mew=1.1, label=lab)
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_xticks(res["network"]["data_sizes_B"])
        ax.set_xticklabels([_size_short(s) for s in res["network"]["data_sizes_B"]], rotation=35, ha="right")
        ax.minorticks_off()
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _p: _pl(v, 3 if v < 0.01 else (2 if v < 1 else 0))))
        ax.set_xlabel("Rozmiar przesyłanych danych")
        ax.set_ylabel("Względny narzut TTLB względem A2 [%] (skala log.)")
        ax.set_title(f"Amortyzacja narzutu handshake – {link}, bez strat")
    axes[0].legend(ncol=2, frameon=False, loc="lower left")
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig3_dataplane(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    b = res["benchmarks"]
    dp = b["dataplane"]
    base = next(r for r in dp if r["rekey_period_MB"] is None)
    labels = [base["rekey_label"]] + list(dict.fromkeys(r["rekey_label"] for r in dp if r["rekey_period_MB"]))
    fig, (a, bx) = plt.subplots(1, 2, figsize=(13, 5.2), gridspec_kw={"width_ratios": [1.1, 1]})
    x = np.arange(len(labels))
    w = 0.36
    bars = list(a.bar(x[:1], [base["throughput_Gbps"]], w, color="#4682b4", label="AES-256-GCM (bez rotacji)"))
    for i, (kem, col) in enumerate((("ML-KEM-768", "#27ae60"), ("ML-KEM-1024", "#1e8449"))):
        vals = [next(r["throughput_Gbps"] for r in dp if r["kem"] == kem and r["rekey_label"] == lbl)
                for lbl in labels[1:]]
        bars += a.bar(x[1:] + (i - 0.5) * w, vals, w, color=col, label=f"rekeying {kem} (EQRNG)")
    for r in bars:
        v = r.get_height()
        a.text(r.get_x() + r.get_width() / 2, v * 1.01, _pl(v, 2), ha="center", va="bottom", fontsize=7.5)
    otp = next(r for r in b["otp"] if "OTP" in r["cipher"])
    a.axhline(otp["throughput_Gbps"], color="#8e44ad", ls="--", lw=1.3,
              label=f"OTP (E), XOR numpy: {_pl(otp['throughput_Gbps'], 2)} Gb/s")
    a.set_xticks(x, labels)
    a.set_ylabel("Przepustowość szyfrowania [Gb/s]")
    a.set_title(f"(a) AES-256-GCM, strumień {base['stream_MB']:.0f} MB w rekordach 16 KB")
    a.set_ylim(0, max(base["throughput_Gbps"], otp["throughput_Gbps"]) * 1.25)
    a.legend(frameon=False, loc="upper right")

    sg = b["smart_grid"]
    names = ["AES-256-GCM\n(szyfrowanie)", "AES-256-GCM\n(nadawca+odbiorca)", "ML-DSA-65\nSign+Verify",
             "ML-KEM-768 + ML-DSA-65\n+ AES-GCM per ramka"][:len(sg)]
    names = [f"{n}\nramka: {_pl(r['frame_wire_B'], 0)} B{' (> MTU)' if r['frame_wire_B'] > 1500 else ''}"
             if "frame_wire_B" in r else n for n, r in zip(names, sg)]
    med = np.array([r["median_us"] for r in sg])
    p99 = np.array([r["p99_us"] for r in sg])
    y = np.arange(len(sg))
    cols = ["#2e86c1", "#5dade2", "#e67e22", "#cb4335"][:len(sg)]
    bar_h = 0.55
    bx.barh(y, med, bar_h, color=cols, xerr=[np.zeros_like(med), p99 - med], capsize=4, ecolor="black")
    x_left = med.min() / 3
    for yi, m, p, r in zip(y, med, p99, sg):
        text = f"{_pl(m, 2)} µs (p99 {_pl(p, 1)})"
        if r.get("entropy_per_frame_B", 0):
            bx.text(x_left * 1.4, yi - bar_h / 2 - 0.04, text, ha="left", va="bottom", fontsize=7.5)
        else:
            bx.text(p * 1.25, yi, text, va="center", fontsize=7.5)
    bx.axvline(3000, color="red", ls="--", lw=1.3, label="limit IEC 61850: 3 ms")
    bx.set_xscale("log")
    bx.set_yticks(y, names)
    bx.invert_yaxis()
    bx.set_xlim(x_left, 3000 * 40)
    bx.set_xlabel("Opóźnienie ochrony ramki 160 B [µs] (mediana, wąs: p99, skala log.)")
    bx.set_title("(b) Smart Grid: klucz sesji Hybrydy 1 vs PQC per ramka")
    bx.legend(frameon=False, loc="lower right")
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig4_entropy(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    rows = [r for r in res["entropy_budget"]["rows"] if r["level"].startswith("L3")]
    pools = [r["pool"] for r in rows]
    series = [("OTP (1:1)", "otp_volume_B", "#8e44ad"),
              ("Hybryda 1, rekeying co 64 MB", "volume_pfs_64 MB_B", "#82e0aa"),
              ("Hybryda 1, rekeying co 256 MB", "volume_pfs_256 MB_B", "#27ae60"),
              ("Hybryda 1, rekeying co 1 GB", "volume_pfs_1 GB_B", "#145a32")]
    fig, ax = plt.subplots(figsize=(11, 5.6))
    x = np.arange(len(pools))
    w = 0.2
    for i, (lab, key, col) in enumerate(series):
        vals = [r[key] for r in rows]
        bars = ax.bar(x + (i - 1.5) * w, vals, w, color=col, label=lab)
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, v * 1.6, fmt_bytes_pl(v), ha="center", va="bottom",
                    fontsize=7, rotation=90)
    ax.set_yscale("log")
    ax.set_yticks([1024 ** k for k in range(1, 6)], ["1 KB", "1 MB", "1 GB", "1 TB", "1 PB"])
    ax.minorticks_off()
    ax.set_xticks(x, [f"{r['pool']}\n({_pl(r['acquisition_B'], 0)} B, {r['n_streams']} ciąg"
                      f"{'' if r['n_streams'] == 1 else 'i'} tajn{'y' if r['n_streams'] == 1 else 'e'})"
                      for r in rows])
    ax.set_ylabel("Maksymalny wolumen chronionych danych (skala log.)")
    ax.set_title("Dźwignia klucza: wolumen danych z jednej akwizycji IQM Odra 5 (tryb PFS, 96 B na rotację)")
    ax.set_ylim(min(r["otp_volume_B"] for r in rows) / 4, max(r["volume_pfs_1 GB_B"] for r in rows) * 400)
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
    cpu_rows = [dict(r) for r in b["elementary"]]
    cpu_rows += [{"layer": "Handshake", "scheme": f"{r['suite']}: {r['label']}", "operation": "Handshake TLS 1.3",
                  "backend": f"{r['kem_backend']} / {r['sig_backend']}", "rng": r["rng"],
                  **{k: v for k, v in r.items() if k not in ("suite", "label", "rng")}} for r in b["handshake"]]
    write_csv(cpu_rows, target("benchmark_cpu_layers.csv"))
    dp_rows = [dict(r, cipher="AES-256-GCM") for r in b["dataplane"]] + [dict(r) for r in b["otp"]]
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
