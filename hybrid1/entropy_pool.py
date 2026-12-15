"""Modul 1: pula entropii EQRNG v2 z IQM Odra 5, weryfikacja manifestow i hak RNG biblioteki liboqs.

Pule v2 (kampanie A_3q, C_4q, B_5q z 14.12.2026) zawieraja klucze kondycjonowane (jawne dane
testowe): wyjscia SHA-256 (bloki 512 -> 256 bitow) ze strumieni prywatnych S_priv_1..k
z losowanymi rolami kubitow. Odczyt jest sekwencyjny i bez powtorzen (model fail-closed);
cofanie offsetu (reset) jest domyslnie zablokowane i wymaga jawnej flagi allow_replay=True.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Sequence

import numpy as np

log = logging.getLogger("hybrid1.entropy")

BASE_REPO_DIR = Path(__file__).resolve().parent.parent

SP800_90B_MCV_DISCLAIMER = (
    "Estymator MCV (NIST SP 800-90B sekcja 6.3.1) wyznacza wylacznie oszacowanie gorne min-entropii "
    "(pierwszy krok oceny zrodel non-IID) i nie zastepuje pelnej baterii 10 estymatorow SP 800-90B. "
    "Kondycjonowanie SHA-256 (512 -> 256 bitow) nie dowodzi pelnej entropii na wyjsciu; zgodnie z "
    "SP 800-90B sekcja 3.1.5.1.2 wymaga co najmniej 256 + 64 = 320 bitow min-entropii w kazdym "
    "bloku wejsciowym 512 b. Pliki pul stanowia jawne dane testowe (operator QPU zna surowe wyniki)."
)


class EntropyExhaustedError(RuntimeError):
    """Pula EQRNG nie zawiera juz wystarczajacej liczby nieuzytych bajtow."""


def sanitize_repo_path(path: str | Path | None, base_dir: Path | None = None) -> str | None:
    """Zamienia sciezki lokalne na wzgledne wzgledem repozytorium lub symboliczne (%USERPROFILE%)."""
    if path is None:
        return None
    raw_str = str(path)
    base = (base_dir or BASE_REPO_DIR).resolve()
    try:
        p_res = Path(raw_str).resolve()
        rel = p_res.relative_to(base)
        return rel.as_posix()
    except Exception:  # noqa: BLE001
        pass
    home_str = str(Path.home())
    if home_str and raw_str.lower().startswith(home_str.lower()):
        suffix = raw_str[len(home_str):].lstrip("\\/")
        return f"%USERPROFILE%/{suffix.replace(chr(92), '/')}"
    if "users" in raw_str.lower():
        return Path(raw_str).name
    return raw_str.replace("\\", "/")


def load_bit_string(path: Path) -> np.ndarray:
    """Wczytuje plik tekstowy z ciagiem '0'/'1' (biale znaki ignorowane) jako np.uint8."""
    raw = np.frombuffer(Path(path).read_bytes(), dtype=np.uint8)
    valid = (raw == 48) | (raw == 49)
    white = np.isin(raw, (9, 10, 13, 32))
    if np.any(~(valid | white)):
        raise ValueError(f"{path}: plik zawiera znaki inne niz '0', '1' i biale znaki")
    return (raw[valid] - 48).astype(np.uint8)


def sha256_condition(bits: np.ndarray) -> tuple[bytes, int]:
    """Kondycjoner SHA-256: kazde pelne 512 bitow (MSB-first) -> 256 bitow + liczba odrzuconych bitow."""
    nblocks = len(bits) // 512
    discarded = int(len(bits) - nblocks * 512)
    blocks = np.packbits(bits[: nblocks * 512]).reshape(nblocks, 64)
    return b"".join(hashlib.sha256(row.tobytes()).digest() for row in blocks), discarded


def verify_pool_manifest(bin_path: Path, manifest_path: Path) -> dict:
    """Twarda weryfikacja pliku puli EQRNG v2 wzgledem jego manifestu JSON (rozmiar, SHA-256, strumienie)."""
    bin_path = Path(bin_path)
    manifest_path = Path(manifest_path)
    if not bin_path.exists():
        raise FileNotFoundError(f"Brak pliku binarnego puli: {bin_path}")
    if not manifest_path.exists():
        raise FileNotFoundError(f"Brak pliku manifestu puli: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw = bin_path.read_bytes()
    actual_bytes = len(raw)
    actual_sha256 = hashlib.sha256(raw).hexdigest()

    expected_bytes = int(manifest["bytes"])
    expected_sha256 = str(manifest["sha256_of_file"]).lower()
    if actual_bytes != expected_bytes:
        raise ValueError(
            f"Niezgodnosc rozmiaru puli {bin_path.name}: plik={actual_bytes} B, manifest={expected_bytes} B"
        )
    if actual_sha256 != expected_sha256:
        raise ValueError(
            f"Niezgodnosc SHA-256 puli {bin_path.name}: plik={actual_sha256}, manifest={expected_sha256}"
        )

    streams_out = []
    sum_stream_bytes = 0
    discarded_total = 0
    for s in manifest.get("streams", []):
        in_bits = int(s["input_bits"])
        blocks_512 = int(s["blocks_512"])
        out_bytes = int(s["output_bytes"])
        disc = in_bits - 512 * blocks_512
        if disc < 0 or blocks_512 * 32 != out_bytes:
            raise ValueError(f"Niespojne metadane strumienia {s.get('stream')} w {manifest_path.name}")
        sum_stream_bytes += out_bytes
        discarded_total += disc
        streams_out.append({
            "stream": s["stream"],
            "input_bits": in_bits,
            "blocks_512": blocks_512,
            "output_bytes": out_bytes,
            "discarded_bits": disc,
        })

    if sum_stream_bytes != actual_bytes:
        raise ValueError(
            f"Suma output_bytes strumieni ({sum_stream_bytes} B) != rozmiar pliku ({actual_bytes} B)"
        )

    return {
        "file": manifest["file"],
        "manifest_file": manifest_path.name,
        "bytes": actual_bytes,
        "sha256_of_file": actual_sha256,
        "manifest_verified": True,
        "n_streams": len(streams_out),
        "streams": streams_out,
        "discarded_bits": discarded_total,
        "discarded_bits_per_stream": {s["stream"]: s["discarded_bits"] for s in streams_out},
        "order": manifest.get("order", ""),
        "description": manifest.get("description", ""),
    }


def extract_headline_metrics(headline_path: Path, campaign: str, streams: list[dict]) -> dict:
    """Wczytuje czasy akwizycji, szybkosci generacji oraz estymacje MCV H_min z Data/headline.json."""
    headline_path = Path(headline_path)
    if not headline_path.exists():
        raise FileNotFoundError(f"Brak pliku headline.json: {headline_path}")
    hl = json.loads(headline_path.read_text(encoding="utf-8"))
    campaigns = hl.get("campaigns", {})
    if campaign not in campaigns:
        raise KeyError(f"Brak kampanii {campaign!r} w {headline_path.name}")

    camp_obj = campaigns[campaign]
    kv = {item["key"]: item["value"] for item in camp_obj.get("values", [])}

    pool_bytes = int(kv["pool_bytes"])
    pool_bits = pool_bytes * 8
    wall_s = float(kv["wall_clock_s"])
    server_s = float(kv["server_execution_total_s"])
    req_bps = float(kv.get("required_bits_per_s", 894.0696716308594))

    bps_wall = float(kv.get("pool_bits_per_s_wall", pool_bits / wall_s))
    bytes_ps_wall = pool_bytes / wall_s
    bps_server = pool_bits / server_s
    bytes_ps_server = pool_bytes / server_s

    # Obsluga ewentualnych wariantow eq_only, jesli obecne w pliku
    eq_wall_s = float(kv["wall_clock_eq_only_s"]) if "wall_clock_eq_only_s" in kv else None
    eq_server_s = float(kv["server_execution_eq_only_s"]) if "server_execution_eq_only_s" in kv else None
    bps_eq_wall = (pool_bits / eq_wall_s) if eq_wall_s else None
    bps_eq_server = (pool_bits / eq_server_s) if eq_server_s else None

    # 10 Gb/s przy rotacji PFS co 1 GiB zuzywa 96 B (768 b) na 1 GiB (8 589 934 592 b)
    gib_bits = (1024 ** 3) * 8
    pfs_rot_bits = 96 * 8
    max_link_gbps_wall = (bps_wall / pfs_rot_bits) * gib_bits / 1e9
    max_link_gbps_server = (bps_server / pfs_rot_bits) * gib_bits / 1e9

    hmin_streams = []
    for s in streams:
        sname = s["stream"]
        h_key = f"Hmin_MCV_{sname}"
        if h_key not in kv:
            raise KeyError(f"Brak klucza {h_key} w kampanii {campaign}")
        h_bit = float(kv[h_key])
        h_blk = 512.0 * h_bit
        ones_key = f"ones_{sname}"
        rej_key = f"block12000_rejected_{sname}"
        hmin_streams.append({
            "stream": sname,
            "hmin_mcv_per_bit": h_bit,
            "hmin_mcv_per_512b_block": h_blk,
            "meets_320b_threshold": bool(h_blk >= 320.0),
            "ones_fraction": float(kv[ones_key]) if ones_key in kv else None,
            "block12000_rejected": int(kv[rej_key]) if rej_key in kv else None,
        })

    min_h_bit = min(x["hmin_mcv_per_bit"] for x in hmin_streams)
    min_h_blk = min(x["hmin_mcv_per_512b_block"] for x in hmin_streams)

    return {
        "campaign": campaign,
        "generated_utc": camp_obj.get("meta", {}).get("generated_utc"),
        "batches_ok": int(kv["batches_ok"]),
        "batches_planned": int(kv["batches_planned"]),
        "batches_with_calibration_change": int(kv.get("batches_with_calibration_change", 0)),
        "qber_total": float(kv["qber_total"]),
        "timing": {
            "wall_clock_s": wall_s,
            "server_execution_total_s": server_s,
            "eq_only_wall_clock_s": eq_wall_s,
            "eq_only_server_execution_s": eq_server_s,
            "pool_bits_per_s_wall": bps_wall,
            "pool_bytes_per_s_wall": bytes_ps_wall,
            "pool_bits_per_s_server": bps_server,
            "pool_bytes_per_s_server": bytes_ps_server,
            "pool_bits_per_s_eq_only_wall": bps_eq_wall,
            "pool_bits_per_s_eq_only_server": bps_eq_server,
            "required_bits_per_s_10g_1gib_pfs": req_bps,
            "meets_10g_1gib_pfs_wall": bool(bps_wall >= req_bps),
            "meets_10g_1gib_pfs_server": bool(bps_server >= req_bps),
            "rate_ratio_vs_required_wall": bps_wall / req_bps,
            "rate_ratio_vs_required_server": bps_server / req_bps,
            "max_sustained_link_Gbps_wall": max_link_gbps_wall,
            "max_sustained_link_Gbps_server": max_link_gbps_server,
            "timing_scope_note": (
                "wall_clock_s obejmuje cala kampanie z obwodami kontrolnymi/kalibracyjnymi i komunikacja HTTP; "
                "server_execution_total_s oznacza czysty czas wykonania zadan po stronie serwera QPU Odra 5."
            ),
        },
        "min_entropy_sp800_90b_mcv": {
            "estimator": "Most Common Value (NIST SP 800-90B 6.3.1)",
            "streams": hmin_streams,
            "min_hmin_per_bit": min_h_bit,
            "min_hmin_per_512b_block": min_h_blk,
            "sp800_90b_sha256_full_entropy_threshold_bits": 320.0,
            "all_streams_512_hmin_ge_320": bool(all(x["meets_320b_threshold"] for x in hmin_streams)),
            "disclaimer": SP800_90B_MCV_DISCLAIMER,
        },
        "source": "measured",
    }


@dataclass(frozen=True)
class PoolSegment:
    label: str
    source: str
    n_bytes: int
    sha256: str
    raw_bits: int | None
    discarded_bits: int | None = None


def _load_segment(path: Path, base_dir: Path | None = None,
                  manifest_info: dict | None = None) -> tuple[bytes, PoolSegment]:
    path = Path(path)
    rel_src = sanitize_repo_path(path, base_dir) or path.name
    if path.suffix.lower() == ".bin":
        data = path.read_bytes()
        if manifest_info is not None:
            raw_bits = sum(int(s["input_bits"]) for s in manifest_info.get("streams", []))
            disc_bits = int(manifest_info["discarded_bits"])
        else:
            raw_bits, disc_bits = None, None
    elif path.suffix.lower() == ".txt":
        bits = load_bit_string(path)
        data, disc_bits = sha256_condition(bits)
        raw_bits = int(len(bits))
    else:
        raise ValueError(f"{rel_src}: obslugiwane sa tylko pliki .bin i .txt")
    seg = PoolSegment(path.stem, rel_src, len(data), hashlib.sha256(data).hexdigest(), raw_bits, disc_bits)
    return data, seg


class EQRNGEntropyPool:
    """Sekwencyjna, jednorazowa pula bajtow EQRNG w modelu fail-closed."""

    def __init__(
        self,
        path: Path | Sequence[Path],
        name: str,
        allow_wrap: bool = False,
        *,
        allow_replay: bool = False,
        manifest_info: dict | None = None,
        headline_info: dict | None = None,
        base_dir: Path | None = None,
    ):
        paths = [Path(path)] if isinstance(path, (str, os.PathLike)) else [Path(p) for p in path]
        if not paths:
            raise ValueError("Pula wymaga co najmniej jednego pliku zrodlowego")
        chunks, segments = [], []
        for idx, p in enumerate(paths):
            m_info = manifest_info if (idx == 0 and len(paths) == 1) else None
            data, seg = _load_segment(p, base_dir=base_dir, manifest_info=m_info)
            chunks.append(data)
            segments.append(seg)
        self._init(
            b"".join(chunks),
            segments,
            name,
            allow_wrap=allow_wrap,
            allow_replay=allow_replay,
            manifest_info=manifest_info,
            headline_info=headline_info,
        )

    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        name: str,
        allow_wrap: bool = False,
        *,
        allow_replay: bool = False,
        source_label: str = "<pamiec>",
    ) -> "EQRNGEntropyPool":
        pool = cls.__new__(cls)
        seg = PoolSegment(name, source_label, len(data), hashlib.sha256(data).hexdigest(), None, None)
        pool._init(bytes(data), [seg], name, allow_wrap=allow_wrap, allow_replay=allow_replay)
        return pool

    def slice_subpool(
        self,
        start: int,
        length: int,
        name: str,
        *,
        allow_replay: bool = False,
    ) -> "EQRNGEntropyPool":
        """Wydziela rozlaczny wycinek bajtow puli jako niezalezny obiekt EQRNGEntropyPool."""
        if start < 0 or length <= 0 or start + length > self.size:
            raise ValueError(f"Niepoprawny zakres wycinka [{start}, {start + length}) dla puli {self.size} B")
        sub_bytes = bytes(self._view[start:start + length])
        src = f"{self.segments[0].source}[{start}:{start + length}]"
        return EQRNGEntropyPool.from_bytes(sub_bytes, name, allow_replay=allow_replay, source_label=src)

    def _init(
        self,
        data: bytes,
        segments: list[PoolSegment],
        name: str,
        *,
        allow_wrap: bool,
        allow_replay: bool,
        manifest_info: dict | None = None,
        headline_info: dict | None = None,
    ) -> None:
        if len({s.sha256 for s in segments}) != len(segments):
            raise ValueError(f"[{name}] co najmniej dwa segmenty puli sa identyczne")
        if not data:
            raise ValueError(f"[{name}] pula jest pusta")

        self.name = name
        self.allow_wrap = allow_wrap
        self.allow_replay = allow_replay
        self.manifest_info = manifest_info
        self.headline_info = headline_info
        self.segments: tuple[PoolSegment, ...] = tuple(segments)
        self.size = len(data)
        self.sha256 = hashlib.sha256(data).hexdigest()
        self._buf = (ctypes.c_uint8 * self.size).from_buffer_copy(data)
        self._addr = ctypes.addressof(self._buf)
        self._view = memoryview(self._buf).cast("B")
        self._offset = 0
        self.bytes_consumed = 0
        self.calls_count = 0
        self.reset_count = 0
        self.wrap_count = 0
        self._reset_reasons: dict[str, int] = {}
        n_streams = manifest_info["n_streams"] if manifest_info else len(segments)
        log.info(
            "[EQRNG:%s] wczytano %d B (%d strumieni prywatnych, SHA-256 %s..., allow_replay=%s)",
            name, self.size, n_streams, self.sha256[:16], self.allow_replay,
        )

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def bytes_remaining(self) -> int:
        return self.size - self._offset

    @property
    def discarded_bits(self) -> int | None:
        if self.manifest_info is not None:
            return int(self.manifest_info["discarded_bits"])
        vals = [s.discarded_bits for s in self.segments if s.discarded_bits is not None]
        return sum(vals) if vals else None

    def _advance(self, n: int) -> int:
        if n < 0:
            raise ValueError("n_bytes musi byc nieujemne")
        if self._offset + n > self.size:
            if not self.allow_wrap or not self.allow_replay or n > self.size:
                raise EntropyExhaustedError(
                    f"[EQRNG:{self.name}] zadano {n} B, pozostalo {self.bytes_remaining} B "
                    f"(zuzyto {self.bytes_consumed} B w {self.calls_count} wywolaniach)"
                )
            self.wrap_count += 1
            log.warning("[EQRNG:%s] ZAWIJANIE puli (allow_wrap=True) - material klucza powtorzony!", self.name)
            self._offset = 0
        start = self._offset
        self._offset += n
        self.bytes_consumed += n
        self.calls_count += 1
        return start

    def read(self, n_bytes: int) -> bytes:
        start = self._advance(n_bytes)
        return bytes(self._view[start:start + n_bytes])

    def read_into(self, address: int, n_bytes: int) -> None:
        """Kopiuje kolejne n_bytes bezposrednio pod adres pamieci C (sciezka callbacku liboqs)."""
        start = self._advance(n_bytes)
        ctypes.memmove(address, self._addr + start, n_bytes)

    def peek(self, offset: int, n_bytes: int) -> bytes:
        """Podglad bez konsumpcji - wylacznie dla testow weryfikacyjnych."""
        if offset < 0 or offset + n_bytes > self.size:
            raise ValueError("zakres poza pula")
        return bytes(self._view[offset:offset + n_bytes])

    def snapshot(self) -> int:
        return self._offset

    def reset(self, offset: int = 0, *, reason: str = "benchmark") -> None:
        """Cofa offset puli. Zablokowane domyslnie - wymaga utworzenia puli z allow_replay=True."""
        if not self.allow_replay:
            raise RuntimeError(
                f"[EQRNG:{self.name}] reset() jest zablokowany w trybie jednorazowym (allow_replay=False). "
                "Tryb replay jest dopuszczalny wylacznie w jawnie oznaczonych pulach benchmarkowych."
            )
        if not 0 <= offset <= self.size:
            raise ValueError("offset poza pula")
        self.reset_count += 1
        first = reason not in self._reset_reasons
        self._reset_reasons[reason] = self._reset_reasons.get(reason, 0) + 1
        log.log(
            logging.WARNING if first else logging.DEBUG,
            "[EQRNG:%s] RESET offsetu %d -> %d (powod: %s, #%d, allow_replay=True).",
            self.name, self._offset, offset, reason, self._reset_reasons[reason],
        )
        self._offset = offset

    def stats(self) -> dict:
        out = {
            "name": self.name,
            "size_bytes": self.size,
            "sha256": self.sha256,
            "segments": [s.__dict__ for s in self.segments],
            "discarded_bits": self.discarded_bits,
            "offset": self._offset,
            "bytes_remaining": self.bytes_remaining,
            "bytes_consumed_total": self.bytes_consumed,
            "calls_count": self.calls_count,
            "reset_count": self.reset_count,
            "reset_reasons": dict(self._reset_reasons),
            "wrap_count": self.wrap_count,
            "allow_wrap": self.allow_wrap,
            "allow_replay": self.allow_replay,
            "reproducible_benchmark_mode": self.allow_replay,
        }
        if self.manifest_info is not None:
            out["manifest"] = self.manifest_info
        if self.headline_info is not None:
            out["headline"] = self.headline_info
        return out

    def __repr__(self) -> str:
        return (
            f"EQRNGEntropyPool({self.name!r}, size={self.size}, offset={self._offset}, "
            f"calls={self.calls_count}, allow_replay={self.allow_replay})"
        )


# Integracja z liboqs (ctypes)

OQS_RAND_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)


class _UrandomCallbackSource:
    def __repr__(self) -> str:
        return "os.urandom (callback)"


URANDOM_CALLBACK = _UrandomCallbackSource()

_native = None
_active_hook: "OQSRandomHook | None" = None

# Zgodnie z enum OQS_CPU_EXT w liboqs (oqs/common.h)
_OQS_CPU_EXT_IDS = {
    "ADX": 1,
    "AES": 2,
    "AVX": 3,
    "AVX2": 4,
    "AVX512": 5,
    "BMI1": 6,
    "BMI2": 7,
    "PCLMULQDQ": 8,
    "VPCLMULQDQ": 9,
    "POPCNT": 10,
    "SSE": 11,
    "SSE2": 12,
    "SSE3": 13,
}


def liboqs_native() -> ctypes.CDLL:
    """Uchwyt do tej samej instancji liboqs, ktorej uzywa liboqs-python (wspolny stan RNG)."""
    global _native
    if _native is None:
        import oqs  # noqa: F401
        from oqs import oqs as _oqs_mod

        lib = _oqs_mod.native() if hasattr(_oqs_mod, "native") else _oqs_mod._liboqs
        lib.OQS_randombytes_custom_algorithm.argtypes = [OQS_RAND_CALLBACK]
        lib.OQS_randombytes_custom_algorithm.restype = None
        lib.OQS_randombytes_switch_algorithm.argtypes = [ctypes.c_char_p]
        lib.OQS_randombytes_switch_algorithm.restype = ctypes.c_int
        if hasattr(lib, "OQS_CPU_has_extension"):
            lib.OQS_CPU_has_extension.argtypes = [ctypes.c_int]
            lib.OQS_CPU_has_extension.restype = ctypes.c_int
        _native = lib
    return _native


def active_hook() -> "OQSRandomHook | None":
    return _active_hook


class OQSRandomHook:
    """Stan aktywnego callbacku RNG liboqs: zrodlo bajtow, rejestr zadan i flaga bledu."""

    def __init__(self, label: str, fill: Callable[[int, int], None], source: object):
        self.label = label
        self.source = source
        self._fill = fill
        self.error: BaseException | None = None
        self.requests: list[int] | None = None
        self.c_callback = OQS_RAND_CALLBACK(self._callback)

    def _callback(self, buf, n) -> None:
        address = ctypes.cast(buf, ctypes.c_void_p).value
        try:
            if self.requests is not None:
                self.requests.append(n)
            self._fill(address, n)
        except BaseException as exc:  # noqa: BLE001
            ctypes.memset(address, 0, n)
            if self.error is None:
                self.error = exc

    def check(self) -> None:
        if self.error is not None:
            exc, self.error = self.error, None
            if isinstance(exc, EntropyExhaustedError):
                raise EntropyExhaustedError(f"{exc} - wynik operacji liboqs odrzucony (fail-closed)") from exc
            raise RuntimeError(f"Blad callbacku RNG [{self.label}]") from exc

    @contextmanager
    def trace(self) -> Iterator[list[int]]:
        self.requests = []
        try:
            yield self.requests
        finally:
            self.requests = None


@contextmanager
def _custom_oqs_rng(hook: OQSRandomHook) -> Iterator[OQSRandomHook]:
    global _active_hook
    if _active_hook is not None:
        raise RuntimeError(f"Inny callback RNG liboqs jest juz aktywny: {_active_hook.label}")
    lib = liboqs_native()
    lib.OQS_randombytes_custom_algorithm(hook.c_callback)
    _active_hook = hook
    try:
        yield hook
        hook.check()
    finally:
        _active_hook = None
        rc = lib.OQS_randombytes_switch_algorithm(b"system")
        if rc != 0:
            raise RuntimeError("OQS_randombytes_switch_algorithm('system') nie powiodlo sie")


@contextmanager
def eqrng_as_oqs_rng(pool: EQRNGEntropyPool) -> Iterator[OQSRandomHook]:
    """Podmienia RNG liboqs na pule EQRNG; po wyjsciu zawsze przywraca RNG systemowy."""
    hook = OQSRandomHook(f"EQRNG:{pool.name}", pool.read_into, pool)
    with _custom_oqs_rng(hook) as h:
        yield h


@contextmanager
def urandom_as_oqs_rng() -> Iterator[OQSRandomHook]:
    """Ten sam mechanizm callbacku, ale zrodlem jest os.urandom (izolacja kosztu callbacku)."""
    def fill(address: int, n: int) -> None:
        ctypes.memmove(address, os.urandom(n), n)

    hook = OQSRandomHook("os.urandom-callback", fill, URANDOM_CALLBACK)
    with _custom_oqs_rng(hook) as h:
        yield h


def liboqs_info() -> dict:
    """Programowy odczyt stanu natywnego liboqs: wersje, wlaczone algorytmy, symbole i detekcja CPU."""
    import oqs

    lib = liboqs_native()
    wanted_kem = ["ML-KEM-768", "ML-KEM-1024"]
    wanted_sig = ["ML-DSA-65", "ML-DSA-87"]
    kems = list(oqs.get_enabled_kem_mechanisms())
    sigs = list(oqs.get_enabled_sig_mechanisms())

    cpu_exts = {}
    if hasattr(lib, "OQS_CPU_has_extension"):
        cpu_exts = {name: bool(lib.OQS_CPU_has_extension(idx)) for name, idx in _OQS_CPU_EXT_IDS.items()}

    raw_lib_path = getattr(lib, "_name", None)
    return {
        "library_path": sanitize_repo_path(raw_lib_path),
        "library_filename": Path(raw_lib_path).name if raw_lib_path else None,
        "liboqs_version": oqs.oqs_version(),
        "liboqs_python_version": oqs.oqs_python_version(),
        "enabled_kem_count": len(kems),
        "enabled_sig_count": len(sigs),
        "enabled_kems": kems,
        "enabled_sigs": sigs,
        "is_minimal_build": (len(kems) <= 4 and len(sigs) <= 4),
        "kem_supported": {a: a in kems for a in wanted_kem},
        "sig_supported": {a: a in sigs for a in wanted_sig},
        "oqs_runtime_cpu_extensions": cpu_exts,
        "symbols": {
            s: hasattr(lib, s)
            for s in ("OQS_randombytes_custom_algorithm", "OQS_randombytes_switch_algorithm", "OQS_CPU_has_extension")
        },
    }
