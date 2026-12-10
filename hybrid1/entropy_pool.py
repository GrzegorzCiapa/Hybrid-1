"""Modul 1: pula entropii EQRNG z IQM Odra 5 oraz podpiecie jej jako RNG biblioteki liboqs.

Pula sklada sie z jednego lub kilku strumieni tajnych (S_Q2, S_Q3, S_Q4) po kondycjonowaniu
SHA-256 (bloki 512 -> 256 bitow) identycznym z Etapem 2. Odczyt jest sekwencyjny i bez
powtorzen; po wyczerpaniu puli kazdy kolejny odczyt konczy sie bledem (model fail-closed).
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Sequence

import numpy as np

log = logging.getLogger("hybrid1.entropy")


class EntropyExhaustedError(RuntimeError):
    """Pula EQRNG nie zawiera juz wystarczajacej liczby nieuzytych bajtow."""


def load_bit_string(path: Path) -> np.ndarray:
    """Wczytuje plik tekstowy z ciagiem '0'/'1' (biale znaki ignorowane) jako np.uint8."""
    raw = np.frombuffer(Path(path).read_bytes(), dtype=np.uint8)
    valid = (raw == 48) | (raw == 49)
    white = np.isin(raw, (9, 10, 13, 32))
    if np.any(~(valid | white)):
        raise ValueError(f"{path}: plik zawiera znaki inne niz '0', '1' i biale znaki")
    return (raw[valid] - 48).astype(np.uint8)


def sha256_condition(bits: np.ndarray) -> bytes:
    """Kondycjoner z Etapu 2: kazde pelne 512 bitow (MSB-first) -> SHA-256 (256 bitow)."""
    nblocks = len(bits) // 512
    blocks = np.packbits(bits[: nblocks * 512]).reshape(nblocks, 64)
    return b"".join(hashlib.sha256(row.tobytes()).digest() for row in blocks)


@dataclass(frozen=True)
class PoolSegment:
    label: str
    source: str
    n_bytes: int
    sha256: str
    raw_bits: int | None


def _load_segment(path: Path) -> tuple[bytes, PoolSegment]:
    path = Path(path)
    if path.suffix.lower() == ".bin":
        data, raw_bits = path.read_bytes(), None
    elif path.suffix.lower() == ".txt":
        bits = load_bit_string(path)
        data, raw_bits = sha256_condition(bits), int(len(bits))
    else:
        raise ValueError(f"{path}: obslugiwane sa tylko pliki .bin (po kondycjonowaniu) i .txt (surowe S_Q)")
    seg = PoolSegment(path.stem, str(path), len(data), hashlib.sha256(data).hexdigest(), raw_bits)
    return data, seg


class EQRNGEntropyPool:
    """Sekwencyjna, jednorazowa pula bajtow EQRNG."""

    def __init__(self, path: Path | Sequence[Path], name: str, allow_wrap: bool = False):
        paths = [Path(path)] if isinstance(path, (str, os.PathLike)) else [Path(p) for p in path]
        if not paths:
            raise ValueError("Pula wymaga co najmniej jednego pliku zrodlowego")
        chunks, segments = [], []
        for p in paths:
            data, seg = _load_segment(p)
            chunks.append(data)
            segments.append(seg)
        self._init(b"".join(chunks), segments, name, allow_wrap)

    @classmethod
    def from_bytes(cls, data: bytes, name: str, allow_wrap: bool = False) -> "EQRNGEntropyPool":
        pool = cls.__new__(cls)
        seg = PoolSegment(name, "<pamiec>", len(data), hashlib.sha256(data).hexdigest(), None)
        pool._init(bytes(data), [seg], name, allow_wrap)
        return pool

    def _init(self, data: bytes, segments: list[PoolSegment], name: str, allow_wrap: bool) -> None:
        if len({s.sha256 for s in segments}) != len(segments):
            raise ValueError(f"[{name}] co najmniej dwa strumienie puli sa identyczne")
        if not data:
            raise ValueError(f"[{name}] pula jest pusta")

        self.name = name
        self.allow_wrap = allow_wrap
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
        log.info("[EQRNG:%s] wczytano %d B z %d strumieni (SHA-256 puli %s...)",
                 name, self.size, len(segments), self.sha256[:16])

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def bytes_remaining(self) -> int:
        return self.size - self._offset

    def _advance(self, n: int) -> int:
        if n < 0:
            raise ValueError("n_bytes musi byc nieujemne")
        if self._offset + n > self.size:
            if not self.allow_wrap or n > self.size:
                raise EntropyExhaustedError(
                    f"[EQRNG:{self.name}] zadano {n} B, pozostalo {self.bytes_remaining} B "
                    f"(zuzyto {self.bytes_consumed} B w {self.calls_count} wywolaniach)")
            self.wrap_count += 1
            log.warning("[EQRNG:%s] ZAWIJANIE puli (allow_wrap=True) - material klucza zostanie powtorzony!",
                        self.name)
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
        """Cofa offset puli. Dopuszczalne wylacznie w powtarzalnych benchmarkach i testach determinizmu."""
        if not 0 <= offset <= self.size:
            raise ValueError("offset poza pula")
        self.reset_count += 1
        first = reason not in self._reset_reasons
        self._reset_reasons[reason] = self._reset_reasons.get(reason, 0) + 1
        log.log(logging.WARNING if first else logging.DEBUG,
                "[EQRNG:%s] RESET offsetu %d -> %d (powod: %s, #%d). Bajty puli beda POWTORNIE "
                "uzyte - tryb niedopuszczalny produkcyjnie.",
                self.name, self._offset, offset, reason, self._reset_reasons[reason])
        self._offset = offset

    def stats(self) -> dict:
        return {
            "name": self.name,
            "size_bytes": self.size,
            "sha256": self.sha256,
            "segments": [s.__dict__ for s in self.segments],
            "offset": self._offset,
            "bytes_remaining": self.bytes_remaining,
            "bytes_consumed_total": self.bytes_consumed,
            "calls_count": self.calls_count,
            "reset_count": self.reset_count,
            "reset_reasons": dict(self._reset_reasons),
            "wrap_count": self.wrap_count,
            "allow_wrap": self.allow_wrap,
        }

    def __repr__(self) -> str:
        return (f"EQRNGEntropyPool({self.name!r}, size={self.size}, offset={self._offset}, "
                f"calls={self.calls_count})")


# Integracja z liboqs (ctypes)

OQS_RAND_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)


class _UrandomCallbackSource:
    def __repr__(self) -> str:
        return "os.urandom (callback)"


URANDOM_CALLBACK = _UrandomCallbackSource()
"""Identyfikator zrodla: os.urandom podawany do liboqs przez ten sam callback co pula EQRNG."""

_native = None
_active_hook: "OQSRandomHook | None" = None


def liboqs_native() -> ctypes.CDLL:
    """Uchwyt do tej samej instancji liboqs, ktorej uzywa liboqs-python (wspolny stan RNG)."""
    global _native
    if _native is None:
        import oqs  # noqa: F401  (inicjalizuje i laduje liboqs)
        from oqs import oqs as _oqs_mod
        lib = _oqs_mod.native() if hasattr(_oqs_mod, "native") else _oqs_mod._liboqs
        lib.OQS_randombytes_custom_algorithm.argtypes = [OQS_RAND_CALLBACK]
        lib.OQS_randombytes_custom_algorithm.restype = None
        lib.OQS_randombytes_switch_algorithm.argtypes = [ctypes.c_char_p]
        lib.OQS_randombytes_switch_algorithm.restype = ctypes.c_int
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
        # Wyjatek nie moze przejsc przez granice C: bufor jest zerowany, a blad zglaszany po powrocie.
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
        """Wywolywane po kazdej operacji liboqs: wynik operacji z wyczerpanej puli jest odrzucany."""
        if self.error is not None:
            exc, self.error = self.error, None
            if isinstance(exc, EntropyExhaustedError):
                raise EntropyExhaustedError(f"{exc} - wynik operacji liboqs odrzucony (fail-closed)") from exc
            raise RuntimeError(f"Blad callbacku RNG [{self.label}]") from exc

    @contextmanager
    def trace(self) -> Iterator[list[int]]:
        """Rejestruje rozmiary kolejnych wywolan randombytes() wykonanych przez liboqs."""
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
    """Ten sam mechanizm callbacku, ale zrodlem jest os.urandom (izolacja kosztu samego callbacku)."""
    def fill(address: int, n: int) -> None:
        ctypes.memmove(address, os.urandom(n), n)

    hook = OQSRandomHook("os.urandom-callback", fill, URANDOM_CALLBACK)
    with _custom_oqs_rng(hook) as h:
        yield h


def liboqs_info() -> dict:
    """Status natywnego liboqs: sciezka biblioteki, wersje, algorytmy i eksportowane symbole RNG."""
    import oqs

    lib = liboqs_native()
    wanted_kem = ["ML-KEM-768", "ML-KEM-1024"]
    wanted_sig = ["ML-DSA-65", "ML-DSA-87"]
    kems, sigs = oqs.get_enabled_kem_mechanisms(), oqs.get_enabled_sig_mechanisms()
    return {
        "library_path": getattr(lib, "_name", None),
        "liboqs_version": oqs.oqs_version(),
        "liboqs_python_version": oqs.oqs_python_version(),
        "kem_supported": {a: a in kems for a in wanted_kem},
        "sig_supported": {a: a in sigs for a in wanted_sig},
        "symbols": {s: hasattr(lib, s) for s in
                    ("OQS_randombytes_custom_algorithm", "OQS_randombytes_switch_algorithm")},
    }
