"""Modul 2: schematy referencyjne, Hybryda 1 oraz dowod wstrzykniecia entropii EQRNG.

Wszystkie prymitywy sa natywne: klasyczne i AEAD/HKDF z `cryptography` (OpenSSL), PQC z liboqs
(z kontrola krzyzowa ML-KEM/ML-DSA z OpenSSL 3.5). Warstwy:
  1. wymiana klucza (interfejs KEM; ECDH opakowane jako KEM: Encaps = efemeryczny klucz + ECDH),
  2. podpisy cyfrowe,
  3. pelne zestawy sesyjne (handshake TLS 1.3 + HKDF-SHA256 + AES-256-GCM) oraz OTP.
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Callable, ContextManager

import numpy as np
import oqs
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from .entropy_pool import (
    URANDOM_CALLBACK,
    EntropyExhaustedError,
    EQRNGEntropyPool,
    active_hook,
    eqrng_as_oqs_rng,
    urandom_as_oqs_rng,
)

log = logging.getLogger("hybrid1.crypto")

_SHA256 = hashes.SHA256()


def _source_label(source: object) -> str:
    if source is None:
        return "os.urandom"
    if source is URANDOM_CALLBACK:
        return "os.urandom (callback)"
    return f"EQRNG {source.name}"


def rng_context(source: object) -> ContextManager:
    """Kontekst RNG liboqs odpowiadajacy zrodlu: system, callback os.urandom lub pula EQRNG."""
    if source is None:
        return nullcontext()
    if source is URANDOM_CALLBACK:
        return urandom_as_oqs_rng()
    return eqrng_as_oqs_rng(source)


class _RNGGuard:
    """Blokuje ciche przelaczenie zrodla: wariant EQRNG nie moze pobrac bajtow z RNG systemowego i odwrotnie."""

    rng_source: object = None
    name: str = ""

    def _pre(self) -> None:
        hook = active_hook()
        current = hook.source if hook is not None else None
        if current is not self.rng_source:
            raise RuntimeError(f"{self.name}: oczekiwane zrodlo RNG {_source_label(self.rng_source)}, "
                               f"aktywne {_source_label(current)}")

    def _post(self) -> None:
        if self.rng_source is not None:
            active_hook().check()


# Harmonogram kluczy TLS 1.3 (RFC 8446 7.1) i ochrona rekordow (RFC 8446 5.3 / RFC 5116)

def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    return HKDFExpand(_SHA256, length, info).derive(secret)


_EARLY_SECRET = HKDF.extract(_SHA256, b"\x00" * 32, b"\x00" * 32)
_DERIVED_SALT = hkdf_expand_label(_EARLY_SECRET, b"derived", hashlib.sha256(b"").digest(), 32)


@dataclass(frozen=True)
class TrafficKeys:
    key: bytes
    iv: bytes
    finished_key: bytes


def tls13_traffic_keys(shared_secret: bytes, transcript_hash: bytes,
                       label: bytes = b"s hs traffic") -> TrafficKeys:
    """HKDF-SHA256: wspolny sekret (dowolnej dlugosci, np. ss_ML-KEM || ss_X25519) -> klucz i IV AES-256-GCM."""
    handshake_secret = HKDF.extract(_SHA256, _DERIVED_SALT, shared_secret)
    traffic = hkdf_expand_label(handshake_secret, label, transcript_hash, 32)
    return TrafficKeys(
        key=hkdf_expand_label(traffic, b"key", b"", 32),
        iv=hkdf_expand_label(traffic, b"iv", b"", 12),
        finished_key=hkdf_expand_label(traffic, b"finished", b"", 32),
    )


class RecordProtector:
    """AES-256-GCM z nonce = IV XOR numer sekwencyjny (bez zuzycia entropii na nonce)."""

    MAX_SEQ = 2 ** 64 - 1

    def __init__(self, keys: TrafficKeys):
        self.aead = AESGCM(keys.key)
        self._iv = int.from_bytes(keys.iv, "big")
        self.seq = 0

    def nonce(self, seq: int) -> bytes:
        if seq > self.MAX_SEQ:
            raise OverflowError("wyczerpany licznik rekordow - wymagany rekeying")
        return (self._iv ^ seq).to_bytes(12, "big")

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        ct = self.aead.encrypt(self.nonce(self.seq), plaintext, aad)
        self.seq += 1
        return ct

    def open(self, ciphertext: bytes, aad: bytes = b"", seq: int | None = None) -> bytes:
        use = self.seq if seq is None else seq
        pt = self.aead.decrypt(self.nonce(use), ciphertext, aad)
        if seq is None:
            self.seq += 1
        return pt


def tls_record_aad(length: int) -> bytes:
    return b"\x17\x03\x03" + length.to_bytes(2, "big")


# Warstwa 1: wymiana klucza (interfejs KEM)

class ECDHKem:
    """X25519 / ECDH P-256 / P-521 jako KEM: KeyGen (klient), Encaps = klucz efemeryczny serwera + ECDH."""

    backend = "OpenSSL"
    rng_label = "os.urandom"

    def __init__(self, name: str):
        self.name = name
        self._curve = {"X25519": None, "ECDH P-256": ec.SECP256R1(), "ECDH P-521": ec.SECP521R1()}[name]

    def _generate(self):
        if self._curve is None:
            priv = x25519.X25519PrivateKey.generate()
            return priv, priv.public_key().public_bytes_raw()
        priv = ec.generate_private_key(self._curve)
        pub = priv.public_key().public_bytes(serialization.Encoding.X962,
                                             serialization.PublicFormat.UncompressedPoint)
        return priv, pub

    def _exchange(self, priv, peer: bytes) -> bytes:
        if self._curve is None:
            return priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
        return priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self._curve, peer))

    def keygen(self):
        priv, pub = self._generate()
        return pub, priv

    def encaps(self, peer_public: bytes):
        priv, pub = self._generate()
        return pub, self._exchange(priv, peer_public)

    def decaps(self, state, ciphertext: bytes) -> bytes:
        return self._exchange(state, ciphertext)


class OQSKem(_RNGGuard):
    """ML-KEM z liboqs; rng_source = None (system) | URANDOM_CALLBACK | EQRNGEntropyPool."""

    backend = "liboqs"

    def __init__(self, alg: str, rng_source: object = None):
        self.alg = alg
        self.name = alg
        self.rng_source = rng_source
        self.rng_label = _source_label(rng_source)
        self._client = oqs.KeyEncapsulation(alg)
        self._server = oqs.KeyEncapsulation(alg)

    def keygen(self):
        self._pre()
        pk = self._client.generate_keypair()
        self._post()
        return pk, self._client

    def encaps(self, peer_public: bytes):
        self._pre()
        ct, ss = self._server.encap_secret(peer_public)
        self._post()
        return ct, ss

    def decaps(self, state, ciphertext: bytes) -> bytes:
        return state.decap_secret(ciphertext)


class OpenSSLMLKem:
    """ML-KEM z OpenSSL 3.5 (kontrola backendu); RNG wylacznie wewnetrzny DRBG OpenSSL."""

    backend = "OpenSSL"
    rng_label = "os.urandom"

    def __init__(self, alg: str):
        self.name = alg
        self._priv_cls = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}[alg]
        self._pub_cls = {"ML-KEM-768": mlkem.MLKEM768PublicKey, "ML-KEM-1024": mlkem.MLKEM1024PublicKey}[alg]

    def keygen(self):
        priv = self._priv_cls.generate()
        return priv.public_key().public_bytes_raw(), priv

    def encaps(self, peer_public: bytes):
        ss, ct = self._pub_cls.from_public_bytes(peer_public).encapsulate()
        return ct, ss

    def decaps(self, state, ciphertext: bytes) -> bytes:
        return state.decapsulate(ciphertext)


class HybridX25519MLKEM768:
    """X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): udzialy ek||X25519, ct||X25519, sekret ss_ML-KEM || ss_X25519.

    Sekrety sa konkatenowane (bez XOR) i wchodza jako IKM do HKDF-Extract harmonogramu TLS 1.3,
    ktory wiaze je z kontekstem sesji (hash transkryptu zawierajacego oba udzialy).
    """

    name = "X25519 + ML-KEM-768"

    def __init__(self, mlkem_kem):
        self._x = ECDHKem("X25519")
        self._m = mlkem_kem
        self.backend = f"OpenSSL + {mlkem_kem.backend}"
        self.rng_label = f"os.urandom + {mlkem_kem.rng_label}" if mlkem_kem.rng_label != "os.urandom" else "os.urandom"
        self._ek_len = 1184

    def keygen(self):
        ek, m_state = self._m.keygen()
        x_pub, x_state = self._x.keygen()
        return ek + x_pub, (m_state, x_state)

    def encaps(self, peer_public: bytes):
        ct_m, ss_m = self._m.encaps(peer_public[:self._ek_len])
        ct_x, ss_x = self._x.encaps(peer_public[self._ek_len:])
        return ct_m + ct_x, ss_m + ss_x

    def decaps(self, state, ciphertext: bytes) -> bytes:
        m_state, x_state = state
        return self._m.decaps(m_state, ciphertext[:-32]) + self._x.decaps(x_state, ciphertext[-32:])


# Warstwa 2: podpisy cyfrowe

def _spki_len_from_raw_mldsa(alg: str, pk: bytes) -> int:
    cls = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}[alg]
    return len(cls.from_public_bytes(pk).public_bytes(serialization.Encoding.DER,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))


class ECDSASigner:
    name = "ECDSA P-256"
    backend = "OpenSSL"
    rng_label = "os.urandom"

    def keygen(self) -> bytes:
        self._sk = ec.generate_private_key(ec.SECP256R1())
        return self._sk.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint)

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg, ec.ECDSA(_SHA256))

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).verify(sig, msg, ec.ECDSA(_SHA256))
            return True
        except InvalidSignature:
            return False

    def spki_len(self, pk: bytes) -> int:
        return len(ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


class RSAPSSSigner:
    """RSA-PSS-SHA256 z sola o dlugosci skrotu (rsa_pss_rsae_sha256, RFC 8446)."""

    backend = "OpenSSL"
    rng_label = "os.urandom"
    _PSS = padding.PSS(mgf=padding.MGF1(_SHA256), salt_length=padding.PSS.DIGEST_LENGTH)

    def __init__(self, bits: int):
        self.bits = bits
        self.name = f"RSA-{bits}"

    def keygen(self) -> bytes:
        self._sk = rsa.generate_private_key(public_exponent=65537, key_size=self.bits)
        return self._sk.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg, self._PSS, _SHA256)

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        try:
            serialization.load_der_public_key(pk).verify(sig, msg, self._PSS, _SHA256)
            return True
        except InvalidSignature:
            return False

    def spki_len(self, pk: bytes) -> int:
        return len(pk)


class OQSSigner(_RNGGuard):
    """ML-DSA z liboqs (czysty ML-DSA, pusty kontekst, podpis hedged)."""

    backend = "liboqs"

    def __init__(self, alg: str, rng_source: object = None):
        self.alg = alg
        self.name = alg
        self.rng_source = rng_source
        self.rng_label = _source_label(rng_source)
        self._signer = oqs.Signature(alg)
        self._verifier = oqs.Signature(alg)

    def keygen(self) -> bytes:
        self._pre()
        pk = self._signer.generate_keypair()
        self._post()
        return pk

    def sign(self, msg: bytes) -> bytes:
        self._pre()
        sig = self._signer.sign(msg)
        self._post()
        return sig

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        return self._verifier.verify(msg, sig, pk)

    def spki_len(self, pk: bytes) -> int:
        return _spki_len_from_raw_mldsa(self.alg, pk)


class OpenSSLMLDSASigner:
    backend = "OpenSSL"
    rng_label = "os.urandom"

    def __init__(self, alg: str):
        self.alg = alg
        self.name = alg
        self._priv_cls = {"ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}[alg]
        self._pub_cls = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}[alg]

    def keygen(self) -> bytes:
        self._sk = self._priv_cls.generate()
        return self._sk.public_key().public_bytes_raw()

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg)

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        try:
            self._pub_cls.from_public_bytes(pk).verify(sig, msg)
            return True
        except InvalidSignature:
            return False

    def spki_len(self, pk: bytes) -> int:
        return _spki_len_from_raw_mldsa(self.alg, pk)


class HybridECDSAMLDSA65:
    """Podpis zlozony ECDSA P-256 + ML-DSA-65: sig = sig_ML-DSA || sig_ECDSA, weryfikacja AND obu skladowych."""

    name = "ECDSA P-256 + ML-DSA-65"
    _DOMAIN = b"hybrid1/composite/ML-DSA-65+ECDSA-P256-SHA256\x00"

    def __init__(self, mldsa_signer=None):
        self._e = ECDSASigner()
        self._m = mldsa_signer or OQSSigner("ML-DSA-65")
        self.backend = f"OpenSSL + {self._m.backend}"
        self.rng_label = self._m.rng_label
        self._m_sig_len = 3309
        self._m_pk_len = 1952

    def keygen(self) -> bytes:
        return self._m.keygen() + self._e.keygen()

    def sign(self, msg: bytes) -> bytes:
        m2 = self._DOMAIN + msg
        return self._m.sign(m2) + self._e.sign(m2)

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        m2 = self._DOMAIN + msg
        ok_m = self._m.verify(m2, sig[:self._m_sig_len], pk[:self._m_pk_len])
        ok_e = self._e.verify(m2, sig[self._m_sig_len:], pk[self._m_pk_len:])
        return ok_m and ok_e

    def spki_len(self, pk: bytes) -> int:
        return self._m.spki_len(pk[:self._m_pk_len]) + self._e.spki_len(pk[self._m_pk_len:])


# Warstwa 3: zestawy sesyjne

CV_PREFIX = b" " * 64 + b"TLS 1.3, server CertificateVerify\x00"
FINISHED_LEN = 32


@dataclass
class SessionSuite:
    sid: str
    label: str
    kem: object
    signer: object
    nist_level: str
    rng_source: object = None
    is_control: bool = False
    server_pk: bytes | None = field(default=None, repr=False)
    sign_keygen_ns: int | None = None

    @property
    def rng_label(self) -> str:
        return _source_label(self.rng_source)

    def rng(self) -> ContextManager:
        return rng_context(self.rng_source)

    def provision_server_certificate(self) -> None:
        """Dlugoterminowa para kluczy podpisu serwera (poza petla handshake). Wymaga aktywnego self.rng()."""
        t0 = time.perf_counter_ns()
        self.server_pk = self.signer.keygen()
        self.sign_keygen_ns = time.perf_counter_ns() - t0


@dataclass(frozen=True)
class HandshakeResult:
    t_kem_ns: int
    t_kdf_aead_ns: int
    t_sig_ns: int
    client_share_len: int
    server_share_len: int
    signature_len: int
    client_keys: TrafficKeys

    @property
    def total_ns(self) -> int:
        return self.t_kem_ns + self.t_kdf_aead_ns + self.t_sig_ns


def tls13_handshake(suite: SessionSuite) -> HandshakeResult:
    """Jeden efemeryczny handshake TLS 1.3 (1-RTT): KEM, harmonogram kluczy + Finished w AES-256-GCM, CertificateVerify."""
    kem, signer = suite.kem, suite.signer
    pc = time.perf_counter_ns

    t0 = pc()
    c_share, c_state = kem.keygen()
    s_share, ss_server = kem.encaps(c_share)
    ss_client = kem.decaps(c_state, s_share)
    t1 = pc()

    transcript = hashlib.sha256(os.urandom(32) + c_share + os.urandom(32) + s_share).digest()
    s_keys = tls13_traffic_keys(ss_server, transcript)
    c_keys = tls13_traffic_keys(ss_client, transcript)
    verify_data = HKDF.extract(_SHA256, s_keys.finished_key, transcript)
    aad = tls_record_aad(FINISHED_LEN + 4 + 1 + 16)
    record = RecordProtector(s_keys).seal(b"\x14\x00\x00\x20" + verify_data + b"\x16", aad)
    received = RecordProtector(c_keys).open(record, aad)
    t2 = pc()

    cv = CV_PREFIX + transcript
    sig = signer.sign(cv)
    ok = signer.verify(cv, sig, suite.server_pk)
    t3 = pc()

    if not ok or ss_client != ss_server or received[4:36] != verify_data:
        raise RuntimeError(f"[{suite.sid}] handshake niespojny")
    return HandshakeResult(t1 - t0, t2 - t1, t3 - t2, len(c_share), len(s_share), len(sig), c_keys)


def build_suites(pool: EQRNGEntropyPool) -> dict[str, SessionSuite]:
    """Warianty A1-D3 oraz kontrole: C1-OSSL/C2-OSSL (PQC z OpenSSL) i C1-CB (liboqs + callback os.urandom)."""
    s = [
        SessionSuite("A1", "X25519 + RSA-3072", ECDHKem("X25519"), RSAPSSSigner(3072), "klasyczny (~128 b)"),
        SessionSuite("A2", "ECDH P-256 + ECDSA P-256", ECDHKem("ECDH P-256"), ECDSASigner(), "klasyczny (128 b)"),
        SessionSuite("A3", "ECDH P-521 + RSA-4096", ECDHKem("ECDH P-521"), RSAPSSSigner(4096), "klasyczny (~150-256 b)"),
        SessionSuite("B", "X25519 + ML-KEM-768 + ML-DSA-65", HybridX25519MLKEM768(OQSKem("ML-KEM-768")),
                     OQSSigner("ML-DSA-65"), "NIST L3 + klasyczny"),
        SessionSuite("C1", "ML-KEM-768 + ML-DSA-65", OQSKem("ML-KEM-768"), OQSSigner("ML-DSA-65"), "NIST L3"),
        SessionSuite("C2", "ML-KEM-1024 + ML-DSA-87", OQSKem("ML-KEM-1024"), OQSSigner("ML-DSA-87"), "NIST L5"),
        SessionSuite("D1", "ML-KEM-768 + ML-DSA-65 (EQRNG)", OQSKem("ML-KEM-768", pool),
                     OQSSigner("ML-DSA-65", pool), "NIST L3", rng_source=pool),
        SessionSuite("D2", "ML-KEM-1024 + ML-DSA-87 (EQRNG)", OQSKem("ML-KEM-1024", pool),
                     OQSSigner("ML-DSA-87", pool), "NIST L5", rng_source=pool),
        SessionSuite("D3", "X25519 + ML-KEM-768 + ML-DSA-65 (EQRNG)", HybridX25519MLKEM768(OQSKem("ML-KEM-768", pool)),
                     OQSSigner("ML-DSA-65", pool), "NIST L3 + klasyczny", rng_source=pool),
        SessionSuite("C1-OSSL", "ML-KEM-768 + ML-DSA-65 [OpenSSL]", OpenSSLMLKem("ML-KEM-768"),
                     OpenSSLMLDSASigner("ML-DSA-65"), "NIST L3", is_control=True),
        SessionSuite("C2-OSSL", "ML-KEM-1024 + ML-DSA-87 [OpenSSL]", OpenSSLMLKem("ML-KEM-1024"),
                     OpenSSLMLDSASigner("ML-DSA-87"), "NIST L5", is_control=True),
        SessionSuite("C1-CB", "ML-KEM-768 + ML-DSA-65 (callback os.urandom)", OQSKem("ML-KEM-768", URANDOM_CALLBACK),
                     OQSSigner("ML-DSA-65", URANDOM_CALLBACK), "NIST L3", rng_source=URANDOM_CALLBACK, is_control=True),
    ]
    return {x.sid: x for x in s}


MAIN_SUITES = ("A1", "A2", "A3", "B", "C1", "C2", "D1", "D2", "D3")


class OTPCipher:
    """Wariant E: szyfr jednorazowy, klucz pobierany 1:1 z puli EQRNG (wektorowy XOR numpy)."""

    def __init__(self, pool: EQRNGEntropyPool):
        self.pool = pool

    def encrypt(self, plaintext: bytes) -> tuple[bytes, int]:
        offset = self.pool.snapshot()
        key = self.pool.read(len(plaintext))
        ct = np.bitwise_xor(np.frombuffer(plaintext, np.uint8), np.frombuffer(key, np.uint8)).tobytes()
        return ct, offset

    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        return np.bitwise_xor(np.frombuffer(ciphertext, np.uint8), np.frombuffer(key, np.uint8)).tobytes()


# Obowiazkowy test kryptograficzny: dowod wstrzykniecia EQRNG

EXPECTED_DRAWS = {
    "ML-KEM-768.KeyGen": 64, "ML-KEM-768.Encaps": 32,
    "ML-KEM-1024.KeyGen": 64, "ML-KEM-1024.Encaps": 32,
    "ML-DSA-65.KeyGen": 32, "ML-DSA-87.KeyGen": 32,
}
_OSSL_KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
_OSSL_DSA = {"ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}


def _flip(data: bytes, index: int) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


def _check(results: list, name: str, cond: bool, detail: str = "") -> None:
    results.append({"test": name, "ok": bool(cond), "detail": detail})
    log.info("  [%s] %s %s", "OK " if cond else "BLAD", name, detail)
    if not cond:
        raise AssertionError(f"verify_eqrng_injection: {name} {detail}")


def _draw(hook, pool: EQRNGEntropyPool, fn: Callable):
    off = pool.snapshot()
    with hook.trace() as req:
        out = fn()
    hook.check()
    return out, off, list(req)


def verify_eqrng_injection(pool: EQRNGEntropyPool) -> dict:
    """Twarda weryfikacja: pobor bajtow, determinizm, zgodnosc krzyzowa z OpenSSL, integralnosc, fail-closed."""
    log.info("=== verify_eqrng_injection (pula %s, %d B) ===", pool.name, pool.size)
    checks: list = []
    draws: dict = {}

    with eqrng_as_oqs_rng(pool) as hook:
        for alg in ("ML-KEM-768", "ML-KEM-1024"):
            kem, enc = oqs.KeyEncapsulation(alg), oqs.KeyEncapsulation(alg)

            def keygen():
                return kem.generate_keypair(), kem.export_secret_key()

            (ek1, dk1), off, req = _draw(hook, pool, keygen)
            draws[f"{alg}.KeyGen"] = {"bytes": sum(req), "calls": req}
            seed = pool.peek(off, sum(req))
            pool.reset(off, reason="test determinizmu")
            (ek2, dk2), _, _ = _draw(hook, pool, keygen)
            (ek3, dk3), _, _ = _draw(hook, pool, keygen)
            _check(checks, f"{alg}.KeyGen pobor", sum(req) == EXPECTED_DRAWS[f"{alg}.KeyGen"], f"{sum(req)} B {req}")
            _check(checks, f"{alg}.KeyGen determinizm", ek1 == ek2 and dk1 == dk2, "ek1 == ek2, dk1 == dk2")
            _check(checks, f"{alg}.KeyGen roznosc", ek1 != ek3 and dk1 != dk3, "ek1 != ek3, dk1 != dk3")

            (ct1, ss1), off, req = _draw(hook, pool, lambda: enc.encap_secret(ek1))
            draws[f"{alg}.Encaps"] = {"bytes": sum(req), "calls": req}
            pool.reset(off, reason="test determinizmu")
            (ct2, ss2), _, _ = _draw(hook, pool, lambda: enc.encap_secret(ek1))
            (ct3, ss3), _, _ = _draw(hook, pool, lambda: enc.encap_secret(ek1))
            _check(checks, f"{alg}.Encaps pobor", sum(req) == EXPECTED_DRAWS[f"{alg}.Encaps"], f"{sum(req)} B {req}")
            _check(checks, f"{alg}.Encaps determinizm", ct1 == ct2 and ss1 == ss2, "ct1 == ct2, ss1 == ss2")
            _check(checks, f"{alg}.Encaps roznosc", ct1 != ct3 and ss1 != ss3, "ct1 != ct3, ss1 != ss3")
            dec = oqs.KeyEncapsulation(alg, secret_key=dk1)
            _check(checks, f"{alg}.Decaps poprawnosc", dec.decap_secret(ct1) == ss1, "Decaps(dk1, ct1) == ss1")
            _check(checks, f"{alg}.Decaps odrzucenie niejawne", dec.decap_secret(_flip(ct1, 7)) != ss1,
                   "zmieniony ct -> inny sekret (FIPS 203 implicit rejection)")

            ossl = _OSSL_KEM[alg].from_seed_bytes(seed)
            _check(checks, f"{alg} zgodnosc liboqs/OpenSSL (seed d||z z EQRNG)",
                   ossl.public_key().public_bytes_raw() == ek1 and ossl.decapsulate(ct1) == ss1,
                   "OpenSSL.from_seed(EQRNG) -> ten sam ek; Decaps_OpenSSL(ct1) == ss1")

        for alg in ("ML-DSA-65", "ML-DSA-87"):
            sig_obj = oqs.Signature(alg)
            verifier = oqs.Signature(alg)
            msg = b"Hybryda 1 / IEC 61850 / " + alg.encode()

            def keygen():
                return sig_obj.generate_keypair(), sig_obj.export_secret_key()

            (pk1, sk1), off, req = _draw(hook, pool, keygen)
            draws[f"{alg}.KeyGen"] = {"bytes": sum(req), "calls": req}
            xi = pool.peek(off, sum(req))
            pool.reset(off, reason="test determinizmu")
            (pk2, sk2), _, _ = _draw(hook, pool, keygen)
            (pk3, sk3), _, _ = _draw(hook, pool, keygen)
            _check(checks, f"{alg}.KeyGen pobor", sum(req) == EXPECTED_DRAWS[f"{alg}.KeyGen"], f"{sum(req)} B {req}")
            _check(checks, f"{alg}.KeyGen determinizm", pk1 == pk2 and sk1 == sk2, "pk1 == pk2, sk1 == sk2")
            _check(checks, f"{alg}.KeyGen roznosc", pk1 != pk3, "pk1 != pk3")

            signer = oqs.Signature(alg, secret_key=sk1)
            sig1, off, req = _draw(hook, pool, lambda: signer.sign(msg))
            hedged = sum(req) > 0
            draws[f"{alg}.Sign"] = {"bytes": sum(req), "calls": req,
                                    "mode": "hedged (rnd z EQRNG)" if hedged else "deterministyczny"}
            pool.reset(off, reason="test determinizmu")
            sig2, _, _ = _draw(hook, pool, lambda: signer.sign(msg))
            sig3, _, _ = _draw(hook, pool, lambda: signer.sign(msg))
            log.info("  %s.Sign: pobrano %d B -> tryb %s", alg, sum(req), draws[f"{alg}.Sign"]["mode"])
            _check(checks, f"{alg}.Sign determinizm", sig1 == sig2, "sig1 == sig2 (ten sam rnd z puli)")
            _check(checks, f"{alg}.Sign roznosc" if hedged else f"{alg}.Sign deterministyczny",
                   (sig1 != sig3) if hedged else (sig1 == sig3), "sig1 != sig3" if hedged else "sig1 == sig3")
            _check(checks, f"{alg}.Verify poprawny", verifier.verify(msg, sig1, pk1), "")
            _check(checks, f"{alg}.Verify odrzuca zmieniona wiadomosc", not verifier.verify(_flip(msg, 0), sig1, pk1), "")
            _check(checks, f"{alg}.Verify odrzuca zmieniony podpis", not verifier.verify(msg, _flip(sig1, 100), pk1), "")

            ossl = _OSSL_DSA[alg].from_seed_bytes(xi)
            ossl_ok = True
            try:
                ossl.public_key().verify(sig1, msg)
            except InvalidSignature:
                ossl_ok = False
            _check(checks, f"{alg} zgodnosc liboqs/OpenSSL (seed xi z EQRNG)",
                   ossl.public_key().public_bytes_raw() == pk1 and ossl_ok,
                   "OpenSSL.from_seed(EQRNG) -> ten sam pk; OpenSSL weryfikuje podpis liboqs")

        kem = OQSKem("ML-KEM-768", pool)
        ek, st = kem.keygen()
        ct, ss = kem.encaps(ek)

    transcript = hashlib.sha256(ek + ct).digest()
    keys_s, keys_c = tls13_traffic_keys(ss, transcript), tls13_traffic_keys(kem.decaps(st, ct), transcript)
    msg = os.urandom(160)
    aad = tls_record_aad(len(msg) + 16)
    record = RecordProtector(keys_s).seal(msg, aad)
    _check(checks, "AES-256-GCM deszyfrowanie", RecordProtector(keys_c).open(record, aad) == msg, "")
    for what, bad_ct, bad_aad in (("bajt szyfrogramu", _flip(record, 3), aad),
                                  ("bajt tagu", _flip(record, len(record) - 1), aad),
                                  ("AAD (naglowek rekordu)", record, _flip(aad, 4))):
        try:
            RecordProtector(keys_c).open(bad_ct, bad_aad)
            rejected = False
        except InvalidTag:
            rejected = True
        _check(checks, f"AES-256-GCM odrzuca zmieniony {what}", rejected, "InvalidTag")
    _check(checks, "AES-256-GCM nonce = IV XOR seq", RecordProtector(keys_s).nonce(1) != RecordProtector(keys_s).nonce(0),
           "deterministyczny licznik RFC 8446 5.3, bez poboru entropii")

    otp = OTPCipher(pool)
    pt = os.urandom(1024)
    ct_otp, off = otp.encrypt(pt)
    _check(checks, "OTP round-trip", otp.decrypt(ct_otp, pool.peek(off, len(pt))) == pt, "1024 B klucza = 1024 B danych")

    tiny = EQRNGEntropyPool.from_bytes(pool.peek(0, 100), "test-fail-closed")
    kem_t = oqs.KeyEncapsulation("ML-KEM-768")
    raised = False
    try:
        with eqrng_as_oqs_rng(tiny) as h:
            ek_t = kem_t.generate_keypair()
            h.check()
            kem_t.encap_secret(ek_t)
            h.check()
            kem_t.encap_secret(ek_t)
            h.check()
    except EntropyExhaustedError as exc:
        raised = True
        log.info("  fail-closed: %s", exc)
    restored = active_hook() is None
    oqs.KeyEncapsulation("ML-KEM-768").generate_keypair()
    _check(checks, "Fail-closed przy wyczerpaniu puli", raised and tiny.bytes_remaining == 4,
           "EntropyExhaustedError, brak zawijania (pozostalo 4 B)")
    _check(checks, "Przywrocenie RNG systemowego po bledzie", restored and tiny.calls_count == 2, "")

    summary = {
        "pool": pool.name,
        "draws_bytes": draws,
        "expected_bytes": EXPECTED_DRAWS,
        "mldsa_sign_mode": {a: draws[f"{a}.Sign"]["mode"] for a in ("ML-DSA-65", "ML-DSA-87")},
        "checks": checks,
        "all_passed": all(c["ok"] for c in checks),
    }
    log.info("=== verify_eqrng_injection: %d/%d testow zaliczonych ===",
             sum(c["ok"] for c in checks), len(checks))
    return summary
