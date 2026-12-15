"""Modul 2: schematy referencyjne, Hybryda 1, harmonogram TLS 1.3 (SHA-384), X.509 v3 i weryfikacja EQRNG.

Wszystkie prymitywy sa natywne: klasyczne, X.509 i AEAD/HKDF z `cryptography` (OpenSSL 3.5),
PQC z `liboqs` (z kontrola krzyzowa ML-KEM/ML-DSA z OpenSSL 3.5). Warstwy:
  1. wymiana klucza (interfejs KEM; ECDH opakowane jako KEM: Encaps = efemeryczny klucz + ECDH),
  2. podpisy cyfrowe oraz realne lancuchy X.509 v3 DER (Root -> Intermediate -> Leaf),
  3. pelne zestawy sesyjne (model handshake'u w stylu TLS 1.3 + HKDF-SHA384 + AES-256-GCM),
     rotacja TLS 1.3 KeyUpdate vs PFS ML-KEM re-keying, straznik NonceReuseGuard oraz OTP.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import logging
import os
import sys
import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Callable, ContextManager

import numpy as np
import oqs
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _NativeAESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.x509.oid import NameOID

from .entropy_pool import (
    URANDOM_CALLBACK,
    EntropyExhaustedError,
    EQRNGEntropyPool,
    active_hook,
    eqrng_as_oqs_rng,
    urandom_as_oqs_rng,
)

log = logging.getLogger("hybrid1.crypto")

_SHA384 = hashes.SHA384()
_SHA256 = hashes.SHA256()

AESGCM = _NativeAESGCM


# Straznik unikalnosci par (key, nonce) dla AES-GCM (RFC 5116 5.1.1 / NIST SP 800-38D)

class NonceReuseError(RuntimeError):
    """Wykryto ponowne uzycie tej samej pary (klucz, nonce) podczas szyfrowania AES-GCM."""


_active_nonce_guard: "NonceReuseGuard | None" = None


class _GuardedAESGCM:
    """Przezroczysta nakladka na AESGCM rejestrujaca kazde szyfrowanie w aktywnym NonceReuseGuard."""

    def __init__(self, key: bytes):
        self._key = bytes(key)
        self._inner = _NativeAESGCM(key)

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        if _active_nonce_guard is not None:
            _active_nonce_guard.record(self._key, bytes(nonce), len(data))
        return self._inner.encrypt(nonce, data, associated_data)

    def encrypt_into(self, nonce: bytes, data: bytes, associated_data: bytes | None, buf) -> int:
        if _active_nonce_guard is not None:
            _active_nonce_guard.record(self._key, bytes(nonce), len(data))
        return self._inner.encrypt_into(nonce, data, associated_data, buf)

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        return self._inner.decrypt(nonce, data, associated_data)


class NonceReuseGuard:
    """Globalny audytor par (key, nonce) dla AES-GCM w obrebie kontekstu `with NonceReuseGuard():`."""

    def __init__(self, *, raise_on_reuse: bool = True):
        self.raise_on_reuse = raise_on_reuse
        self.seen: set[tuple[bytes, bytes]] = set()
        self.collisions: list[tuple[str, str, int]] = []
        self.total_encryptions: int = 0
        self._prev_cs = None
        self._prev_bm = None
        self._prev_guard = None

    @property
    def collision_count(self) -> int:
        return len(self.collisions)

    def record(self, key: bytes, nonce: bytes, plaintext_len: int) -> None:
        self.total_encryptions += 1
        pair = (key, nonce)
        if pair in self.seen:
            self.collisions.append((key.hex()[:16], nonce.hex(), plaintext_len))
            if self.raise_on_reuse:
                raise NonceReuseError(
                    f"Kolizja (key, nonce) w AES-GCM! key={key.hex()[:16]}..., "
                    f"nonce={nonce.hex()}, len={plaintext_len} B"
                )
        else:
            self.seen.add(pair)

    def __enter__(self) -> "NonceReuseGuard":
        global AESGCM, _active_nonce_guard
        self._prev_guard = _active_nonce_guard
        self._prev_cs = AESGCM
        AESGCM = _GuardedAESGCM
        bm_mod = sys.modules.get("hybrid1.benchmarks")
        if bm_mod is not None and hasattr(bm_mod, "AESGCM"):
            self._prev_bm = bm_mod.AESGCM
            bm_mod.AESGCM = _GuardedAESGCM
        _active_nonce_guard = self
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        global AESGCM, _active_nonce_guard
        _active_nonce_guard = self._prev_guard
        AESGCM = self._prev_cs
        bm_mod = sys.modules.get("hybrid1.benchmarks")
        if bm_mod is not None and self._prev_bm is not None:
            bm_mod.AESGCM = self._prev_bm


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
            raise RuntimeError(
                f"{self.name}: oczekiwane zrodlo RNG {_source_label(self.rng_source)}, "
                f"aktywne {_source_label(current)}"
            )

    def _post(self) -> None:
        if self.rng_source is not None:
            active_hook().check()


# Harmonogram kluczy TLS 1.3 (RFC 8446 7.1): domyslnie SHA-384 dla TLS_AES_256_GCM_SHA384

def _hash_meta(hash_alg: hashes.HashAlgorithm) -> tuple[str, int, bytes]:
    if isinstance(hash_alg, hashes.SHA384):
        return "sha384", 48, hashlib.sha384(b"").digest()
    if isinstance(hash_alg, hashes.SHA256):
        return "sha256", 32, hashlib.sha256(b"").digest()
    raise ValueError(f"Nieobslugiwana funkcja skrotu harmonogramu TLS 1.3: {hash_alg.name}")


def hkdf_expand_label(
    secret: bytes,
    label: bytes,
    context: bytes,
    length: int,
    hash_alg: hashes.HashAlgorithm = _SHA384,
) -> bytes:
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    return HKDFExpand(hash_alg, length, info).derive(secret)


def derive_secret(
    secret: bytes,
    label: bytes,
    transcript_hash: bytes,
    hash_alg: hashes.HashAlgorithm = _SHA384,
) -> bytes:
    return hkdf_expand_label(secret, label, transcript_hash, hash_alg.digest_size, hash_alg)


_EARLY_SECRET_384 = HKDF.extract(_SHA384, b"\x00" * 48, b"\x00" * 48)
_DERIVED_SALT_384 = hkdf_expand_label(_EARLY_SECRET_384, b"derived", hashlib.sha384(b"").digest(), 48, _SHA384)

_EARLY_SECRET_256 = HKDF.extract(_SHA256, b"\x00" * 32, b"\x00" * 32)
_DERIVED_SALT_256 = hkdf_expand_label(_EARLY_SECRET_256, b"derived", hashlib.sha256(b"").digest(), 32, _SHA256)


def _derived_early_salt(hash_alg: hashes.HashAlgorithm) -> bytes:
    if isinstance(hash_alg, hashes.SHA384):
        return _DERIVED_SALT_384
    if isinstance(hash_alg, hashes.SHA256):
        return _DERIVED_SALT_256
    _, hlen, empty_h = _hash_meta(hash_alg)
    early = HKDF.extract(hash_alg, b"\x00" * hlen, b"\x00" * hlen)
    return hkdf_expand_label(early, b"derived", empty_h, hlen, hash_alg)


@dataclass(frozen=True)
class TrafficKeys:
    secret: bytes
    key: bytes
    iv: bytes
    finished_key: bytes
    label: str
    hash_name: str = "SHA384"


def traffic_keys_from_secret(
    traffic_secret: bytes,
    label: bytes,
    *,
    hash_alg: hashes.HashAlgorithm = _SHA384,
    key_len: int = 32,
) -> TrafficKeys:
    hname, hlen, _ = _hash_meta(hash_alg)
    return TrafficKeys(
        secret=traffic_secret,
        key=hkdf_expand_label(traffic_secret, b"key", b"", key_len, hash_alg),
        iv=hkdf_expand_label(traffic_secret, b"iv", b"", 12, hash_alg),
        finished_key=hkdf_expand_label(traffic_secret, b"finished", b"", hlen, hash_alg),
        label=label.decode("ascii", errors="replace"),
        hash_name=hname.upper(),
    )


def tls13_traffic_keys(
    shared_secret: bytes,
    transcript_hash: bytes,
    label: bytes,
    *,
    hash_alg: hashes.HashAlgorithm = _SHA384,
    key_len: int = 32,
) -> TrafficKeys:
    """Wyprowadza pojedynczy zestaw kluczy ruchu dla jawnie podanej etykiety i hasha transkryptu."""
    if not label or not transcript_hash:
        raise ValueError("Etykieta (label) oraz transcript_hash w tls13_traffic_keys musza byc jawne i niepuste")
    _, hlen, _ = _hash_meta(hash_alg)
    hs_secret = HKDF.extract(hash_alg, _derived_early_salt(hash_alg), shared_secret)
    t_secret = hkdf_expand_label(hs_secret, label, transcript_hash, hlen, hash_alg)
    return traffic_keys_from_secret(t_secret, label, hash_alg=hash_alg, key_len=key_len)


def tls13_derive_handshake_phase(
    shared_secret: bytes,
    th_hello: bytes,
    *,
    hash_alg: hashes.HashAlgorithm = _SHA384,
    key_len: int = 32,
) -> tuple[bytes, TrafficKeys, TrafficKeys]:
    """Faza Handshake Secret (RFC 8446 7.1): zwraca (handshake_secret, client_hs_keys, server_hs_keys)."""
    _, hlen, _ = _hash_meta(hash_alg)
    if len(th_hello) != hlen:
        raise ValueError(f"Dlugosc hasha transkryptu ({len(th_hello)} B) != Hash.length ({hlen} B)")
    hs_secret = HKDF.extract(hash_alg, _derived_early_salt(hash_alg), shared_secret)
    c_hs_sec = hkdf_expand_label(hs_secret, b"c hs traffic", th_hello, hlen, hash_alg)
    s_hs_sec = hkdf_expand_label(hs_secret, b"s hs traffic", th_hello, hlen, hash_alg)
    return (
        hs_secret,
        traffic_keys_from_secret(c_hs_sec, b"c hs traffic", hash_alg=hash_alg, key_len=key_len),
        traffic_keys_from_secret(s_hs_sec, b"s hs traffic", hash_alg=hash_alg, key_len=key_len),
    )


def tls13_derive_application_phase(
    handshake_secret: bytes,
    th_server_finished: bytes,
    *,
    hash_alg: hashes.HashAlgorithm = _SHA384,
    key_len: int = 32,
) -> tuple[bytes, TrafficKeys, TrafficKeys]:
    """Faza Master Secret (RFC 8446 7.1): zwraca (master_secret, client_ap_keys, server_ap_keys)."""
    _, hlen, empty_h = _hash_meta(hash_alg)
    if len(th_server_finished) != hlen:
        raise ValueError(f"Dlugosc hasha transkryptu ({len(th_server_finished)} B) != Hash.length ({hlen} B)")
    derived_2 = hkdf_expand_label(handshake_secret, b"derived", empty_h, hlen, hash_alg)
    master_secret = HKDF.extract(hash_alg, derived_2, b"\x00" * hlen)
    c_ap_sec = hkdf_expand_label(master_secret, b"c ap traffic", th_server_finished, hlen, hash_alg)
    s_ap_sec = hkdf_expand_label(master_secret, b"s ap traffic", th_server_finished, hlen, hash_alg)
    return (
        master_secret,
        traffic_keys_from_secret(c_ap_sec, b"c ap traffic", hash_alg=hash_alg, key_len=key_len),
        traffic_keys_from_secret(s_ap_sec, b"s ap traffic", hash_alg=hash_alg, key_len=key_len),
    )


def tls13_key_update(
    current: TrafficKeys,
    *,
    hash_alg: hashes.HashAlgorithm = _SHA384,
    key_len: int = 32,
) -> TrafficKeys:
    """Standardowy TLS 1.3 KeyUpdate (RFC 8446 4.6.3): 0 B nowej entropii, brak operacji KEM."""
    _, hlen, _ = _hash_meta(hash_alg)
    next_sec = hkdf_expand_label(current.secret, b"traffic upd", b"", hlen, hash_alg)
    return traffic_keys_from_secret(next_sec, b"traffic upd", hash_alg=hash_alg, key_len=key_len)


def pfs_mlkem_rekey(
    kem,
    prev_secret: bytes,
    rep_idx: int,
    rekey_idx: int,
    *,
    hash_alg: hashes.HashAlgorithm = _SHA384,
    key_len: int = 32,
) -> TrafficKeys:
    """Ponowne uzgodnienie PFS ML-KEM w kanale chronionym: wiaze nowy ss z prev_secret i ek||ct||licznikiem."""
    hname, hlen, _ = _hash_meta(hash_alg)
    if not prev_secret:
        raise ValueError("prev_secret nie moze byc pusty w pfs_mlkem_rekey")
    ek, st = kem.keygen()
    ct, _ = kem.encaps(ek)
    ss_c = kem.decaps(st, ct)
    ctx_hash = hashlib.new(
        hname,
        b"hybrid1 pfs rekey\x00"
        + rep_idx.to_bytes(4, "big")
        + rekey_idx.to_bytes(8, "big")
        + len(ek).to_bytes(2, "big")
        + ek
        + len(ct).to_bytes(2, "big")
        + ct,
    ).digest()
    salt = hkdf_expand_label(prev_secret, b"pfs rekey salt", ctx_hash, hlen, hash_alg)
    prk = HKDF.extract(hash_alg, salt, ss_c)
    next_sec = hkdf_expand_label(prk, b"c ap traffic", ctx_hash, hlen, hash_alg)
    return traffic_keys_from_secret(next_sec, b"pfs rekey ap", hash_alg=hash_alg, key_len=key_len)


def compute_finished_verify_data(
    finished_key: bytes,
    transcript_hash: bytes,
    *,
    hash_alg: hashes.HashAlgorithm = _SHA384,
) -> bytes:
    hname, _, _ = _hash_meta(hash_alg)
    return hmac.digest(finished_key, transcript_hash, hname)


class RecordProtector:
    """AES-256-GCM z nonce = IV XOR numer sekwencyjny (RFC 8446 5.3, bez zuzycia entropii na nonce)."""

    MAX_SEQ = 2 ** 64 - 1

    def __init__(self, keys: TrafficKeys):
        self.keys = keys
        self.aead = AESGCM(keys.key)
        self._iv = int.from_bytes(keys.iv, "big")
        self.seq = 0

    def nonce(self, seq: int) -> bytes:
        if seq < 0 or seq > self.MAX_SEQ:
            raise OverflowError("wyczerpany lub niepoprawny licznik rekordow - wymagany rekeying")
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
        pub = priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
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
    """X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): ek||X25519, ct||X25519, sekret ss_ML-KEM || ss_X25519.

    Uwaga nt. losowosci (AUD-13): czesc ML-KEM korzysta z przypisanego zrodla (np. EQRNG Odra 5 w D3),
    natomiast efemeryczny X25519 jest generowany przez wewnetrzny DRBG OpenSSL.
    """

    name = "X25519 + ML-KEM-768"

    def __init__(self, mlkem_kem):
        self._x = ECDHKem("X25519")
        self._m = mlkem_kem
        self.backend = f"OpenSSL + {mlkem_kem.backend}"
        if mlkem_kem.rng_label != "os.urandom":
            self.rng_label = f"{mlkem_kem.rng_label} (ML-KEM) + OpenSSL DRBG (X25519)"
        else:
            self.rng_label = "os.urandom"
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
    return len(
        cls.from_public_bytes(pk).public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


class ECDSASigner:
    name = "ECDSA P-256"
    backend = "OpenSSL"
    rng_label = "os.urandom"

    def keygen(self) -> bytes:
        self._sk = ec.generate_private_key(ec.SECP256R1())
        return self._sk.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg, ec.ECDSA(_SHA256))

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).verify(sig, msg, ec.ECDSA(_SHA256))
            return True
        except InvalidSignature:
            return False

    def spki_len(self, pk: bytes) -> int:
        return len(
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )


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
        return self._sk.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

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


# Realny lancuch certyfikatow X.509 v3 DER (Root CA -> Intermediate CA -> Leaf) dla AUD-09

_OSSL_KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
_OSSL_DSA = {"ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}
_X509_REF_TIME = datetime.datetime(2026, 12, 15, 0, 0, tzinfo=datetime.timezone.utc)


@dataclass(frozen=True)
class X509ChainBundle:
    suite_id: str
    sig_alg: str
    verify_backend: str
    root_der: bytes
    inter_der: bytes
    leaf_der: bytes
    root_cert: x509.Certificate
    root_pk_raw: bytes | None

    @property
    def cert_chain_der_B(self) -> int:
        """Rozmiar przesylanego w TLS Certificate lancucha (leaf + intermediate; root lokalnie)."""
        return len(self.leaf_der) + len(self.inter_der)


def _new_x509_ca_keypair(signer, pool: EQRNGEntropyPool | None):
    """Generuje klucz X.509 kompatybilny z cryptography.x509 (dla EQRNG ML-DSA z ziarna puli)."""
    if isinstance(signer, (OQSSigner, OpenSSLMLDSASigner)):
        cls = _OSSL_DSA[signer.alg]
        if isinstance(pool, EQRNGEntropyPool):
            sk = cls.from_seed_bytes(pool.read(32))
        else:
            sk = cls.generate()
        return sk, None, None
    if isinstance(signer, ECDSASigner):
        return ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(), None
    if isinstance(signer, RSAPSSSigner):
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
        return rsa.generate_private_key(65537, signer.bits), hashes.SHA256(), pss
    raise TypeError(f"Nieobslugiwany typ podpisu dla X.509: {type(signer)!r}")


def _sign_x509_builder(builder: x509.CertificateBuilder, sk, hash_alg, rsa_pad) -> x509.Certificate:
    if rsa_pad is not None:
        return builder.sign(private_key=sk, algorithm=hash_alg, rsa_padding=rsa_pad)
    return builder.sign(private_key=sk, algorithm=hash_alg)


def build_x509_chain_for_suite(suite: "SessionSuite", pool: EQRNGEntropyPool | None = None) -> X509ChainBundle:
    """Buduje prawdziwy lancuch X.509 v3 w DER (Root -> Intermediate -> Leaf) dla danego zestawu."""
    src_pool = pool if isinstance(pool, EQRNGEntropyPool) else (
        suite.rng_source if isinstance(suite.rng_source, EQRNGEntropyPool) else None
    )
    root_sk, h_alg, r_pad = _new_x509_ca_keypair(suite.signer, src_pool)
    inter_sk, _, _ = _new_x509_ca_keypair(suite.signer, src_pool)
    leaf_sk, _, _ = _new_x509_ca_keypair(suite.signer, src_pool)

    t0 = _X509_REF_TIME - datetime.timedelta(days=15)
    root_dn = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PWR Critical Infrastructure PKI"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"PWR Root CA ({suite.signer.name})"),
    ])
    inter_dn = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PWR Critical Infrastructure PKI"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"PWR Grid Intermediate CA ({suite.signer.name})"),
    ])
    leaf_dn = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PWR Critical Infrastructure PKI"),
        x509.NameAttribute(NameOID.COMMON_NAME, "ied-substation01.grid.pwr.local"),
    ])

    ca_ku = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=True,
        crl_sign=True, encipher_only=False, decipher_only=False,
    )
    leaf_ku = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=False,
        crl_sign=False, encipher_only=False, decipher_only=False,
    )

    root_b = (
        x509.CertificateBuilder()
        .subject_name(root_dn).issuer_name(root_dn)
        .public_key(root_sk.public_key()).serial_number(1000)
        .not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=7300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(ca_ku, critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_sk.public_key()), critical=False)
    )
    root_cert = _sign_x509_builder(root_b, root_sk, h_alg, r_pad)

    inter_b = (
        x509.CertificateBuilder()
        .subject_name(inter_dn).issuer_name(root_dn)
        .public_key(inter_sk.public_key()).serial_number(2000)
        .not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(ca_ku, critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_sk.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_sk.public_key()), critical=False)
    )
    inter_cert = _sign_x509_builder(inter_b, root_sk, h_alg, r_pad)

    leaf_b = (
        x509.CertificateBuilder()
        .subject_name(leaf_dn).issuer_name(inter_dn)
        .public_key(leaf_sk.public_key()).serial_number(3000)
        .not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(leaf_ku, critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("ied-substation01.grid.pwr.local")]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_sk.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(inter_sk.public_key()), critical=False)
    )
    leaf_cert = _sign_x509_builder(leaf_b, inter_sk, h_alg, r_pad)

    root_pk_raw = root_sk.public_key().public_bytes_raw() if isinstance(suite.signer, OQSSigner) else None
    return X509ChainBundle(
        suite_id=suite.sid,
        sig_alg=suite.signer.name,
        verify_backend=suite.signer.backend,
        root_der=root_cert.public_bytes(serialization.Encoding.DER),
        inter_der=inter_cert.public_bytes(serialization.Encoding.DER),
        leaf_der=leaf_cert.public_bytes(serialization.Encoding.DER),
        root_cert=root_cert,
        root_pk_raw=root_pk_raw,
    )


def verify_x509_chain(bundle: X509ChainBundle, suite: "SessionSuite") -> bool:
    """Parsuje DER leaf + intermediate, sprawdza wiezy X.509 v3 oraz weryfikuje 2 podpisy lancucha."""
    c_leaf = x509.load_der_x509_certificate(bundle.leaf_der)
    c_inter = x509.load_der_x509_certificate(bundle.inter_der)
    c_root = bundle.root_cert

    if c_leaf.issuer != c_inter.subject or c_inter.issuer != c_root.subject:
        return False
    if not (c_leaf.not_valid_before_utc <= _X509_REF_TIME <= c_leaf.not_valid_after_utc):
        return False
    if not (c_inter.not_valid_before_utc <= _X509_REF_TIME <= c_inter.not_valid_after_utc):
        return False
    bc_inter = c_inter.extensions.get_extension_for_class(x509.BasicConstraints).value
    bc_leaf = c_leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
    if not bc_inter.ca or bc_leaf.ca:
        return False

    if isinstance(suite.signer, OQSSigner):
        inter_pk_raw = c_inter.public_key().public_bytes_raw()
        ok_leaf = suite.signer.verify(c_leaf.tbs_certificate_bytes, c_leaf.signature, inter_pk_raw)
        ok_inter = suite.signer.verify(c_inter.tbs_certificate_bytes, c_inter.signature, bundle.root_pk_raw)
        return bool(ok_leaf and ok_inter)

    try:
        c_leaf.verify_directly_issued_by(c_inter)
        c_inter.verify_directly_issued_by(c_root)
        return True
    except Exception:  # noqa: BLE001
        return False


# Warstwa 3: zestawy sesyjne i model handshake'u w stylu TLS 1.3 (RFC 8446 4.4 / 7.1)

CV_PREFIX = b" " * 64 + b"TLS 1.3, server CertificateVerify\x00"
FINISHED_LEN_SHA384 = 48


@dataclass
class SessionSuite:
    sid: str
    label: str
    kem: object
    signer: object
    nist_level: str
    rng_source: object = None
    is_control: bool = False
    rng_architecture_note: str = ""
    server_pk: bytes | None = field(default=None, repr=False)
    sign_keygen_ns: int | None = None

    @property
    def rng_label(self) -> str:
        if self.sid == "D3":
            return f"{_source_label(self.rng_source)} (ML-KEM/ML-DSA/Hello) + OpenSSL DRBG (X25519)"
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
    client_hs_keys: TrafficKeys
    server_hs_keys: TrafficKeys
    client_ap_keys: TrafficKeys
    server_ap_keys: TrafficKeys
    model_type: str = "tls13_style_1rtt_sha384"

    @property
    def client_keys(self) -> TrafficKeys:
        """Klucz aplikacyjny klienta (c ap traffic) - nigdy klucz fazy handshake/Finished."""
        return self.client_ap_keys

    @property
    def server_keys(self) -> TrafficKeys:
        """Klucz aplikacyjny serwera (s ap traffic)."""
        return self.server_ap_keys

    @property
    def total_ns(self) -> int:
        return self.t_kem_ns + self.t_kdf_aead_ns + self.t_sig_ns


@dataclass(frozen=True)
class HandshakeTranscriptMessages:
    ch_msg: bytes
    sh_msg: bytes
    ee_msg: bytes
    cert_msg: bytes
    cv_msg: bytes
    s_fin_record: bytes
    s_fin_aad: bytes
    c_fin_record: bytes
    c_fin_aad: bytes
    ss_client: bytes
    ss_server: bytes


def verify_client_side_transcript(
    ss_client: bytes,
    ch_msg: bytes,
    sh_msg: bytes,
    ee_msg: bytes,
    cert_msg: bytes,
    cv_msg: bytes,
    s_fin_record: bytes,
    s_fin_aad: bytes,
    server_pk: bytes,
    signer,
    *,
    skip_signature_check: bool = False,
) -> tuple[bool, bool, TrafficKeys, TrafficKeys]:
    """Weryfikacja transkryptu po stronie klienta: CertificateVerify oraz server Finished (obejmujacy CV!)."""
    h = hashlib.sha384()
    h.update(ch_msg)
    h.update(sh_msg)
    th_sh = h.digest()

    c_hs_secret, c_c_hs, c_s_hs = tls13_derive_handshake_phase(ss_client, th_sh, hash_alg=_SHA384)

    h.update(ee_msg)
    h.update(cert_msg)
    th_cert = h.digest()

    sig_rx = cv_msg[4:]
    ok_cv = True if skip_signature_check else bool(signer.verify(CV_PREFIX + th_cert, sig_rx, server_pk))

    # Kluczowy wymog RFC 8446 4.4.4: CertificateVerify wchodzi do hasha transkryptu PRZED Finished
    h.update(cv_msg)
    th_cv = h.digest()

    s_fin_plain = RecordProtector(c_s_hs).open(s_fin_record, s_fin_aad)
    if s_fin_plain[-1:] != b"\x16" or s_fin_plain[:4] != b"\x14\x00\x00\x30":
        return ok_cv, False, c_c_hs, c_s_hs
    s_fin_msg = s_fin_plain[:-1]
    expected_verify = compute_finished_verify_data(c_s_hs.finished_key, th_cv, hash_alg=_SHA384)
    ok_fin = hmac.compare_digest(s_fin_msg[4:52], expected_verify)

    h.update(s_fin_msg)
    th_sfin = h.digest()
    _, c_ap, s_ap = tls13_derive_application_phase(c_hs_secret, th_sfin, hash_alg=_SHA384)
    return ok_cv, ok_fin, c_ap, s_ap


_HANDSHAKE_CONN_SEQ = 0


def tls13_handshake(suite: SessionSuite, *, return_messages: bool = False):
    """Model handshake'u 1-RTT w stylu TLS 1.3 (TLS_AES_256_GCM_SHA384, RFC 8446 4.4 i 7.1).

    Kolejnosc: ClientHello -> ServerHello -> hs_keys(TH_sh) -> EncryptedExtensions -> Certificate
    -> CertificateVerify(TH_cert) -> server Finished(TH_cv, szyfrowane server_hs_keys)
    -> ap_keys(TH_sfin) -> client Finished(TH_sfin, szyfrowane client_hs_keys).
    W wariantach EQRNG (D1/D2/D3) zarowno client_random (32 B), jak i server_random (32 B)
    pochodza bezposrednio z puli EQRNG (zero wywolan os.urandom w sciezce handshake dla D1/D2).
    """
    if suite.server_pk is None:
        raise RuntimeError(f"[{suite.sid}] brak klucza certyfikatu serwera (wywolaj provision_server_certificate)")
    kem, signer = suite.kem, suite.signer
    pool = suite.rng_source if isinstance(suite.rng_source, EQRNGEntropyPool) else None
    pc = time.perf_counter_ns

    # 1. Wymiana klucza KEM / ECDHE
    t0 = pc()
    c_share, c_state = kem.keygen()
    s_share, ss_server = kem.encaps(c_share)
    ss_client = kem.decaps(c_state, s_share)
    t1 = pc()

    # 2a. Hello + Handshake Secret + komunikaty przed podpisem
    t2 = pc()
    if pool is not None:
        c_rand = pool.read(32)
        s_rand = pool.read(32)
    else:
        c_rand = os.urandom(32)
        s_rand = os.urandom(32)

    global _HANDSHAKE_CONN_SEQ
    _HANDSHAKE_CONN_SEQ += 1
    conn_ext = _HANDSHAKE_CONN_SEQ.to_bytes(8, "big")
    ch_msg = b"\x01" + c_rand + len(c_share).to_bytes(2, "big") + c_share + conn_ext
    sh_msg = b"\x02" + s_rand + len(s_share).to_bytes(2, "big") + s_share

    hs_hash = hashlib.sha384()
    hs_hash.update(ch_msg)
    hs_hash.update(sh_msg)
    th_sh = hs_hash.digest()

    s_hs_secret, s_c_hs, s_s_hs = tls13_derive_handshake_phase(ss_server, th_sh, hash_alg=_SHA384)
    c_hs_secret, c_c_hs, c_s_hs = tls13_derive_handshake_phase(ss_client, th_sh, hash_alg=_SHA384)

    ee_msg = b"\x08\x00\x00\x02\x00\x00"
    cert_msg = b"\x0b" + len(suite.server_pk).to_bytes(3, "big") + suite.server_pk
    hs_hash.update(ee_msg)
    hs_hash.update(cert_msg)
    th_cert = hs_hash.digest()
    t3 = pc()

    # 2b. CertificateVerify (przed Finished!)
    cv_to_sign = CV_PREFIX + th_cert
    sig = signer.sign(cv_to_sign)
    cv_msg = b"\x0f" + len(sig).to_bytes(3, "big") + sig
    ok_cv = signer.verify(CV_PREFIX + th_cert, cv_msg[4:], suite.server_pk)
    t4 = pc()

    # 2c. Transkrypt z CertificateVerify -> server Finished -> Master Secret (ap_keys) -> client Finished
    hs_hash.update(cv_msg)
    th_cv = hs_hash.digest()

    s_verify_data = compute_finished_verify_data(s_s_hs.finished_key, th_cv, hash_alg=_SHA384)
    s_fin_msg = b"\x14\x00\x00\x30" + s_verify_data
    s_fin_aad = tls_record_aad(FINISHED_LEN_SHA384 + 4 + 1 + 16)
    s_fin_record = RecordProtector(s_s_hs).seal(s_fin_msg + b"\x16", s_fin_aad)

    s_fin_rx = RecordProtector(c_s_hs).open(s_fin_record, s_fin_aad)
    c_expected_sfin = compute_finished_verify_data(c_s_hs.finished_key, th_cv, hash_alg=_SHA384)
    ok_sfin = hmac.compare_digest(s_fin_rx[4:52], c_expected_sfin)

    hs_hash.update(s_fin_msg)
    th_sfin = hs_hash.digest()

    _, s_c_ap, s_s_ap = tls13_derive_application_phase(s_hs_secret, th_sfin, hash_alg=_SHA384)
    _, c_c_ap, c_s_ap = tls13_derive_application_phase(c_hs_secret, th_sfin, hash_alg=_SHA384)

    c_verify_data = compute_finished_verify_data(c_c_hs.finished_key, th_sfin, hash_alg=_SHA384)
    c_fin_msg = b"\x14\x00\x00\x30" + c_verify_data
    c_fin_aad = tls_record_aad(FINISHED_LEN_SHA384 + 4 + 1 + 16)
    c_fin_record = RecordProtector(c_c_hs).seal(c_fin_msg + b"\x16", c_fin_aad)
    c_fin_rx = RecordProtector(s_c_hs).open(c_fin_record, c_fin_aad)
    s_expected_cfin = compute_finished_verify_data(s_c_hs.finished_key, th_sfin, hash_alg=_SHA384)
    ok_cfin = hmac.compare_digest(c_fin_rx[4:52], s_expected_cfin)
    t5 = pc()

    if not (ok_cv and ok_sfin and ok_cfin) or ss_client != ss_server:
        raise RuntimeError(f"[{suite.sid}] handshake niespojny")
    if c_c_ap.key != s_c_ap.key or c_s_ap.key != s_s_ap.key:
        raise RuntimeError(f"[{suite.sid}] niezgodnosc kluczy aplikacyjnych klient/serwer")
    all_keys = (c_c_hs.key, c_s_hs.key, c_c_ap.key, c_s_ap.key)
    all_ivs = (c_c_hs.iv, c_s_hs.iv, c_c_ap.iv, c_s_ap.iv)
    if len(set(all_keys)) != 4 or len(set(all_ivs)) != 4:
        raise RuntimeError(f"[{suite.sid}] naruszenie separacji kluczy/IV faz lub kierunkow")

    res = HandshakeResult(
        t_kem_ns=t1 - t0,
        t_kdf_aead_ns=(t3 - t2) + (t5 - t4),
        t_sig_ns=t4 - t3,
        client_share_len=len(c_share),
        server_share_len=len(s_share),
        signature_len=len(sig),
        client_hs_keys=c_c_hs,
        server_hs_keys=s_s_hs,
        client_ap_keys=c_c_ap,
        server_ap_keys=s_s_ap,
    )
    if return_messages:
        msgs = HandshakeTranscriptMessages(
            ch_msg=ch_msg, sh_msg=sh_msg, ee_msg=ee_msg, cert_msg=cert_msg, cv_msg=cv_msg,
            s_fin_record=s_fin_record, s_fin_aad=s_fin_aad,
            c_fin_record=c_fin_record, c_fin_aad=c_fin_aad,
            ss_client=ss_client, ss_server=ss_server,
        )
        return res, msgs
    return res


def build_suites(pool: EQRNGEntropyPool) -> dict[str, SessionSuite]:
    """Warianty A1-D3 oraz kontrole: C1-OSSL/C2-OSSL (PQC z OpenSSL) i C1-CB (liboqs + callback os.urandom)."""
    s = [
        SessionSuite("A1", "X25519 + RSA-3072", ECDHKem("X25519"), RSAPSSSigner(3072), "klasyczny (~128 b)"),
        SessionSuite("A2", "ECDH P-256 + ECDSA P-256", ECDHKem("ECDH P-256"), ECDSASigner(), "klasyczny (128 b)"),
        SessionSuite("A3", "ECDH P-521 + RSA-4096", ECDHKem("ECDH P-521"), RSAPSSSigner(4096), "klasyczny (~150-256 b)"),
        SessionSuite(
            "B", "X25519 + ML-KEM-768 + ML-DSA-65",
            HybridX25519MLKEM768(OQSKem("ML-KEM-768")), OQSSigner("ML-DSA-65"),
            "NIST L3 + klasyczny",
        ),
        SessionSuite("C1", "ML-KEM-768 + ML-DSA-65", OQSKem("ML-KEM-768"), OQSSigner("ML-DSA-65"), "NIST L3"),
        SessionSuite("C2", "ML-KEM-1024 + ML-DSA-87", OQSKem("ML-KEM-1024"), OQSSigner("ML-DSA-87"), "NIST L5"),
        SessionSuite(
            "D1", "ML-KEM-768 + ML-DSA-65 (EQRNG)",
            OQSKem("ML-KEM-768", pool), OQSSigner("ML-DSA-65", pool),
            "NIST L3", rng_source=pool,
            rng_architecture_note="100% losowosci handshake (ML-KEM, ML-DSA, ClientHello/ServerHello.random) z puli EQRNG.",
        ),
        SessionSuite(
            "D2", "ML-KEM-1024 + ML-DSA-87 (EQRNG)",
            OQSKem("ML-KEM-1024", pool), OQSSigner("ML-DSA-87", pool),
            "NIST L5", rng_source=pool,
            rng_architecture_note="100% losowosci handshake (ML-KEM, ML-DSA, ClientHello/ServerHello.random) z puli EQRNG.",
        ),
        SessionSuite(
            "D3", "X25519 + ML-KEM-768 + ML-DSA-65 (EQRNG)",
            HybridX25519MLKEM768(OQSKem("ML-KEM-768", pool)), OQSSigner("ML-DSA-65", pool),
            "NIST L3 + klasyczny", rng_source=pool,
            rng_architecture_note=(
                "Hybryda przejsciowa: ML-KEM-768, ML-DSA-65 oraz ClientHello/ServerHello.random pobieraja bity "
                "z puli EQRNG Odra 5, natomiast efemeryczny udzial X25519 korzysta z wewnetrznego DRBG OpenSSL."
            ),
        ),
        SessionSuite(
            "C1-OSSL", "ML-KEM-768 + ML-DSA-65 [OpenSSL]",
            OpenSSLMLKem("ML-KEM-768"), OpenSSLMLDSASigner("ML-DSA-65"),
            "NIST L3", is_control=True,
        ),
        SessionSuite(
            "C2-OSSL", "ML-KEM-1024 + ML-DSA-87 [OpenSSL]",
            OpenSSLMLKem("ML-KEM-1024"), OpenSSLMLDSASigner("ML-DSA-87"),
            "NIST L5", is_control=True,
        ),
        SessionSuite(
            "C1-CB", "ML-KEM-768 + ML-DSA-65 (callback os.urandom)",
            OQSKem("ML-KEM-768", URANDOM_CALLBACK), OQSSigner("ML-DSA-65", URANDOM_CALLBACK),
            "NIST L3", rng_source=URANDOM_CALLBACK, is_control=True,
        ),
    ]
    return {x.sid: x for x in s}


MAIN_SUITES = ("A1", "A2", "A3", "B", "C1", "C2", "D1", "D2", "D3")
ALL_SUITES = ("A1", "A2", "A3", "B", "C1", "C2", "D1", "D2", "D3", "C1-OSSL", "C2-OSSL", "C1-CB")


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


# Obowiazkowy test kryptograficzny: dowod wstrzykniecia EQRNG + KAT TLS 1.3 + brak kolizji nonce

EXPECTED_DRAWS = {
    "ML-KEM-768.KeyGen": 64,
    "ML-KEM-768.Encaps": 32,
    "ML-KEM-1024.KeyGen": 64,
    "ML-KEM-1024.Encaps": 32,
    "ML-DSA-65.KeyGen": 32,
    "ML-DSA-65.Sign": 32,
    "ML-DSA-87.KeyGen": 32,
    "ML-DSA-87.Sign": 32,
}

# Wektory testowe RFC 8448 sekcja 3 (Simple 1-RTT Handshake, TLS_AES_128_GCM_SHA256)
RFC8448_VEC = {
    "ecdhe": bytes.fromhex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"),
    "th_hello": bytes.fromhex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"),
    "th_sfin": bytes.fromhex("9608102a0f1ccc6db6250b7b7e417b1a000eaaa3d875957a2209887322572007"),
    "early_secret": "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a",
    "derived_early": "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba",
    "hs_secret": "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
    "c_hs_secret": "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
    "c_hs_key": "dbfaa693d1762c5b666af5d950258d01",
    "c_hs_iv": "5bd3c71b836e0b76bb73265f",
    "s_hs_secret": "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
    "s_hs_key": "3fce516009c21727d0f2e4e86ee403bc",
    "s_hs_iv": "5d313eb2671276ee13000b30",
    "s_hs_finished_key": "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8",
    "master_secret": "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
    "c_ap_secret": "e791a1233852d7a23e14cf5a3a300744a9ba87d1b47fbe181dc94677a4ac7a18",
    "s_ap_secret": "938d469b6476687ce4b3cfab493458cb5466a74f95a2112543730584abeba5e4",
}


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


def verify_eqrng_injection(
    pool: EQRNGEntropyPool,
    *,
    _fault_equal_keys: bool = False,
) -> dict:
    """Twarda weryfikacja: pobor bajtow (w tym Sign 32 B), determinizm, zgodnosc z OpenSSL,
    KAT RFC 8448 (SHA-256) i SHA-384, separacja 4 kluczy, wiazanie CV przed Finished,
    brak kolizji (key, nonce) oraz zachowanie fail-closed.
    """
    log.info("=== verify_eqrng_injection (pula %s, %d B) ===", pool.name, pool.size)
    checks: list = []
    draws: dict = {}

    # Izolowany bufor w pamieci dla testow determinizmu (nie wymaga reset() na puli glownej!)
    det_pool = EQRNGEntropyPool.from_bytes(
        pool.read(1024), f"{pool.name}-determinizm", allow_replay=True
    )

    with eqrng_as_oqs_rng(det_pool) as hook:
        for alg in ("ML-KEM-768", "ML-KEM-1024"):
            kem, enc = oqs.KeyEncapsulation(alg), oqs.KeyEncapsulation(alg)

            def keygen():
                return kem.generate_keypair(), kem.export_secret_key()

            (ek1, dk1), off, req = _draw(hook, det_pool, keygen)
            draws[f"{alg}.KeyGen"] = {"bytes": sum(req), "calls": req}
            seed = det_pool.peek(off, sum(req))
            det_pool.reset(off, reason="test determinizmu")
            (ek2, dk2), _, _ = _draw(hook, det_pool, keygen)
            (ek3, dk3), _, _ = _draw(hook, det_pool, keygen)
            _check(checks, f"{alg}.KeyGen pobor", sum(req) == EXPECTED_DRAWS[f"{alg}.KeyGen"], f"{sum(req)} B {req}")
            _check(checks, f"{alg}.KeyGen determinizm", ek1 == ek2 and dk1 == dk2, "ek1 == ek2, dk1 == dk2")
            _check(checks, f"{alg}.KeyGen roznosc", ek1 != ek3 and dk1 != dk3, "ek1 != ek3, dk1 != dk3")

            (ct1, ss1), off, req = _draw(hook, det_pool, lambda: enc.encap_secret(ek1))
            draws[f"{alg}.Encaps"] = {"bytes": sum(req), "calls": req}
            det_pool.reset(off, reason="test determinizmu")
            (ct2, ss2), _, _ = _draw(hook, det_pool, lambda: enc.encap_secret(ek1))
            (ct3, ss3), _, _ = _draw(hook, det_pool, lambda: enc.encap_secret(ek1))
            _check(checks, f"{alg}.Encaps pobor", sum(req) == EXPECTED_DRAWS[f"{alg}.Encaps"], f"{sum(req)} B {req}")
            _check(checks, f"{alg}.Encaps determinizm", ct1 == ct2 and ss1 == ss2, "ct1 == ct2, ss1 == ss2")
            _check(checks, f"{alg}.Encaps roznosc", ct1 != ct3 and ss1 != ss3, "ct1 != ct3, ss1 != ss3")
            dec = oqs.KeyEncapsulation(alg, secret_key=dk1)
            _check(checks, f"{alg}.Decaps poprawnosc", dec.decap_secret(ct1) == ss1, "Decaps(dk1, ct1) == ss1")
            _check(
                checks, f"{alg}.Decaps odrzucenie niejawne",
                dec.decap_secret(_flip(ct1, 7)) != ss1,
                "zmieniony ct -> inny sekret (FIPS 203 implicit rejection)",
            )

            ossl = _OSSL_KEM[alg].from_seed_bytes(seed)
            _check(
                checks, f"{alg} zgodnosc liboqs/OpenSSL (seed d||z z EQRNG)",
                ossl.public_key().public_bytes_raw() == ek1 and ossl.decapsulate(ct1) == ss1,
                "OpenSSL.from_seed(EQRNG) -> ten sam ek; Decaps_OpenSSL(ct1) == ss1",
            )

        for alg in ("ML-DSA-65", "ML-DSA-87"):
            sig_obj = oqs.Signature(alg)
            verifier = oqs.Signature(alg)
            msg = b"Hybryda 1 / IEC 61850 / " + alg.encode()

            def keygen():
                return sig_obj.generate_keypair(), sig_obj.export_secret_key()

            (pk1, sk1), off, req = _draw(hook, det_pool, keygen)
            draws[f"{alg}.KeyGen"] = {"bytes": sum(req), "calls": req}
            xi = det_pool.peek(off, sum(req))
            det_pool.reset(off, reason="test determinizmu")
            (pk2, sk2), _, _ = _draw(hook, det_pool, keygen)
            (pk3, sk3), _, _ = _draw(hook, det_pool, keygen)
            _check(checks, f"{alg}.KeyGen pobor", sum(req) == EXPECTED_DRAWS[f"{alg}.KeyGen"], f"{sum(req)} B {req}")
            _check(checks, f"{alg}.KeyGen determinizm", pk1 == pk2 and sk1 == sk2, "pk1 == pk2, sk1 == sk2")
            _check(checks, f"{alg}.KeyGen roznosc", pk1 != pk3, "pk1 != pk3")

            signer = oqs.Signature(alg, secret_key=sk1)
            sig1, off, req = _draw(hook, det_pool, lambda: signer.sign(msg))
            draws[f"{alg}.Sign"] = {
                "bytes": sum(req),
                "calls": req,
                "mode": "hedged (rnd z EQRNG)" if sum(req) == 32 else "deterministyczny",
            }
            det_pool.reset(off, reason="test determinizmu")
            sig2, _, _ = _draw(hook, det_pool, lambda: signer.sign(msg))
            sig3, _, _ = _draw(hook, det_pool, lambda: signer.sign(msg))
            _check(checks, f"{alg}.Sign pobor", sum(req) == EXPECTED_DRAWS[f"{alg}.Sign"], f"{sum(req)} B {req}")
            _check(checks, f"{alg}.Sign determinizm", sig1 == sig2, "sig1 == sig2 (ten sam rnd z puli)")
            _check(checks, f"{alg}.Sign roznosc", sig1 != sig3, "sig1 != sig3 (rozny rnd z puli)")
            _check(checks, f"{alg}.Verify poprawny", verifier.verify(msg, sig1, pk1), "")
            _check(checks, f"{alg}.Verify odrzuca zmieniona wiadomosc", not verifier.verify(_flip(msg, 0), sig1, pk1), "")
            _check(checks, f"{alg}.Verify odrzuca zmieniony podpis", not verifier.verify(msg, _flip(sig1, 100), pk1), "")

            ossl = _OSSL_DSA[alg].from_seed_bytes(xi)
            ossl_ok = True
            try:
                ossl.public_key().verify(sig1, msg)
            except InvalidSignature:
                ossl_ok = False
            _check(
                checks, f"{alg} zgodnosc liboqs/OpenSSL (seed xi z EQRNG)",
                ossl.public_key().public_bytes_raw() == pk1 and ossl_ok,
                "OpenSSL.from_seed(EQRNG) -> ten sam pk; OpenSSL weryfikuje podpis liboqs",
            )

    # KAT harmonogramu RFC 8448 sekcja 3 (SHA-256) oraz sprawdzenie SHA-384 (AUD-02, AUD-06, AUD-08)
    hs_256, c_hs_256, s_hs_256 = tls13_derive_handshake_phase(
        RFC8448_VEC["ecdhe"], RFC8448_VEC["th_hello"], hash_alg=_SHA256, key_len=16
    )
    ms_256, c_ap_256, s_ap_256 = tls13_derive_application_phase(
        hs_256, RFC8448_VEC["th_sfin"], hash_alg=_SHA256, key_len=16
    )
    kat_ok = (
        _EARLY_SECRET_256.hex() == RFC8448_VEC["early_secret"]
        and _DERIVED_SALT_256.hex() == RFC8448_VEC["derived_early"]
        and hs_256.hex() == RFC8448_VEC["hs_secret"]
        and c_hs_256.secret.hex() == RFC8448_VEC["c_hs_secret"]
        and c_hs_256.key.hex() == RFC8448_VEC["c_hs_key"]
        and c_hs_256.iv.hex() == RFC8448_VEC["c_hs_iv"]
        and s_hs_256.secret.hex() == RFC8448_VEC["s_hs_secret"]
        and s_hs_256.key.hex() == RFC8448_VEC["s_hs_key"]
        and s_hs_256.iv.hex() == RFC8448_VEC["s_hs_iv"]
        and s_hs_256.finished_key.hex() == RFC8448_VEC["s_hs_finished_key"]
        and ms_256.hex() == RFC8448_VEC["master_secret"]
        and c_ap_256.secret.hex() == RFC8448_VEC["c_ap_secret"]
        and s_ap_256.secret.hex() == RFC8448_VEC["s_ap_secret"]
    )
    _check(checks, "TLS 1.3 KAT RFC 8448 sekcja 3 (HKDF-SHA256)", kat_ok, "zgodnosc bitowa sekretow z RFC 8448")

    th384_a = hashlib.sha384(b"hello-384").digest()
    th384_b = hashlib.sha384(b"sfin-384").digest()
    hs_384, c_hs_384, s_hs_384 = tls13_derive_handshake_phase(b"\x42" * 32, th384_a, hash_alg=_SHA384, key_len=32)
    ms_384, c_ap_384, s_ap_384 = tls13_derive_application_phase(hs_384, th384_b, hash_alg=_SHA384, key_len=32)
    sha384_ok = (
        len(hs_384) == 48
        and len(ms_384) == 48
        and len(c_ap_384.key) == 32
        and len(c_ap_384.iv) == 12
        and len(c_ap_384.finished_key) == 48
        and c_ap_384.hash_name == "SHA384"
    )
    _check(checks, "TLS 1.3 harmonogram HKDF-SHA384 (TLS_AES_256_GCM_SHA384)", sha384_ok, "48 B PRK/Finished, 32 B AES-256")

    # Pelny handshake EQRNG D1 pod NonceReuseGuard: separacja 4 kluczy, wiazanie CV przed Finished, rekeying
    with NonceReuseGuard(raise_on_reuse=True) as nguard:
        d1_test = SessionSuite(
            "D1-verify", "ML-KEM-768 + ML-DSA-65 (EQRNG)",
            OQSKem("ML-KEM-768", pool), OQSSigner("ML-DSA-65", pool),
            "NIST L3", rng_source=pool,
        )
        with d1_test.rng():
            d1_test.provision_server_certificate()
            hs_res, msgs = tls13_handshake(d1_test, return_messages=True)

        c_hs_k = hs_res.client_hs_keys
        s_hs_k = hs_res.server_hs_keys
        c_ap_k = hs_res.server_ap_keys if _fault_equal_keys else hs_res.client_ap_keys
        s_ap_k = hs_res.server_ap_keys

        four_keys_distinct = (
            len({c_hs_k.key, s_hs_k.key, c_ap_k.key, s_ap_k.key}) == 4
            and len({c_hs_k.iv, s_hs_k.iv, c_ap_k.iv, s_ap_k.iv}) == 4
        )
        _check(
            checks, "Separacja 4 kluczy i IV (c_hs, s_hs, c_ap, s_ap)",
            four_keys_distinct,
            "brak wspoldzielenia klucza Finished z ruchem aplikacyjnym i kierunkami",
        )

        # Test negatywny AUD-07: zmiana 1 bajtu CertificateVerify MUSI uniewaznic Finished serwera
        tampered_cv = _flip(msgs.cv_msg, len(msgs.cv_msg) // 2)
        _, ok_fin_tampered, _, _ = verify_client_side_transcript(
            msgs.ss_client, msgs.ch_msg, msgs.sh_msg, msgs.ee_msg,
            msgs.cert_msg, tampered_cv, msgs.s_fin_record, msgs.s_fin_aad,
            d1_test.server_pk, d1_test.signer, skip_signature_check=True,
        )
        _check(
            checks, "Wiazanie CertificateVerify w transkrypcie server Finished",
            not ok_fin_tampered,
            "modyfikacja 1 B CertificateVerify odrzucona przez HMAC Finished",
        )

        # Sekwencja rekordow aplikacyjnych + KeyUpdate + PFS ML-KEM rekeying bez kolizji (key, nonce)
        tx_ap = RecordProtector(c_ap_k)
        rx_ap = RecordProtector(c_ap_k)
        msg160 = b"IEC-61850-GOOSE-" * 10
        aad160 = tls_record_aad(len(msg160) + 16)
        dec_ok = True
        for _ in range(16):
            ct_rec = tx_ap.seal(msg160, aad160)
            if rx_ap.open(ct_rec, aad160) != msg160:
                dec_ok = False
        ku_keys = tls13_key_update(c_ap_k)
        tx_ku = RecordProtector(ku_keys)
        for _ in range(8):
            tx_ku.seal(msg160, aad160)
        with d1_test.rng():
            pfs_keys = pfs_mlkem_rekey(d1_test.kem, ku_keys.secret, rep_idx=0, rekey_idx=1)
        tx_pfs = RecordProtector(pfs_keys)
        for _ in range(8):
            tx_pfs.seal(msg160, aad160)

        _check(checks, "AES-256-GCM deszyfrowanie na kluczu aplikacyjnym", dec_ok, "16 rekordow c_ap")
        _check(
            checks, "Zero kolizji (key, nonce) handshake -> aplikacja -> KeyUpdate -> PFS rekey",
            nguard.collision_count == 0 and nguard.total_encryptions == 2 + 16 + 8 + 8,
            f"szyfrowan={nguard.total_encryptions}, kolizji={nguard.collision_count}",
        )

    sample_ct = RecordProtector(s_ap_k).seal(msg160, aad160)
    for what, bad_ct, bad_aad in (
        ("bajt szyfrogramu", _flip(sample_ct, 3), aad160),
        ("bajt tagu", _flip(sample_ct, len(sample_ct) - 1), aad160),
        ("AAD (naglowek rekordu)", sample_ct, _flip(aad160, 4)),
    ):
        try:
            RecordProtector(s_ap_k).open(bad_ct, bad_aad)
            rejected = False
        except InvalidTag:
            rejected = True
        _check(checks, f"AES-256-GCM odrzuca zmieniony {what}", rejected, "InvalidTag")
    _check(
        checks, "AES-256-GCM nonce = IV XOR seq",
        RecordProtector(s_ap_k).nonce(1) != RecordProtector(s_ap_k).nonce(0),
        "deterministyczny licznik RFC 8446 5.3, bez poboru entropii",
    )

    otp = OTPCipher(pool)
    pt = b"OTP-test-payload" * 64
    ct_otp, off = otp.encrypt(pt)
    _check(checks, "OTP round-trip", otp.decrypt(ct_otp, pool.peek(off, len(pt))) == pt, "1024 B klucza = 1024 B danych")

    tiny = EQRNGEntropyPool.from_bytes(pool.peek(0, 100), "test-fail-closed", allow_replay=False)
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
    _check(
        checks, "Fail-closed przy wyczerpaniu puli",
        raised and tiny.bytes_remaining == 4,
        "EntropyExhaustedError, brak zawijania (pozostalo 4 B)",
    )
    _check(checks, "Przywrocenie RNG systemowego po bledzie", restored and tiny.calls_count == 2, "")

    reset_blocked = False
    try:
        tiny.reset(0)
    except RuntimeError:
        reset_blocked = True
    _check(checks, "Blokada reset() na puli jednorazowej (allow_replay=False)", reset_blocked, "RuntimeError")

    summary = {
        "pool": pool.name,
        "draws_bytes": draws,
        "expected_bytes": EXPECTED_DRAWS,
        "mldsa_sign_mode": {a: draws[f"{a}.Sign"]["mode"] for a in ("ML-DSA-65", "ML-DSA-87")},
        "key_schedule_hash": "SHA-384 (TLS_AES_256_GCM_SHA384) + KAT RFC 8448 (SHA-256)",
        "checks_count": len(checks),
        "checks": checks,
        "all_passed": all(c["ok"] for c in checks),
    }
    log.info("=== verify_eqrng_injection: %d/%d testow zaliczonych ===", sum(c["ok"] for c in checks), len(checks))
    return summary
