"""Reference figures for the algorithms a bank migration moves between.

Sizes are the standard encodings (FIPS 203/204/205, RFC 8017/8032/7748, the TLS 1.3 hybrid
group drafts); speeds are single-core operations per second on a current x86-64 server
core with AVX2 — the order of magnitude ``openssl speed`` / liboqs report, not a
benchmark of the bank's own servers. Every figure a simulation derives from this table is
labelled ``REFERENCE`` so the page never passes it off as a measurement; replace it with
``openssl speed`` from the target server to tighten the answer.

Roles: ``signature`` (certificates, CertificateVerify, tokens, messages, SSH host keys),
``key_establishment`` (TLS / SSH key exchange, RSA key transport) and ``symmetric``.
"""

from __future__ import annotations

import re
from typing import Any

#: name → figures. Sizes in bytes; ``sign``/``verify`` in operations per second per core;
#: ``client_ms``/``server_ms``: CPU per handshake for a key-establishment algorithm.
ALGORITHMS: dict[str, dict[str, Any]] = {
    # -- classical signatures ------------------------------------------------ #
    "RSA-1024": {"family": "RSA", "roles": ("signature", "key_establishment"), "public_key": 128, "signature": 128,
                 "private_key": 610, "sign": 9000, "verify": 140000, "pqc": False, "security_bits": 80},
    "RSA-2048": {"family": "RSA", "roles": ("signature", "key_establishment"), "public_key": 256, "signature": 256,
                 "private_key": 1190, "sign": 1700, "verify": 55000, "pqc": False, "security_bits": 112},
    "RSA-3072": {"family": "RSA", "roles": ("signature", "key_establishment"), "public_key": 384, "signature": 384,
                 "private_key": 1770, "sign": 600, "verify": 27000, "pqc": False, "security_bits": 128},
    "RSA-4096": {"family": "RSA", "roles": ("signature", "key_establishment"), "public_key": 512, "signature": 512,
                 "private_key": 2350, "sign": 260, "verify": 16000, "pqc": False, "security_bits": 152},
    "ECDSA-P256": {"family": "ECDSA", "roles": ("signature",), "public_key": 65, "signature": 72,
                   "private_key": 121, "sign": 45000, "verify": 15000, "pqc": False, "security_bits": 128},
    "ECDSA-P384": {"family": "ECDSA", "roles": ("signature",), "public_key": 97, "signature": 104,
                   "private_key": 167, "sign": 1900, "verify": 2300, "pqc": False, "security_bits": 192},
    "Ed25519": {"family": "EdDSA", "roles": ("signature",), "public_key": 32, "signature": 64,
                "private_key": 48, "sign": 60000, "verify": 20000, "pqc": False, "security_bits": 128},
    # -- classical key establishment ----------------------------------------- #
    "X25519": {"family": "ECDH", "roles": ("key_establishment",), "client_share": 32, "server_share": 32,
               "client_ms": 0.08, "server_ms": 0.08, "pqc": False, "security_bits": 128},
    "ECDH-P256": {"family": "ECDH", "roles": ("key_establishment",), "client_share": 65, "server_share": 65,
                  "client_ms": 0.12, "server_ms": 0.12, "pqc": False, "security_bits": 128},
    "DH-2048": {"family": "DH", "roles": ("key_establishment",), "client_share": 256, "server_share": 256,
                "client_ms": 1.4, "server_ms": 1.4, "pqc": False, "security_bits": 112},
    #: TLS 1.2 RSA key transport: the client encrypts the premaster secret to the server's key
    "RSA-KT-2048": {"family": "RSA", "roles": ("key_establishment",), "client_share": 256, "server_share": 0,
                    "client_ms": 0.02, "server_ms": 0.59, "pqc": False, "security_bits": 112,
                    "note": "no forward secrecy"},
    # -- post-quantum key establishment (FIPS 203) --------------------------- #
    "ML-KEM-512": {"family": "ML-KEM", "roles": ("key_establishment",), "client_share": 800, "server_share": 768,
                   "client_ms": 0.02, "server_ms": 0.01, "pqc": True, "security_bits": 128, "private_key": 1632},
    "ML-KEM-768": {"family": "ML-KEM", "roles": ("key_establishment",), "client_share": 1184, "server_share": 1088,
                   "client_ms": 0.03, "server_ms": 0.015, "pqc": True, "security_bits": 192, "private_key": 2400},
    "ML-KEM-1024": {"family": "ML-KEM", "roles": ("key_establishment",), "client_share": 1568, "server_share": 1568,
                    "client_ms": 0.04, "server_ms": 0.02, "pqc": True, "security_bits": 256, "private_key": 3168},
    "X25519MLKEM768": {"family": "ML-KEM", "roles": ("key_establishment",), "client_share": 1216,
                       "server_share": 1120, "client_ms": 0.11, "server_ms": 0.095, "pqc": True, "hybrid": True,
                       "security_bits": 192, "private_key": 2432},
    # -- post-quantum signatures (FIPS 204 / 205 / FN-DSA) -------------------- #
    "ML-DSA-44": {"family": "ML-DSA", "roles": ("signature",), "public_key": 1312, "signature": 2420,
                  "private_key": 2560, "sign": 10000, "verify": 30000, "pqc": True, "security_bits": 128},
    "ML-DSA-65": {"family": "ML-DSA", "roles": ("signature",), "public_key": 1952, "signature": 3309,
                  "private_key": 4032, "sign": 6000, "verify": 19000, "pqc": True, "security_bits": 192},
    "ML-DSA-87": {"family": "ML-DSA", "roles": ("signature",), "public_key": 2592, "signature": 4627,
                  "private_key": 4896, "sign": 4500, "verify": 11000, "pqc": True, "security_bits": 256},
    "SLH-DSA-128s": {"family": "SLH-DSA", "roles": ("signature",), "public_key": 32, "signature": 7856,
                     "private_key": 64, "sign": 5, "verify": 1500, "pqc": True, "security_bits": 128},
    "SLH-DSA-128f": {"family": "SLH-DSA", "roles": ("signature",), "public_key": 32, "signature": 17088,
                     "private_key": 64, "sign": 90, "verify": 600, "pqc": True, "security_bits": 128},
    "FN-DSA-512": {"family": "FN-DSA", "roles": ("signature",), "public_key": 897, "signature": 666,
                   "private_key": 1281, "sign": 5000, "verify": 30000, "pqc": True, "security_bits": 128},
    # -- symmetric -------------------------------------------------------------- #
    "AES-128": {"family": "AES", "roles": ("symmetric",), "key": 16, "block": 16, "pqc": True, "security_bits": 128},
    "AES-256": {"family": "AES", "roles": ("symmetric",), "key": 32, "block": 16, "pqc": True, "security_bits": 256},
    "3DES": {"family": "3DES", "roles": ("symmetric",), "key": 24, "block": 8, "pqc": False, "security_bits": 112,
             "note": "64-bit block: Sweet32; NIST disallowed after 2023"},
    "ChaCha20": {"family": "ChaCha20", "roles": ("symmetric",), "key": 32, "pqc": True, "security_bits": 256},
}

#: what replaces a role when the chosen target cannot do it (ML-KEM cannot sign)
COMPANION = {"signature": "ML-DSA-65", "key_establishment": "X25519MLKEM768", "symmetric": "AES-256"}
ROLE_LABEL = {"signature": "signatures and authentication", "key_establishment": "key establishment",
              "symmetric": "bulk encryption"}

#: the targets offered to a migration, in the order the page lists them
TARGETS: tuple[str, ...] = ("ML-KEM-768", "X25519MLKEM768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-44", "ML-DSA-87",
                            "SLH-DSA-128s", "FN-DSA-512", "AES-256", "ECDSA-P256", "Ed25519")

_ALIASES = {
    "KYBER512": "ML-KEM-512", "KYBER768": "ML-KEM-768", "KYBER1024": "ML-KEM-1024", "MLKEM512": "ML-KEM-512",
    "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024", "X25519KYBER768": "X25519MLKEM768",
    "X25519MLKEM768": "X25519MLKEM768", "DILITHIUM2": "ML-DSA-44", "DILITHIUM3": "ML-DSA-65",
    "DILITHIUM5": "ML-DSA-87", "MLDSA44": "ML-DSA-44", "MLDSA65": "ML-DSA-65", "MLDSA87": "ML-DSA-87",
    "FALCON512": "FN-DSA-512", "FNDSA512": "FN-DSA-512", "SLHDSA128S": "SLH-DSA-128s", "SLHDSA128F": "SLH-DSA-128f",
    "SPHINCS128S": "SLH-DSA-128s", "ED25519": "Ed25519", "X25519": "X25519", "CURVE25519": "X25519",
    "AES256": "AES-256", "AES128": "AES-128", "3DES": "3DES", "TDES": "3DES", "DESEDE": "3DES", "TRIPLEDES": "3DES",
    "CHACHA20": "ChaCha20", "CHACHA20POLY1305": "ChaCha20",
}


def _compact(name: Any) -> str:
    return re.sub(r"[^A-Z0-9]", "", str(name or "").upper())


def family(name: Any) -> str | None:
    """The algorithm family a name belongs to: ``SHA256withRSA`` → RSA, ``ECDHE`` → ECDH."""
    c = _compact(name)
    if not c:
        return None
    if "MLKEM" in c or "KYBER" in c:
        return "ML-KEM"
    if "MLDSA" in c or "DILITHIUM" in c:
        return "ML-DSA"
    if "SLHDSA" in c or "SPHINCS" in c:
        return "SLH-DSA"
    if "FNDSA" in c or "FALCON" in c:
        return "FN-DSA"
    if "ED25519" in c or "ED448" in c or c.startswith("EDDSA"):
        return "EdDSA"
    if "ECDSA" in c:
        return "ECDSA"
    if c.startswith("ECDH") or "X25519" in c or "CURVE25519" in c or "X448" in c or c == "ECC":
        return "ECDH"
    if "RSA" in c:
        return "RSA"
    if c.startswith("DH") or c.startswith("FFDH") or c.startswith("DIFFIEHELLMAN") or c == "DHE":
        return "DH"
    if "3DES" in c or "TDES" in c or "DESEDE" in c or "TRIPLEDES" in c:
        return "3DES"
    if c.startswith("AES"):
        return "AES"
    if c.startswith("CHACHA"):
        return "ChaCha20"
    if c in ("EC", "P256", "P384", "P521", "SECP256R1", "SECP384R1", "PRIME256V1"):
        return "ECDSA"
    return None


def canonical(name: Any, bits: Any = None) -> str | None:
    """The reference entry for an algorithm name and key size, or None when not tabled."""
    c = _compact(name)
    if not c:
        return None
    if c in _ALIASES:
        return _ALIASES[c]
    for key in ALGORITHMS:
        if _compact(key) == c:
            return key
    fam = family(name)
    size = None
    try:
        size = int(bits) if bits not in (None, "") else None
    except (TypeError, ValueError):
        size = None
    digits = re.findall(r"\d+", str(name))
    if fam == "RSA":
        size = size or next((int(d) for d in digits if int(d) in (1024, 2048, 3072, 4096)), None) or 2048
        return f"RSA-{min((1024, 2048, 3072, 4096), key=lambda s: abs(s - size))}"
    if fam == "ECDSA":
        return "ECDSA-P384" if (size and size >= 384) or "384" in c else "ECDSA-P256"
    if fam == "EdDSA":
        return "Ed25519"
    if fam == "ECDH":
        return "X25519" if "25519" in c or not ("256" in c or "P256" in c) else "ECDH-P256"
    if fam == "DH":
        return "DH-2048"
    if fam == "ML-KEM":
        return {"512": "ML-KEM-512", "1024": "ML-KEM-1024"}.get(next((d for d in digits if d in ("512", "1024")), ""),
                                                                 "ML-KEM-768")
    if fam == "ML-DSA":
        return {"44": "ML-DSA-44", "87": "ML-DSA-87"}.get(next((d for d in digits if d in ("44", "87")), ""),
                                                          "ML-DSA-65")
    if fam == "3DES":
        return "3DES"
    if fam == "AES":
        return "AES-128" if "128" in c else "AES-256"
    return None


def spec(name: Any, bits: Any = None) -> dict[str, Any] | None:
    key = canonical(name, bits)
    return {"name": key, **ALGORITHMS[key]} if key else None


def roles_of(name: Any) -> tuple[str, ...]:
    s = spec(name)
    if s:
        return tuple(s["roles"])
    fam = family(name)
    return {"RSA": ("signature", "key_establishment"), "ECDSA": ("signature",), "EdDSA": ("signature",),
            "ECDH": ("key_establishment",), "DH": ("key_establishment",), "AES": ("symmetric",),
            "3DES": ("symmetric",)}.get(fam or "", ())


def kex_for_role_target(target: str) -> str:
    """The key share a TLS endpoint sends for a key-establishment target (RSA key transport
    is TLS 1.2 only; every PQC target is carried as a TLS 1.3 group)."""
    return canonical(target) or target


__all__ = ["ALGORITHMS", "COMPANION", "ROLE_LABEL", "TARGETS", "canonical", "family", "roles_of", "spec"]
