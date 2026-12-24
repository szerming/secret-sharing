#!/usr/bin/env python3
"""Independent Python reference/verification tool for family-vault-member/v1.

This is NOT the product binary. It exists to generate/verify frozen test vectors
and to demonstrate an independent reader/recovery path for the archival exit
bundle. Requires Python 3.10+ and the 'cryptography' package.

Usage:
  python3 tools/reference_v1.py selftest
  python3 tools/reference_v1.py unlock ARTIFACT1 ARTIFACT2
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import sys
import unicodedata
from pathlib import Path

FORMAT = "family-vault-member/v1"
MAX_SECRET = 1 << 20
MAX_ARTIFACT = 2 << 20
MIN_RUNES = 14
MAX_PASS = 512
SCRYPT_N, SCRYPT_R, SCRYPT_P = 131072, 8, 1
AAD_PAYLOAD_PREFIX = b"family-vault:v1:payload\x00"
AAD_SHARE_PREFIX = b"family-vault:v1:share\x00"


def gf_mul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def gf_pow(a: int, e: int) -> int:
    r = 1
    while e:
        if e & 1:
            r = gf_mul(r, a)
        a = gf_mul(a, a)
        e >>= 1
    return r


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("zero inverse")
    return gf_pow(a, 254)


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("zero division")
    return gf_mul(a, gf_inv(b))


def split_dek(dek: bytes, coeff: bytes) -> list[bytes]:
    if len(dek) != 32 or len(coeff) != 32:
        raise ValueError("dek/coeff must be 32 bytes")
    out = []
    for x in (1, 2, 3):
        y = bytes(gf_mul(coeff[j], x) ^ dek[j] for j in range(32))
        out.append(y + bytes([x]))
    return out


def combine_shares(idx1: int, s1: bytes, idx2: int, s2: bytes) -> bytes:
    if not (idx1 in (1, 2, 3) and idx2 in (1, 2, 3) and idx1 != idx2):
        raise ValueError("invalid indices")
    if len(s1) != 33 or len(s2) != 33:
        raise ValueError("invalid share length")
    if s1[32] != idx1 or s2[32] != idx2:
        raise ValueError("x tag does not match member index")
    c1 = gf_div(idx2, idx1 ^ idx2)
    c2 = gf_div(idx1, idx1 ^ idx2)
    return bytes(gf_mul(s1[j], c1) ^ gf_mul(s2[j], c2) for j in range(32))


def aad_payload(vault_id: bytes, generation: int) -> bytes:
    return AAD_PAYLOAD_PREFIX + vault_id + generation.to_bytes(8, "big")


def aad_share(vault_id: bytes, generation: int, index: int) -> bytes:
    return AAD_SHARE_PREFIX + vault_id + generation.to_bytes(8, "big") + bytes([index])


def norm_passphrase(raw: bytes, new_policy: bool) -> bytes:
    if len(raw) > MAX_PASS:
        raise ValueError("passphrase too long")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("passphrase is not valid UTF-8") from exc
    text = unicodedata.normalize("NFC", text)
    if any(unicodedata.category(ch) == "Cc" for ch in text):
        raise ValueError("passphrase contains control character")
    out = text.encode("utf-8")
    if len(out) > MAX_PASS:
        raise ValueError("normalized passphrase too long")
    if new_policy and len(text) < MIN_RUNES:
        raise ValueError("passphrase shorter than 14 code points")
    return out


def b64decode_strict(s: str) -> bytes:
    if not isinstance(s, str) or "=" in s:
        raise ValueError("invalid base64url")
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    except Exception as exc:
        raise ValueError("invalid base64url") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != s:
        raise ValueError("non-canonical base64url")
    return raw


def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate JSON name")
        d[k] = v
    return d


def parse_artifact(data: bytes) -> dict:
    if len(data) > MAX_ARTIFACT:
        raise ValueError("artifact too large")
    try:
        text = data.decode("utf-8")
        obj = json.loads(text, object_pairs_hook=_no_dups)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid JSON") from exc
    if not isinstance(obj, dict) or set(obj) != {
        "format", "vault_id", "generation", "member_index", "payload", "member_share"
    }:
        raise ValueError("invalid top-level fields")
    if obj["format"] != FORMAT:
        raise ValueError("unsupported format")
    vid = b64decode_strict(obj["vault_id"])
    if len(vid) != 16:
        raise ValueError("vault_id length")
    gen = obj["generation"]
    if type(gen) is not int or not (1 <= gen <= (1 << 64) - 1):
        raise ValueError("generation invalid")
    idx = obj["member_index"]
    if type(idx) is not int or idx not in (1, 2, 3):
        raise ValueError("member_index invalid")
    payload = obj["payload"]
    share = obj["member_share"]
    if not isinstance(payload, dict) or set(payload) != {"nonce", "ciphertext"}:
        raise ValueError("invalid payload fields")
    if not isinstance(share, dict) or set(share) != {"salt", "nonce", "wrapped"}:
        raise ValueError("invalid member_share fields")
    nonce = b64decode_strict(payload["nonce"])
    ct = b64decode_strict(payload["ciphertext"])
    salt = b64decode_strict(share["salt"])
    snonce = b64decode_strict(share["nonce"])
    wrapped = b64decode_strict(share["wrapped"])
    if len(nonce) != 12 or len(salt) != 16 or len(snonce) != 12 or len(wrapped) != 49:
        raise ValueError("field length invalid")
    if not (17 <= len(ct) <= MAX_SECRET + 16):
        raise ValueError("ciphertext length invalid")
    return {
        "vault_id": vid,
        "generation": gen,
        "member_index": idx,
        "payload_nonce": nonce,
        "payload_ct": ct,
        "salt": salt,
        "share_nonce": snonce,
        "wrapped": wrapped,
    }


def _aesgcm(key: bytes):
    # Lazy import keeps GF(256)/Shamir differential tests usable with stdlib
    # Python only; artifact creation/unlock requires the 'cryptography' package.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key)


def unwrap_share(a: dict, passphrase: bytes) -> bytes:
    key = hashlib.scrypt(
        norm_passphrase(passphrase, new_policy=False),
        salt=a["salt"],
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
        maxmem=1024 * 1024 * 1024,
    )
    try:
        share = _aesgcm(key).decrypt(
            a["share_nonce"], a["wrapped"], aad_share(a["vault_id"], a["generation"], a["member_index"])
        )
    except Exception as exc:
        raise ValueError("unable to decrypt: wrong passphrase or damaged artifact") from exc
    if len(share) != 33 or share[32] != a["member_index"]:
        raise ValueError("unable to decrypt: wrong passphrase or damaged artifact")
    return share


def unlock_pair(a1: dict, a2: dict, p1: bytes, p2: bytes) -> bytes:
    if a1["member_index"] == a2["member_index"]:
        raise ValueError("duplicate member_index")
    if a1["vault_id"] != a2["vault_id"] or a1["generation"] != a2["generation"]:
        raise ValueError("vault ID/generation mismatch")
    if a1["payload_nonce"] != a2["payload_nonce"] or a1["payload_ct"] != a2["payload_ct"]:
        raise ValueError("payload mismatch")
    s1 = unwrap_share(a1, p1)
    s2 = unwrap_share(a2, p2)
    dek = combine_shares(a1["member_index"], s1, a2["member_index"], s2)
    try:
        pt = _aesgcm(dek).decrypt(
            a1["payload_nonce"], a1["payload_ct"], aad_payload(a1["vault_id"], a1["generation"])
        )
    except Exception as exc:
        raise ValueError("unable to decrypt: wrong passphrase or damaged artifact") from exc
    if not (1 <= len(pt) <= MAX_SECRET):
        raise ValueError("plaintext length invalid")
    return pt


def create_vault(secret: bytes, passphrases: list[bytes], rand_bytes=None, verify: bool = False) -> list[bytes]:
    """Independently create three v1 member artifacts from raw secret/passphrases.

    Uses os.urandom unless a deterministic test rand_bytes callable is supplied.
    With verify=True it re-parses and independently unlocks all three pairs.
    """
    if not (1 <= len(secret) <= MAX_SECRET):
        raise ValueError("secret length invalid")
    if len(passphrases) != 3:
        raise ValueError("exactly three passphrases required")
    if rand_bytes is None:
        rand_bytes = os.urandom
    normalized = [norm_passphrase(p, new_policy=True) for p in passphrases]

    def draw(n: int) -> bytes:
        b = rand_bytes(n)
        if not isinstance(b, (bytes, bytearray)) or len(b) != n:
            raise ValueError("randomness source returned wrong length")
        return bytes(b)

    if len(set(normalized)) != 3:
        raise ValueError("passphrases must be pairwise distinct")
    vid = draw(16)
    gen = 1
    dek = draw(32)
    coeff = draw(32)
    payload_nonce = draw(12)
    shares = split_dek(dek, coeff)
    payload_ct = _aesgcm(dek).encrypt(payload_nonce, secret, aad_payload(vid, gen))
    artifacts = []
    for i in range(3):
        salt = draw(16)
        share_nonce = draw(12)
        key = hashlib.scrypt(
            normalized[i],
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=32,
            maxmem=1024 * 1024 * 1024,
        )
        wrapped = _aesgcm(key).encrypt(
            share_nonce, shares[i], aad_share(vid, gen, i + 1)
        )
        art = {
            "format": FORMAT,
            "vault_id": base64.urlsafe_b64encode(vid).rstrip(b"=").decode(),
            "generation": gen,
            "member_index": i + 1,
            "payload": {
                "nonce": base64.urlsafe_b64encode(payload_nonce).rstrip(b"=").decode(),
                "ciphertext": base64.urlsafe_b64encode(payload_ct).rstrip(b"=").decode(),
            },
            "member_share": {
                "salt": base64.urlsafe_b64encode(salt).rstrip(b"=").decode(),
                "nonce": base64.urlsafe_b64encode(share_nonce).rstrip(b"=").decode(),
                "wrapped": base64.urlsafe_b64encode(wrapped).rstrip(b"=").decode(),
            },
        }
        compact = json.dumps(art, separators=(",", ":")).encode("utf-8")
        artifacts.append(compact)
    if verify:
        parsed = [parse_artifact(b) for b in artifacts]
        for i, j in ((0, 1), (0, 2), (1, 2)):
            if unlock_pair(parsed[i], parsed[j], passphrases[i], passphrases[j]) != secret:
                raise ValueError("pre-write verification failed")
    return artifacts


def emit_vectors() -> None:
    """Recompute the deterministic artifacts in docs/test-vectors.md."""
    vid = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    gen = 1
    dek = bytes(range(32))
    coeff = bytes(0xA0 + i for i in range(32))
    shares = split_dek(dek, coeff)
    pt = bytes.fromhex("0001024142000aff")
    nonce = bytes.fromhex("101112131415161718191a1b")
    ct = _aesgcm(dek).encrypt(nonce, pt, aad_payload(vid, gen))
    passes = [
        b"correct horse battery staple one",
        b"correct horse battery staple two",
        b"correct horse battery staple three",
    ]
    salts = [
        bytes.fromhex("202122232425262728292a2b2c2d2e2f"),
        bytes.fromhex("404142434445464748494a4b4c4d4e4f"),
        bytes.fromhex("606162636465666768696a6b6c6d6e6f"),
    ]
    snonces = [
        bytes.fromhex("303132333435363738393a3b"),
        bytes.fromhex("505152535455565758595a5b"),
        bytes.fromhex("707172737475767778797a7b"),
    ]
    artifacts = []
    for i in range(3):
        key = hashlib.scrypt(passes[i], salt=salts[i], n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32, maxmem=1024 * 1024 * 1024)
        wrapped = _aesgcm(key).encrypt(snonces[i], shares[i], aad_share(vid, gen, i + 1))
        art = {
            "format": FORMAT,
            "vault_id": base64.urlsafe_b64encode(vid).rstrip(b"=").decode(),
            "generation": gen,
            "member_index": i + 1,
            "payload": {
                "nonce": base64.urlsafe_b64encode(nonce).rstrip(b"=").decode(),
                "ciphertext": base64.urlsafe_b64encode(ct).rstrip(b"=").decode(),
            },
            "member_share": {
                "salt": base64.urlsafe_b64encode(salts[i]).rstrip(b"=").decode(),
                "nonce": base64.urlsafe_b64encode(snonces[i]).rstrip(b"=").decode(),
                "wrapped": base64.urlsafe_b64encode(wrapped).rstrip(b"=").decode(),
            },
        }
        compact = json.dumps(art, separators=(",", ":"))
        artifacts.append({"sha256": hashlib.sha256(compact.encode()).hexdigest(), "json": compact})
    print(json.dumps({"shares": [s.hex() for s in shares], "payload_ciphertext": ct.hex(), "artifacts": artifacts}, indent=2))


def selftest() -> None:
    assert gf_mul(0x57, 0x83) == 0xC1
    assert gf_inv(0x53) == 0xCA and gf_mul(0x53, 0xCA) == 1
    assert gf_div(0x83, 0x57) == 0xF2 and gf_mul(0xF2, 0x57) == 0x83
    dek = bytes(range(32))
    coeff = bytes(0xA0 + i for i in range(32))
    shares = split_dek(dek, coeff)
    assert shares[0].hex().endswith("01") and len(shares[0]) == 33
    for i, j in ((0, 1), (0, 2), (1, 2)):
        assert combine_shares(i + 1, shares[i], j + 1, shares[j]) == dek
    assert aad_payload(bytes.fromhex("000102030405060708090a0b0c0d0e0f"), 1).hex() == (
        "66616d696c792d7661756c743a76313a7061796c6f616400"
        "000102030405060708090a0b0c0d0e0f0000000000000001"
    )
    print("reference_v1 selftest OK", file=sys.stderr)


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "selftest":
        selftest()
        return 0
    if len(argv) == 2 and argv[1] == "vectors":
        emit_vectors()
        return 0
    if len(argv) != 4 or argv[1] != "unlock":
        print("usage: reference_v1.py selftest | vectors | unlock ARTIFACT1 ARTIFACT2", file=sys.stderr)
        return 2
    try:
        a1 = parse_artifact(Path(argv[2]).read_bytes())
        a2 = parse_artifact(Path(argv[3]).read_bytes())
        if a1["member_index"] == a2["member_index"]:
            raise ValueError("duplicate member_index")
        if a1["vault_id"] != a2["vault_id"] or a1["generation"] != a2["generation"]:
            raise ValueError("vault ID/generation mismatch")
        if a1["payload_nonce"] != a2["payload_nonce"] or a1["payload_ct"] != a2["payload_ct"]:
            raise ValueError("payload mismatch")
        if a2["member_index"] < a1["member_index"]:
            a1, a2 = a2, a1
        p1 = getpass.getpass(f"Passphrase for member {a1['member_index']}: ").encode("utf-8")
        p2 = getpass.getpass(f"Passphrase for member {a2['member_index']}: ").encode("utf-8")
        secret = unlock_pair(a1, a2, p1, p2)
        sys.stdout.buffer.write(secret)
        sys.stdout.buffer.flush()
        print(
            "Advisory: consider rotating after recovery; rotation does not revoke old artifacts; "
            "if the secret may be compromised, create a new vault with a new secret.",
            file=sys.stderr,
        )
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
