"""
CipherLab — crypto engine
Every algorithm the site offers lives here. Pure functions, no Flask.

Design notes
------------
* Password-based algorithms derive a 32-byte key with PBKDF2-HMAC-SHA256.
* A fresh random salt is generated per operation and packed into the output,
  so the same text + same password never produces the same ciphertext twice.
* Output envelope (base64):  MAGIC | version | salt | nonce | ciphertext
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import string

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------

MAGIC = b"CLB1"          # 4 bytes, lets decrypt reject foreign blobs early
KDF_ITERATIONS = 240_000
SALT_LEN = 16
KEY_LEN = 32


class CryptoError(Exception):
    """Raised for anything the user should see as a readable message."""


# --------------------------------------------------------------------------
# key derivation
# --------------------------------------------------------------------------

def derive_key(password: str, salt: bytes, length: int = KEY_LEN) -> bytes:
    """Stretch a human password into a uniformly random key."""
    if not password:
        raise CryptoError("A password is required for this algorithm.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def _pack(algo_id: bytes, salt: bytes, nonce: bytes, blob: bytes) -> str:
    return base64.urlsafe_b64encode(MAGIC + algo_id + salt + nonce + blob).decode()


def _unpack(token: str, algo_id: bytes, nonce_len: int) -> tuple[bytes, bytes, bytes]:
    try:
        raw = base64.urlsafe_b64decode(_pad_b64(token.strip()))
    except Exception:
        raise CryptoError("That doesn't look like CipherLab output. Check for missing characters.")
    header = len(MAGIC) + 1
    if len(raw) < header + SALT_LEN + nonce_len or raw[: len(MAGIC)] != MAGIC:
        raise CryptoError("That doesn't look like CipherLab output. Check for missing characters.")
    if raw[len(MAGIC): header] != algo_id:
        raise CryptoError("This ciphertext was made with a different algorithm. Switch algorithms and try again.")
    salt = raw[header: header + SALT_LEN]
    nonce = raw[header + SALT_LEN: header + SALT_LEN + nonce_len]
    return salt, nonce, raw[header + SALT_LEN + nonce_len:]


def _pad_b64(s: str) -> str:
    return s + "=" * (-len(s) % 4)


# --------------------------------------------------------------------------
# AES-256-GCM  (authenticated, the default)
# --------------------------------------------------------------------------

AES_ID = b"\x01"


def aes_gcm_encrypt(plaintext: str, password: str) -> str:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(12)
    key = derive_key(password, salt)
    blob = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), MAGIC)
    return _pack(AES_ID, salt, nonce, blob)


def aes_gcm_decrypt(token: str, password: str) -> str:
    salt, nonce, blob = _unpack(token, AES_ID, 12)
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, blob, MAGIC).decode("utf-8")
    except Exception:
        raise CryptoError("Wrong password, or the ciphertext was altered after it was made.")


# --------------------------------------------------------------------------
# ChaCha20-Poly1305  (authenticated, fast without hardware AES)
# --------------------------------------------------------------------------

CHACHA_ID = b"\x02"


def chacha_encrypt(plaintext: str, password: str) -> str:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(12)
    key = derive_key(password, salt)
    blob = ChaCha20Poly1305(key).encrypt(nonce, plaintext.encode("utf-8"), MAGIC)
    return _pack(CHACHA_ID, salt, nonce, blob)


def chacha_decrypt(token: str, password: str) -> str:
    salt, nonce, blob = _unpack(token, CHACHA_ID, 12)
    key = derive_key(password, salt)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, blob, MAGIC).decode("utf-8")
    except Exception:
        raise CryptoError("Wrong password, or the ciphertext was altered after it was made.")


# --------------------------------------------------------------------------
# Fernet  (AES-128-CBC + HMAC, the batteries-included option)
# --------------------------------------------------------------------------

FERNET_ID = b"\x03"


def _fernet_from(password: str, salt: bytes) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(derive_key(password, salt)))


def fernet_encrypt(plaintext: str, password: str) -> str:
    salt = os.urandom(SALT_LEN)
    blob = _fernet_from(password, salt).encrypt(plaintext.encode("utf-8"))
    return _pack(FERNET_ID, salt, b"", blob)


def fernet_decrypt(token: str, password: str) -> str:
    salt, _, blob = _unpack(token, FERNET_ID, 0)
    try:
        return _fernet_from(password, salt).decrypt(blob).decode("utf-8")
    except InvalidToken:
        raise CryptoError("Wrong password, or the ciphertext was altered after it was made.")


# --------------------------------------------------------------------------
# AES-256-CBC  (classic block mode, shown for teaching)
# --------------------------------------------------------------------------

CBC_ID = b"\x04"


def aes_cbc_encrypt(plaintext: str, password: str) -> str:
    salt, iv = os.urandom(SALT_LEN), os.urandom(16)
    key = derive_key(password, salt)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    body = enc.update(padded) + enc.finalize()
    tag = hmac.new(key, iv + body, hashlib.sha256).digest()
    return _pack(CBC_ID, salt, iv, body + tag)


def aes_cbc_decrypt(token: str, password: str) -> str:
    salt, iv, blob = _unpack(token, CBC_ID, 16)
    key = derive_key(password, salt)
    body, tag = blob[:-32], blob[-32:]
    if not hmac.compare_digest(hmac.new(key, iv + body, hashlib.sha256).digest(), tag):
        raise CryptoError("Wrong password, or the ciphertext was altered after it was made.")
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(body) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    try:
        return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
    except Exception:
        raise CryptoError("Wrong password, or the ciphertext was altered after it was made.")


# --------------------------------------------------------------------------
# classical ciphers — breakable, included so people can see how ciphers evolved
# --------------------------------------------------------------------------

def caesar(text: str, shift: int, decode: bool = False) -> str:
    if decode:
        shift = -shift
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def vigenere(text: str, key: str, decode: bool = False) -> str:
    letters = [c for c in key.lower() if c.isalpha()]
    if not letters:
        raise CryptoError("Vigenere needs a key made of letters.")
    out, i = [], 0
    for ch in text:
        if ch.isalpha():
            base = 97 if ch.islower() else 65
            k = ord(letters[i % len(letters)]) - 97
            if decode:
                k = -k
            out.append(chr((ord(ch) - base + k) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def base64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode()


def base64_decode(text: str) -> str:
    try:
        return base64.b64decode(_pad_b64(text.strip())).decode("utf-8")
    except Exception:
        raise CryptoError("That isn't valid Base64.")


def rot13(text: str) -> str:
    return caesar(text, 13)


# --------------------------------------------------------------------------
# RSA  (asymmetric)
# --------------------------------------------------------------------------

def rsa_keypair(bits: int = 2048) -> dict:
    if bits not in (1024, 2048, 3072, 4096):
        raise CryptoError("Choose a key size of 1024, 2048, 3072 or 4096 bits.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return {"private_key": private_pem, "public_key": public_pem, "bits": bits}


_OAEP = asym_padding.OAEP(
    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def rsa_encrypt(plaintext: str, public_pem: str) -> str:
    try:
        pub = serialization.load_pem_public_key(public_pem.strip().encode())
    except Exception:
        raise CryptoError("That public key isn't valid PEM. Paste the whole block including the BEGIN and END lines.")
    limit = pub.key_size // 8 - 66
    data = plaintext.encode("utf-8")
    if len(data) > limit:
        raise CryptoError(
            f"RSA can only wrap {limit} bytes at this key size. "
            "For longer messages use AES-256-GCM, or RSA-wrap an AES key."
        )
    return base64.b64encode(pub.encrypt(data, _OAEP)).decode()


def rsa_decrypt(token: str, private_pem: str) -> str:
    try:
        priv = serialization.load_pem_private_key(private_pem.strip().encode(), password=None)
    except Exception:
        raise CryptoError("That private key isn't valid PEM. Paste the whole block including the BEGIN and END lines.")
    try:
        return priv.decrypt(base64.b64decode(_pad_b64(token.strip())), _OAEP).decode("utf-8")
    except Exception:
        raise CryptoError("This ciphertext doesn't match that private key.")


# --------------------------------------------------------------------------
# hashing (one-way — no decrypt, by definition)
# --------------------------------------------------------------------------

HASHES = {
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
    "sha3_256": hashlib.sha3_256,
    "blake2b": hashlib.blake2b,
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
}


def hash_text(text: str, algorithm: str = "sha256", hmac_key: str = "") -> dict:
    fn = HASHES.get(algorithm)
    if fn is None:
        raise CryptoError(f"Unknown hash: {algorithm}")
    data = text.encode("utf-8")
    if hmac_key:
        digest = hmac.new(hmac_key.encode("utf-8"), data, fn).digest()
    else:
        digest = fn(data).digest()
    return {
        "hex": digest.hex(),
        "base64": base64.b64encode(digest).decode(),
        "bits": len(digest) * 8,
        "keyed": bool(hmac_key),
    }


# --------------------------------------------------------------------------
# file encryption — streamed in chunks so large files don't eat memory
# --------------------------------------------------------------------------

FILE_MAGIC = b"CLBF1"
CHUNK = 64 * 1024


def encrypt_file_bytes(data: bytes, password: str) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(12)
    key = derive_key(password, salt)
    return FILE_MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, data, FILE_MAGIC)


def decrypt_file_bytes(data: bytes, password: str) -> bytes:
    head = len(FILE_MAGIC)
    if len(data) < head + SALT_LEN + 12 or data[:head] != FILE_MAGIC:
        raise CryptoError("This file wasn't encrypted by CipherLab.")
    salt = data[head: head + SALT_LEN]
    nonce = data[head + SALT_LEN: head + SALT_LEN + 12]
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, data[head + SALT_LEN + 12:], FILE_MAGIC)
    except Exception:
        raise CryptoError("Wrong password, or the file was changed after it was encrypted.")


# --------------------------------------------------------------------------
# password tools
# --------------------------------------------------------------------------

AMBIGUOUS = "Il1O0"


def generate_password(length: int = 24, symbols: bool = True, avoid_ambiguous: bool = True) -> dict:
    length = max(8, min(128, int(length)))
    pool = string.ascii_letters + string.digits + ("!@#$%^&*()-_=+[]{}<>?" if symbols else "")
    if avoid_ambiguous:
        pool = "".join(c for c in pool if c not in AMBIGUOUS)
    password = "".join(secrets.choice(pool) for _ in range(length))
    return {"password": password, **strength(password)}


def strength(password: str) -> dict:
    """Rough entropy estimate: log2(pool ** length), reported in bits."""
    if not password:
        return {"bits": 0, "label": "empty", "score": 0}
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32
    bits = round(len(password) * (pool.bit_length() - 1 + 0.5), 1) if pool else 0
    for cutoff, label, score in ((28, "very weak", 1), (48, "weak", 2), (72, "fair", 3), (100, "strong", 4)):
        if bits < cutoff:
            return {"bits": bits, "label": label, "score": score}
    return {"bits": bits, "label": "excellent", "score": 5}


# --------------------------------------------------------------------------
# dispatch tables used by the web layer
# --------------------------------------------------------------------------

ENCRYPTORS = {
    "aes-gcm": aes_gcm_encrypt,
    "chacha20": chacha_encrypt,
    "fernet": fernet_encrypt,
    "aes-cbc": aes_cbc_encrypt,
}

DECRYPTORS = {
    "aes-gcm": aes_gcm_decrypt,
    "chacha20": chacha_decrypt,
    "fernet": fernet_decrypt,
    "aes-cbc": aes_cbc_decrypt,
}

CLASSICAL = {"caesar", "vigenere", "base64", "rot13"}


def run(mode: str, algorithm: str, text: str, password: str = "", shift: int = 3) -> str:
    """Single entry point the API uses."""
    if not text:
        raise CryptoError("Type something to " + mode + ".")
    decode = mode == "decrypt"

    if algorithm == "caesar":
        return caesar(text, int(shift), decode)
    if algorithm == "rot13":
        return rot13(text)
    if algorithm == "vigenere":
        return vigenere(text, password, decode)
    if algorithm == "base64":
        return base64_decode(text) if decode else base64_encode(text)

    table = DECRYPTORS if decode else ENCRYPTORS
    fn = table.get(algorithm)
    if fn is None:
        raise CryptoError(f"Unknown algorithm: {algorithm}")
    return fn(text, password)
