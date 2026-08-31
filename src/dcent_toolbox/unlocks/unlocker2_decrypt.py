# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""VNish Unlocker2 AES-256-CBC payload decryptor — CRACKED & PROVEN.

Decrypts the embedded first-stage payload from VNish's signature.exe
(Unlocker2) tool. This reveals how VNish bypasses the RSA signature check on
July 31, 2019 stock Bitmain firmware — enabling us to replicate the approach.

PROVEN cryptographic construction (2026-06-02), reverse-engineered directly
from the bundled .NET assembly's IL (``Cipher.Decrypt`` method body at module
RVA 0x2cb8 inside ``signature.exe``; see the RE walk-through below):

  1. Extract the embedded base64 blob from the .NET ``#US`` (user-strings)
     heap → 11,416 base64 chars → 8,560 ciphertext bytes.
  2. AES-256-CBC decrypt (``RijndaelManaged``, ``CipherMode.CBC``, PKCS7) with
     a key+IV derived via .NET ``Rfc2898DeriveBytes`` (PBKDF2-HMAC-SHA1):
        - password = SHA256(UTF8("error"))   (32-byte digest, NOT a string)
        - salt     = 01 05 06 04 06 09 01 08  (the 8-byte ``InitializeArray``
                     field, metadata token 0x04000004)
        - iterations = 1000
        - key = GetBytes(KeySize/8 = 32), then IV = GetBytes(BlockSize/8 = 16)
          drawn SEQUENTIALLY from the same PBKDF2 stream (== GetBytes(48),
          split 32/16).
  3. UTF-8-decode the AES plaintext → it is itself a base64 STRING
     (the wrapper does ``Encoding.UTF8.GetString`` on the AES output).
  4. base64-decode that string → gzip magic ``1f 8b 08 00`` → a real tar.gz.

The tar.gz members are the genuine VNish first-stage signature-bypass package:
``runme.sh`` (the patcher, mode 0755), ``ubi_info``, ``version_number``
(V1.3.56), ``cert.pem`` / ``cert.pem.sig`` / ``fw.tar.gz`` / ``fw.tar.gz.sig``.

  inner tar.gz SHA256: bee3710a0b241854852f80ff8d246f71c6f47a4822218693b6eeaf80fea16b96

Historical note: the earlier (unproven) parameters — password ``"a"*32``,
the 32-byte salt ``F21CE068...``, 4518 iterations, and treating the AES output
as raw gzip — were ALL wrong; in particular the RE doc's "Salt: SHA256
F21CE068..." was a mislabel and the base64-text wrapper layer was missed.
The values above are what the in-repo binary actually uses and they decrypt to
a verified tar.gz.

Source: research/extractions/vnish-signature/sig_31july/signature_31july/signature.exe
RE doc: research/security/BITMAIN_SIGNATURE_BYPASS.md

Discovered during D-Central Firmware RE Campaign (2026-04-12); IV/salt/password
derivation CRACKED 2026-06-02.

D-Central Technologies, 2026
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import io
import logging
import struct
import tarfile
from pathlib import Path

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# PROVEN AES-256-CBC parameters (from signature.exe Cipher.Decrypt IL)
# ---------------------------------------------------------------------------
# Password fed to Rfc2898DeriveBytes is the SHA-256 digest of UTF8("error")
# (the wrapper computes SHA256.ComputeHash(Encoding.UTF8.GetBytes("error"))).
PASSWORD = hashlib.sha256(b"error").digest()
# 8-byte salt — the InitializeArray field (metadata token 0x04000004).
SALT = bytes.fromhex("0105060406090108")
ITERATIONS = 1000

# Falsified parameters — kept as private names for traceability only.
# password="a"*32, salt=F21CE068...F23C2, iterations=4518/2000/5000/10000/100/1
# were all wrong; the RE doc's "Salt: SHA256 F21CE068..." was a mislabel.
_LEGACY_PASSWORD = b"a" * 32
_LEGACY_SALT = bytes.fromhex(
    "F21CE068400433D6CB8A732365FC4619"
    "F5036467A329F834E28B559ADC7F23C2"
)
# Proven iteration count is 1000; the falsified fallbacks (4518, 2000, 5000,
# 10000, 100, 1) are no longer tried on the real binary.
ITERATION_CANDIDATES = [ITERATIONS]


def _derive_key_iv(iterations: int = ITERATIONS) -> tuple[bytes, bytes]:
    """Derive AES-256 key and IV using PBKDF2-SHA1 (.NET Rfc2898DeriveBytes).

    .NET's Rfc2898DeriveBytes derives key and IV sequentially from the same
    PBKDF2 stream. GetBytes(32) for the key, then GetBytes(16) for the IV.
    This is equivalent to deriving 48 bytes and splitting 32/16.
    """
    dk = hashlib.pbkdf2_hmac("sha1", PASSWORD, SALT, iterations, dklen=48)
    return dk[:32], dk[32:48]


def _aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt AES-256-CBC with PKCS7 padding removal.

    Uses pure-Python AES to avoid requiring pycryptodome/cryptography
    as a hard dependency. Falls back to cryptography lib if available.
    """
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()

        # Remove PKCS7 padding
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ImportError:
        pass

    # Fallback: try PyCryptodome
    try:
        from Crypto.Cipher import AES
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded = cipher.decrypt(ciphertext)
        # Remove PKCS7 padding
        pad_len = padded[-1]
        if 1 <= pad_len <= 16 and all(b == pad_len for b in padded[-pad_len:]):
            return padded[:-pad_len]
        return padded
    except ImportError:
        pass

    raise ImportError(
        "AES decryption requires either 'cryptography' or 'pycryptodome'. "
        "Install with: pip install cryptography"
    )


def extract_payload_from_exe(exe_path: str | Path) -> bytes:
    """Extract the base64-encoded AES payload from signature.exe.

    The payload is embedded in the .NET binary's #US (user strings) heap
    as UTF-16LE encoded text. Each ASCII character occupies 2 bytes.
    We scan for long base64 sequences in both ASCII and UTF-16LE encodings.
    """
    exe_path = Path(exe_path)
    data = exe_path.read_bytes()
    import re

    # Strategy 1: Direct ASCII base64 scan
    ascii_candidates = re.findall(rb'[A-Za-z0-9+/=]{1000,}', data)
    if ascii_candidates:
        b64_data = max(ascii_candidates, key=len)
        log.debug("Found ASCII base64: %d chars", len(b64_data))
        return base64.b64decode(b64_data)

    # Strategy 2: UTF-16LE encoded base64 (.NET #US heap)
    # In UTF-16LE, 'A' = 0x41 0x00, 'B' = 0x42 0x00, etc.
    # Scan for long sequences of (printable_byte, 0x00) pairs
    utf16_pattern = rb'(?:[A-Za-z0-9+/=]\x00){500,}'
    utf16_candidates = re.findall(utf16_pattern, data)

    if utf16_candidates:
        # Decode UTF-16LE to ASCII, take the longest
        decoded = []
        for candidate in utf16_candidates:
            try:
                text = candidate.decode("utf-16-le")
                # Verify it's valid base64
                if all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in text):
                    decoded.append(text)
            except Exception:
                pass

        if decoded:
            b64_text = max(decoded, key=len)
            log.debug("Found UTF-16LE base64: %d chars", len(b64_text))
            return base64.b64decode(b64_text)

    # Strategy 3: Brute-force scan for base64 with null bytes stripped
    # Some .NET binaries interleave nulls differently
    stripped = data.replace(b'\x00', b'')
    ascii_candidates2 = re.findall(rb'[A-Za-z0-9+/=]{1000,}', stripped)
    if ascii_candidates2:
        b64_data = max(ascii_candidates2, key=len)
        log.debug("Found base64 (null-stripped): %d chars", len(b64_data))
        return base64.b64decode(b64_data)

    raise ValueError(
        f"No base64 payload found in {exe_path}. "
        "The binary may use a different encoding or the payload location changed."
    )


def extract_payload_with_prepended_iv(
    ciphertext: bytes, iterations: int = ITERATIONS
) -> tuple[bytes, bytes, bytes]:
    """FALSIFIED legacy helper — prepended-IV is NOT how Unlocker2 works.

    Kept only for import back-compat. The real construction derives BOTH the
    key and the IV from the PBKDF2 stream (see ``_derive_key_iv`` /
    ``decrypt_payload``); the IV is NOT prepended to the ciphertext. This
    helper is retained as documentation of a tried-and-rejected strategy and
    should not be used for decryption.

    Returns (key, iv, ciphertext_without_iv).
    """
    dk = hashlib.pbkdf2_hmac("sha1", PASSWORD, SALT, iterations, dklen=48)
    key = dk[:32]
    iv = ciphertext[:16]  # (falsified) first 16 bytes as prepended IV
    ct = ciphertext[16:]
    return key, iv, ct


def _maybe_b64_to_gzip(plaintext: bytes) -> bytes | None:
    """Resolve the Unlocker2 base64-text wrapper to raw tar.gz bytes.

    The AES plaintext is a UTF-8 *string* that is itself base64; the wrapper
    does ``Encoding.UTF8.GetString`` on the AES output and the caller then
    base64-decodes it. This helper returns the base64-decoded gzip bytes when
    the plaintext is that wrapper, or returns the plaintext unchanged when it
    is already raw gzip/tar. Returns None when it's neither.
    """
    # Already raw gzip?
    if plaintext[:3] == b"\x1f\x8b\x08":
        return plaintext
    # base64-text wrapper → decode → gzip.
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        inner = base64.b64decode(text, validate=False)
    except (binascii.Error, ValueError):
        return None
    if inner[:3] == b"\x1f\x8b\x08":
        return inner
    return None


def decrypt_payload(
    ciphertext: bytes,
    iterations: int | None = None,
) -> bytes | None:
    """Decrypt the Unlocker2 AES-256-CBC payload to raw tar.gz bytes.

    PROVEN strategy (from signature.exe IL, verified against the real binary):
      * password   = SHA256(UTF8("error"))
      * salt       = 01 05 06 04 06 09 01 08
      * iterations = 1000  (PBKDF2-HMAC-SHA1)
      * key = GetBytes(32), IV = GetBytes(16) sequential from the same stream
      * AES-256-CBC / PKCS7
      * the AES plaintext is a base64 *string* → base64-decode → tar.gz

    Args:
        ciphertext: Encrypted bytes (8,560 bytes from the .exe).
        iterations: Override the PBKDF2 iteration count (default 1000). If a
            non-default value is passed and fails, the falsified fallback
            candidates are tried as a last resort.

    Returns:
        Raw tar.gz bytes (gzip magic 1f 8b 08 00) or None if every attempt
        fails.
    """
    if iterations is not None:
        candidates = [iterations]
    else:
        candidates = ITERATION_CANDIDATES

    for iters in candidates:
        dk = hashlib.pbkdf2_hmac("sha1", PASSWORD, SALT, iters, dklen=48)
        key = dk[:32]
        iv = dk[32:48]
        try:
            plaintext = _aes_cbc_decrypt(ciphertext, key, iv)
        except Exception:
            continue
        targz = _maybe_b64_to_gzip(plaintext)
        if targz is not None and _is_valid_payload(targz):
            log.info(
                "Decryption succeeded: iters=%d method=pbkdf2_seq_key32_iv16+base64_wrapper",
                iters,
            )
            log.debug(
                "Password: SHA256(UTF8('error'))=%s salt=%s key=%s iv=%s",
                PASSWORD.hex(), SALT.hex(), key.hex(), iv.hex(),
            )
            return targz

    return None


def _is_valid_payload(data: bytes) -> bool:
    """Check if data looks like a valid payload (gzip, tar, or script)."""
    if len(data) < 10:
        return False
    # Valid gzip: 1f 8b 08 (deflate method)
    if data[:3] == b"\x1f\x8b\x08":
        return True
    # Valid tar: 'ustar' at offset 257
    if len(data) > 262 and data[257:262] == b"ustar":
        return True
    # Shell script
    if data[:2] == b"#!":
        return True
    return False


def analyze_payload(plaintext: bytes) -> dict:
    """Analyze the decrypted payload and extract its contents.

    Returns a dict with payload metadata and file listing.
    """
    result = {
        "size": len(plaintext),
        "magic": plaintext[:4].hex(),
        "files": [],
    }

    # Try to parse as tar.gz
    try:
        buf = io.BytesIO(plaintext)
        with tarfile.open(fileobj=buf, mode="r:gz") as tar:
            for member in tar.getmembers():
                content = None
                if member.isfile() and member.size < 100_000:
                    f = tar.extractfile(member)
                    if f:
                        content = f.read()
                result["files"].append({
                    "name": member.name,
                    "size": member.size,
                    "mode": oct(member.mode),
                    "content_preview": content[:500].decode("utf-8", errors="replace") if content else None,
                })
    except Exception as e:
        result["parse_error"] = str(e)

    return result


def decrypt_unlocker2(
    exe_path: str | Path | None = None,
    ciphertext: bytes | None = None,
    output_path: str | Path | None = None,
) -> dict | None:
    """Full pipeline: extract → decrypt → analyze the Unlocker2 payload.

    Args:
        exe_path: Path to signature.exe (extracts payload from binary).
        ciphertext: Pre-extracted ciphertext bytes (skip extraction).
        output_path: Optional path to write decrypted payload.

    Returns:
        Analysis dict with payload contents, or None if decryption fails.
    """
    if ciphertext is None:
        if exe_path is None:
            raise ValueError("Provide either exe_path or ciphertext")
        log.info("Extracting payload from %s...", exe_path)
        ciphertext = extract_payload_from_exe(exe_path)

    log.info("Encrypted payload: %d bytes", len(ciphertext))
    log.debug("Trying PBKDF2-SHA1 decryption with candidate iteration counts...")

    plaintext = decrypt_payload(ciphertext)

    if plaintext is None:
        log.warning("All iteration counts failed. Payload could not be decrypted.")
        log.info("Next step: IL disassembly of Unlocker.dll with ILSpy/dnSpy")
        return None

    if output_path:
        output_path = Path(output_path)
        output_path.write_bytes(plaintext)
        log.info("Decrypted payload written to %s", output_path)

    result = analyze_payload(plaintext)
    log.info("Payload analysis: size=%d magic=%s", result["size"], result["magic"])
    if result.get("files"):
        log.info("Files (%d):", len(result["files"]))
        for f in result["files"]:
            log.info("  %s (%d bytes, mode=%s)", f["name"], f["size"], f["mode"])
            if f.get("content_preview"):
                preview = f["content_preview"][:200].replace("\n", " ")
                log.debug("    %s", preview)

    return result


if __name__ == "__main__":
    import sys

    default_exe = (
        "research/extractions/vnish-signature/"
        "sig_31july/signature_31july/signature.exe"
    )

    exe = sys.argv[1] if len(sys.argv) > 1 else default_exe
    out = sys.argv[2] if len(sys.argv) > 2 else "unlocker2_payload_decrypted.tar.gz"

    result = decrypt_unlocker2(exe_path=exe, output_path=out)
    if result is None:
        sys.exit(1)
