"""Minh họa chữ ký Schnorr trên nhóm con bậc nguyên tố của Z_p*."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Tuple

from diffie_hellman import generate_safe_prime, is_probable_prime, mod_pow
from sha256 import sha256

# Hai loại khóa đều chứa tham số nhóm (p, q, g).
PrivateKey = Tuple[int, int, int, int]  # (p, q, g, x)
PublicKey = Tuple[int, int, int, int]   # (p, q, g, y)
Signature = Tuple[int, int]             # (e, s)
GROUP_BITS = 256


def keygen() -> tuple[PrivateKey, PublicKey]:
    """Sinh tham số nhóm và trả về (khóa bí mật, khóa công khai)."""
    # p 256 bit để minh họa. Với p = 2q + 1, g = h² mod p
    # thỏa g^q = h^(p-1) = 1 mod p. Nếu g khác 1, g có cấp q.
    p, q = generate_safe_prime(GROUP_BITS)
    h = secrets.randbelow(p - 3) + 2
    g = mod_pow(h, 2, p)

    # Chọn x trong [1, q-1] và tính y = g^x mod p.
    x = secrets.randbelow(q - 1) + 1
    y = mod_pow(g, x, p)
    return (p, q, g, x), (p, q, g, y)


def _challenge(commitment: int, message: bytes, p: int) -> int:
    # Mã hóa R thành số byte cố định theo p, theo thứ tự big-endian.
    # e là toàn bộ giá trị SHA-256 của chuỗi byte R || M.
    width = (p.bit_length() + 7) // 8
    encoded = commitment.to_bytes(width, "big")
    return int(sha256(encoded + message), 16)


def sign(message: bytes, private_key: PrivateKey) -> Signature:
    """Ký thông điệp dạng bytes với khóa bí mật do keygen sinh."""
    p, q, g, x = private_key

    # Mỗi lần ký chọn k bí mật mới trong [1, q-1].
    # Tính R = g^k mod p, e = H(R || M), s = (k - e*x) mod q.
    k = secrets.randbelow(q - 1) + 1
    commitment = mod_pow(g, k, p)
    e = _challenge(commitment, message, p)
    s = (k - e * x) % q
    return e, s


@lru_cache(maxsize=32)
def _valid_group(p: int, q: int, g: int) -> bool:
    return (
        q > 2 and p == 2 * q + 1 and 1 < g < p
        and is_probable_prime(q) and is_probable_prime(p)
        and mod_pow(g, q, p) == 1
    )


def verify(message: bytes, signature: Signature, public_key: PublicKey) -> bool:
    """Xác minh chữ ký với khóa công khai đã gắn với người ký."""
    if not isinstance(signature, tuple) or len(signature) != 2:
        return False
    if not isinstance(public_key, tuple) or len(public_key) != 4:
        return False
    if any(type(value) is not int for value in public_key):
        return False
    p, q, g, y = public_key
    e, s = signature
    if type(e) is not int or type(s) is not int:
        return False
    if not (0 <= e < (1 << 256) and 0 <= s < q):
        return False
    if not 1 < y < p or not _valid_group(p, q, g):
        return False
    if mod_pow(y, q, p) != 1:
        return False

    # Khôi phục R' = g^s * y^e mod p = g^(s+x*e) mod p.
    # Vì s+x*e ≡ k (mod q), chữ ký đúng cho R' = R.
    commitment = (mod_pow(g, s, p) * mod_pow(y, e, p)) % p
    return commitment != 1 and _challenge(commitment, message, p) == e


if __name__ == "__main__":
    private_key, public_key = keygen()
    original = "Message 1"
    modified = "Message 2"
    message = original.encode("utf-8")
    signature = sign(message, private_key)
    valid = verify(message, signature, public_key)
    modified_valid = verify(modified.encode("utf-8"), signature, public_key)

    print(f"Signature verification for original message {original!r}: {valid}")
    print(f"Signature verification after a one-character change to {modified!r}: {modified_valid}")
    assert valid is True and modified_valid is False
