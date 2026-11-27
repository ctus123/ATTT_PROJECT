"""Minh họa trao đổi khóa Diffie-Hellman trên trường hữu hạn."""

from __future__ import annotations

import secrets


# Bình phương và nhân: khi bit thấp của e bằng 1, nhân kết quả với b.
# Sau đó thay b bằng b² mod m và bỏ bit thấp của e.
def mod_pow(base: int, exponent: int, modulus: int) -> int:
    """Tính base**exponent mod modulus bằng O(log exponent) phép nhân."""
    if exponent < 0 or modulus <= 0:
        raise ValueError("Cần số mũ không âm và mô-đun dương")
    result = 1 % modulus
    base %= modulus
    while exponent:
        if exponent & 1:
            result = (result * base) % modulus
        base = (base * base) % modulus
        exponent >>= 1
    return result


# Viết n - 1 = 2^s · d với d lẻ. Với n nguyên tố, mỗi cơ sở a
# cho a^d ≡ 1 hoặc a^(2^r · d) ≡ -1 (mod n) với 0 ≤ r < s.
def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Kiểm tra số nguyên tố xác suất bằng Miller–Rabin."""
    if rounds < 1:
        raise ValueError("Cần ít nhất một vòng Miller–Rabin")
    if n < 2:
        return False
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % prime == 0:
            return n == prime

    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


# Chọn q lẻ có bits - 1 bit, rồi tính p = 2q + 1.
# p là số nguyên tố an toàn khi cả p và q đều nguyên tố.
def generate_safe_prime(bits: int) -> tuple[int, int]:
    """Trả về (p, q) có p dài đúng bits bit."""
    if bits < 3:
        raise ValueError("p phải có ít nhất 3 bit")
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        p = 2 * q + 1
        if is_probable_prime(q) and is_probable_prime(p):
            return p, q


# Nhóm nhân modulo p có bậc 2q. Với các ước nguyên tố 2 và q
# của p - 1, g là phần tử sinh khi g^q ≠ 1 và g² ≠ 1 (mod p).
def find_generator(p: int, q: int) -> int:
    """Tìm phần tử sinh, với p và q nguyên tố thỏa p = 2q + 1."""
    if q < 2 or p != 2 * q + 1:
        raise ValueError("Cần tham số thỏa p = 2q + 1 với q ≥ 2")
    for g in range(2, p - 1):
        if mod_pow(g, q, p) != 1 and mod_pow(g, 2, p) != 1:
            return g
    raise ValueError("Không tìm thấy phần tử sinh cho tham số đã cho")


# Sinh p = 2q + 1 và chọn g có cấp đúng bằng p - 1.
def generate_public_parameters(bits: int) -> tuple[int, int]:
    """Trả về cặp tham số công khai (p, g)."""
    p, q = generate_safe_prime(bits)
    return p, find_generator(p, q)


# Chọn x ngẫu nhiên trong [2, p - 2] rồi tính Y = g^x mod p.
# Bỏ x = q vì với g có cấp 2q, g^q ≡ -1 (mod p).
def generate_keypair(p: int, g: int) -> tuple[int, int]:
    """Trả về (khóa riêng, khóa công khai) cho tham số đã tạo."""
    if p < 5 or not 2 <= g <= p - 2:
        raise ValueError("Tham số công khai nằm ngoài miền hợp lệ")
    q = (p - 1) // 2
    private_key = secrets.randbelow(p - 4) + 2
    if private_key >= q:
        private_key += 1
    return private_key, mod_pow(g, private_key, p)


# Với khóa riêng a và khóa công khai B = g^b mod p của bên kia,
# Alice tính B^a mod p = g^(ab) mod p; Bob tính A^b mod p tương tự.
def compute_shared_secret(p: int, private_key: int, peer_public_key: int) -> int:
    """Tính bí mật chung với p an toàn từ generate_public_parameters."""
    if p < 5 or p % 2 == 0:
        raise ValueError("Expected an odd safe-prime modulus")
    if not 2 <= private_key <= p - 2 or private_key == (p - 1) // 2:
        raise ValueError("Private exponent is outside the supported range")
    if not 1 < peer_public_key < p - 1:
        raise ValueError("Khóa công khai của bên kia phải thỏa 1 < Y < p - 1")
    return mod_pow(peer_public_key, private_key, p)


# Sinh (p, g), tính A = g^a mod p và B = g^b mod p,
# rồi kiểm chứng B^a mod p = A^b mod p.
def main() -> None:
    # Dùng p 64 bit để demo chạy nhanh và có thể in toàn bộ giá trị.
    p, g = generate_public_parameters(64)
    alice_private, alice_public = generate_keypair(p, g)
    bob_private, bob_public = generate_keypair(p, g)

    alice_shared = compute_shared_secret(p, alice_private, bob_public)
    bob_shared = compute_shared_secret(p, bob_private, alice_public)
    assert alice_shared == bob_shared, "Hai bên tính ra bí mật chung khác nhau"

    print("Public parameters")
    print(f"p = {p}")
    print(f"g = {g}")
    print(f"Alice: private key a = {alice_private}, public key A = {alice_public}")
    print(f"Bob: private key b = {bob_private}, public key B = {bob_public}")
    print(f"Alice's shared secret = {alice_shared}")
    print(f"Bob's shared secret   = {bob_shared}")
    print("Key agreement verified. Both shared secrets match.")


if __name__ == "__main__":
    main()
