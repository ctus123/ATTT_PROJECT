"""Kiểm tra tính đúng đắn và đo hiệu năng của bốn module đồ án."""

import time
import tracemalloc

import aes128
import diffie_hellman
import schnorr
import sha256

REPEATS = 10
DATA_SIZES = (64, 1024, 10 * 1024, 50 * 1024)
DH_BITS = 64
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
ROW_FORMAT = "{:<24} {:>12} {:>14} {:>15} {:>9}"


def measure(name, size, operation, check):
    """In một dòng kết quả và trả về kết quả cuối nếu mọi lượt đều đạt."""
    durations = []
    peak_bytes = 0
    result = None
    error = None
    try:
        for _ in range(REPEATS):
            start = time.perf_counter()
            result = operation()
            durations.append(time.perf_counter() - start)
            assert check(result), "Correctness check failed during a timing run"

        # Đo riêng để chi phí theo dõi cấp phát không ảnh hưởng cột thời gian.
        # Khởi động lại bộ theo dõi mỗi lượt và lấy đỉnh lớn nhất.
        for _ in range(REPEATS):
            tracemalloc.start()
            try:
                result = operation()
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            peak_bytes = max(peak_bytes, peak)
            assert check(result), "Correctness check failed during a memory run"
    except Exception as exc:
        error = exc

    assert_ok = error is None
    mean_ms = f"{1000 * sum(durations) / REPEATS:.3f}" if len(durations) == REPEATS else "-"
    peak_kb = f"{peak_bytes / 1024:.3f}" if assert_ok else "-"
    print(ROW_FORMAT.format(name, size, mean_ms, peak_kb, "Pass" if assert_ok else "Fail"), flush=True)
    if error is not None:
        print(f"  {type(error).__name__}: {error}", flush=True)
    return result if assert_ok else None


def benchmark_dh():
    """Đo sinh tham số và hai cặp khóa, rồi đo tính bí mật chung ở cả hai phía."""
    def keygen():
        p, g = diffie_hellman.generate_public_parameters(DH_BITS)
        alice = diffie_hellman.generate_keypair(p, g)
        bob = diffie_hellman.generate_keypair(p, g)
        return p, g, alice, bob

    def check_keys(keys):
        p, g, alice, bob = keys
        return p.bit_length() == DH_BITS and all(
            1 < public < p - 1 and public == pow(g, private, p)
            for private, public in (alice, bob)
        )

    def shared_secret():
        if keys is None:
            raise ValueError("A successful DH KeyGen result is required")
        p, _, (alice_private, alice_public), (bob_private, bob_public) = keys
        return (
            diffie_hellman.compute_shared_secret(p, alice_private, bob_public),
            diffie_hellman.compute_shared_secret(p, bob_private, alice_public),
        )

    size = f"{DH_BITS} bit"
    keys = measure("DH KeyGen", size, keygen, check_keys)
    measure("DH Shared Secret", size, shared_secret, lambda pair: pair[0] == pair[1])


def benchmark_messages():
    """Đo SHA-256, AES-128 và Schnorr trên cùng dữ liệu thử."""
    aes_key = aes128.derive_key("Nguyễn Cẩm Tú")
    for length in DATA_SIZES:
        # Dữ liệu và đầu vào phụ được chuẩn bị ngoài phép đo.
        data = (bytes(range(256)) * ((length + 255) // 256))[:length]
        size = "64 Bytes" if length == 64 else f"{length // 1024} KB"
        measure(
            "SHA-256 Hash", size, lambda: sha256.sha256(data),
            lambda digest: len(digest) == 64 and bytes.fromhex(digest) == sha256.sha256_bytes(data),
        )
        ciphertext = measure(
            "AES-128 Encrypt", size, lambda: aes128.encrypt(data, aes_key),
            lambda encrypted: aes128.decrypt(encrypted, aes_key) == data,
        )
        measure(
            "AES-128 Decrypt", size, lambda: aes128.decrypt(ciphertext, aes_key),
            lambda plaintext: plaintext == data,
        )

        def check_schnorr_keys(keys):
            (p, q, g, x), (public_p, public_q, public_g, y) = keys
            return (
                (p, q, g) == (public_p, public_q, public_g)
                and p == 2 * q + 1 and 1 < g < p and pow(g, q, p) == 1
                and 0 < x < q and 1 < y < p and y == pow(g, x, p)
            )

        keys = measure("Schnorr KeyGen", size, schnorr.keygen, check_schnorr_keys)
        signature = measure(
            "Schnorr Sign", size, lambda: schnorr.sign(data, keys[0]),
            lambda signed: schnorr.verify(data, signed, keys[1]) is True,
        )
        measure(
            "Schnorr Verify", size, lambda: schnorr.verify(data, signature, keys[1]),
            lambda valid: valid is True,
        )


def main():
    if not __debug__:
        raise RuntimeError("Chạy benchmark không có cờ -O để bật assert")
    print(f"{REPEATS} timing runs and {REPEATS} separate memory runs. 1 KB = 1024 bytes.")
    print("Peak memory is the highest amount of Python memory traced by tracemalloc.")
    print("DH measurements cover both parties. Schnorr KeyGen runs for each message size.")
    print()
    print(ROW_FORMAT.format("Algorithm / Operation", "Input Size", "Mean (ms)", "Peak Mem. (KB)", "Status"))
    print("-" * 78)
    measure("SHA-256 Hash (vector)", "3 Bytes", lambda: sha256.sha256(b"abc"), lambda digest: digest == SHA256_ABC)
    benchmark_dh()
    benchmark_messages()


if __name__ == "__main__":
    main()
