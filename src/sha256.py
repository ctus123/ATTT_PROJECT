"""Cài đặt tham khảo SHA-256 bằng Python thuần."""

_MASK = 0xFFFFFFFF

# Tám từ khởi tạo và 64 hằng số vòng theo FIPS 180-4.
_INITIAL_STATE = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotate_right(word: int, count: int) -> int:
    """Xoay phải một từ 32 bit."""
    return ((word >> count) | (word << (32 - count))) & _MASK


def sha256_bytes(data: bytes) -> bytes:
    """Tính SHA-256 và trả về 32 byte."""
    # Padding: thêm bit 1, rồi thêm bit 0 đến khi còn đúng 64 bit
    # trong khối cuối. 64 bit đó lưu độ dài gốc theo thứ tự big-endian.
    bit_length = len(data) * 8
    zero_bytes = (55 - len(data)) % 64
    padded = data + b"\x80" + b"\x00" * zero_bytes + bit_length.to_bytes(8, "big")
    state = list(_INITIAL_STATE)

    # Chia thông điệp đã đệm thành các khối 512 bit (64 byte).
    for offset in range(0, len(padded), 64):
        block = padded[offset:offset + 64]

        # Đọc W[0..15] từ khối, mỗi từ gồm 4 byte big-endian.
        # Mở rộng đến W[63] bằng phép xoay, dịch, XOR và cộng modulo 2^32.
        w = [int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4)]
        for t in range(16, 64):
            x, y = w[t - 15], w[t - 2]
            sigma0 = _rotate_right(x, 7) ^ _rotate_right(x, 18) ^ (x >> 3)
            sigma1 = _rotate_right(y, 17) ^ _rotate_right(y, 19) ^ (y >> 10)
            w.append((w[t - 16] + sigma0 + w[t - 7] + sigma1) & _MASK)

        # Khởi tạo tám thanh ghi a..h từ trạng thái băm hiện tại.
        # Mỗi vòng nén dùng một từ W[t] và một hằng số K[t].
        a, b, c, d, e, f, g, h = state
        for t in range(64):
            sum1 = _rotate_right(e, 6) ^ _rotate_right(e, 11) ^ _rotate_right(e, 25)
            choose = (e & f) ^ (~e & g)
            temp1 = (h + sum1 + choose + _ROUND_CONSTANTS[t] + w[t]) & _MASK

            sum0 = _rotate_right(a, 2) ^ _rotate_right(a, 13) ^ _rotate_right(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (sum0 + majority) & _MASK

            # Cập nhật đồng thời để mọi vế phải dùng giá trị của vòng cũ.
            a, b, c, d, e, f, g, h = (
                (temp1 + temp2) & _MASK, a, b, c,
                (d + temp1) & _MASK, e, f, g,
            )

        # Cộng kết quả sau 64 vòng vào trạng thái trước khi xử lý khối kế.
        state = [(old + new) & _MASK for old, new in zip(state, (a, b, c, d, e, f, g, h))]

    return b"".join(word.to_bytes(4, "big") for word in state)


def sha256(data: bytes) -> str:
    """Tính SHA-256 và trả về chuỗi 64 ký tự hex."""
    return sha256_bytes(data).hex()


if __name__ == "__main__":
    test_vectors = (
        ("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ("Nguyễn Cẩm Tú", None),
    )
    for message, expected in test_vectors:
        data = message.encode("utf-8")
        digest = sha256(data)
        assert len(sha256_bytes(data)) == 32
        if expected is not None:
            assert digest == expected, f"Sai giá trị SHA-256 của {message!r}"
        print(f"SHA-256 digest of {message!r}: {digest}")
