"""AES-128 theo FIPS 197 và ví dụ mã hóa ECB với đệm PKCS#7."""

from __future__ import annotations

from sha256 import sha256_bytes

BLOCK_SIZE = 16
ROUNDS = 10


def gf_mul(a: int, b: int) -> int:
    """Nhân hai byte trong GF(2^8) modulo đa thức Rijndael 0x11B."""
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return product


def _build_sboxes() -> tuple[tuple[int, ...], tuple[int, ...]]:
    forward = []
    inverse = [0] * 256
    for value in range(256):
        # Trong GF(2^8), nghịch đảo của x khác 0 là x^254.
        # Quy ước xử lý 0 thành 0 trước phép biến đổi affine.
        power = value
        reciprocal = 1
        for bit in range(8):
            if (254 >> bit) & 1:
                reciprocal = gf_mul(reciprocal, power)
            power = gf_mul(power, power)

        substituted = reciprocal ^ 0x63
        for shift in range(1, 5):
            substituted ^= ((reciprocal << shift) | (reciprocal >> (8 - shift))) & 0xFF
        forward.append(substituted)
        inverse[substituted] = value
    return tuple(forward), tuple(inverse)


S_BOX, INV_S_BOX = _build_sboxes()
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def derive_key(full_name: str) -> bytes:
    """Lấy 16 byte đầu của SHA-256 trên chuỗi họ tên UTF-8."""
    return sha256_bytes(full_name.encode("utf-8"))[:BLOCK_SIZE]


def _expand_key(key: bytes) -> tuple[bytes, ...]:
    if len(key) != BLOCK_SIZE:
        raise ValueError("Khóa AES-128 phải có đúng 16 byte")

    # Khóa gốc là khóa vòng 0. Mỗi lượt sinh thêm bốn từ 4 byte.
    words = [key[i:i + 4] for i in range(0, BLOCK_SIZE, 4)]
    for i in range(4, 4 * (ROUNDS + 1)):
        word = words[-1]
        if i % 4 == 0:
            # RotWord, SubWord, rồi XOR Rcon vào byte đầu.
            transformed = bytearray(S_BOX[value] for value in word[1:] + word[:1])
            transformed[0] ^= RCON[i // 4 - 1]
            word = transformed
        words.append(bytes(left ^ right for left, right in zip(words[i - 4], word)))
    return tuple(b"".join(words[i:i + 4]) for i in range(0, len(words), 4))


def _sub_bytes(state: list[int], box: tuple[int, ...]) -> None:
    for i, value in enumerate(state):
        state[i] = box[value]


def _shift_rows(state: list[int], direction: int) -> None:
    # Lưu theo cột, nên các byte trên một hàng cách nhau 4 vị trí.
    # direction = 1 dịch trái khi mã hóa, -1 dịch phải khi giải mã.
    for row in range(1, 4):
        values = state[row::4]
        shift = (direction * row) % 4
        state[row::4] = values[shift:] + values[:shift]


def _mix_columns(state: list[int], coefficients: tuple[int, ...]) -> None:
    # Mỗi hàng của ma trận là hàng hệ số trước đó xoay phải một vị trí.
    for offset in range(0, BLOCK_SIZE, 4):
        column = state[offset:offset + 4]
        for row in range(4):
            value = 0
            for j, byte in enumerate(column):
                value ^= gf_mul(coefficients[(j - row) % 4], byte)
            state[offset + row] = value


def _add_round_key(state: list[int], round_key: bytes) -> None:
    # XOR là phép tự nghịch đảo, dùng chung cho cả hai chiều.
    for i, value in enumerate(round_key):
        state[i] ^= value


def _encrypt_block(block: bytes, round_keys: tuple[bytes, ...]) -> bytes:
    state = list(block)
    _add_round_key(state, round_keys[0])
    for round_number in range(1, ROUNDS):
        _sub_bytes(state, S_BOX)
        _shift_rows(state, 1)
        _mix_columns(state, (0x02, 0x03, 0x01, 0x01))
        _add_round_key(state, round_keys[round_number])

    # Vòng cuối bỏ MixColumns.
    _sub_bytes(state, S_BOX)
    _shift_rows(state, 1)
    _add_round_key(state, round_keys[ROUNDS])
    return bytes(state)


def _decrypt_block(block: bytes, round_keys: tuple[bytes, ...]) -> bytes:
    state = list(block)
    _add_round_key(state, round_keys[ROUNDS])
    for round_number in range(ROUNDS - 1, 0, -1):
        _shift_rows(state, -1)
        _sub_bytes(state, INV_S_BOX)
        _add_round_key(state, round_keys[round_number])
        _mix_columns(state, (0x0E, 0x0B, 0x0D, 0x09))

    _shift_rows(state, -1)
    _sub_bytes(state, INV_S_BOX)
    _add_round_key(state, round_keys[0])
    return bytes(state)


def encrypt(data: bytes, key: bytes) -> bytes:
    """Đệm PKCS#7 và mã hóa từng khối độc lập theo chế độ ECB."""
    round_keys = _expand_key(key)
    # Bản rõ đã đủ khối vẫn cần thêm một khối đệm đầy đủ.
    count = BLOCK_SIZE - len(data) % BLOCK_SIZE
    padded = data + bytes([count]) * count
    return b"".join(
        _encrypt_block(padded[i:i + BLOCK_SIZE], round_keys)
        for i in range(0, len(padded), BLOCK_SIZE)
    )


def decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """Giải mã ECB, kiểm tra và bỏ phần đệm PKCS#7."""
    if not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise ValueError("Bản mã phải chứa ít nhất một khối 16 byte đầy đủ")
    round_keys = _expand_key(key)
    padded = b"".join(
        _decrypt_block(ciphertext[i:i + BLOCK_SIZE], round_keys)
        for i in range(0, len(ciphertext), BLOCK_SIZE)
    )
    count = padded[-1]
    if not 1 <= count <= BLOCK_SIZE or padded[-count:] != bytes([count]) * count:
        raise ValueError("Phần đệm PKCS#7 không hợp lệ")
    return padded[:-count]


if __name__ == "__main__":
    key = derive_key("Nguyễn Cẩm Tú")
    plaintext = "AES-128 encryption and decryption example."
    data = plaintext.encode("utf-8")
    ciphertext = encrypt(data, key)
    recovered = decrypt(ciphertext, key)
    assert recovered == data

    print(f"128-bit key (hex): {key.hex()}")
    print(f"Plaintext: {plaintext}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f'Decrypted plaintext: {recovered.decode("utf-8")}')
