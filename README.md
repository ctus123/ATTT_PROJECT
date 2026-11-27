# ATTT Project

## 1. Project Information

| Field | Details |
| --- | --- |
| Course | Information Security (012012303303) — University of Transport Ho Chi Minh City (UTH) |
| Topic | Study and Implementation of Modern Cryptographic Techniques from First Principles |
| Student | Nguyễn Cẩm Tú (SID 066306015581) |

## 2. Implemented Algorithms

The project implements four cryptographic algorithms from first principles in pure Python and uses only the standard library.

- **AES-128** encrypts and decrypts data in ECB mode with PKCS#7 padding. The demo derives its key from the first 16 bytes of the SHA-256 digest of the student's UTF-8 name.
- **Diffie–Hellman** generates safe-prime group parameters, creates key pairs for two parties, and checks that both parties compute the same shared secret.
- **SHA-256** computes a 256-bit message digest and exposes both raw-byte and hexadecimal outputs.
- **Schnorr Digital Signature** generates keys, signs messages, and verifies signatures using the project's SHA-256 implementation to compute the challenge.

## 3. Directory Structure

```text
ATTT_Project/
|-- evidence/              # Demo output and benchmark evidence
|-- report/                # Final report PDF
|-- src/
|   |-- sha256.py          # SHA-256 implementation and digest demo
|   |-- aes128.py          # AES-128 encryption and decryption demo
|   |-- diffie_hellman.py  # Group arithmetic and shared-secret demo
|   |-- schnorr.py         # Signature generation and verification demo
|   +-- benchmark.py      # Correctness and performance measurements
+-- README.md              # Project overview and execution guide
```

## 4. Environment & Execution Guide

Use **Python 3.8 or later**. All dependencies are part of the Python standard library.

Open a terminal in `ATTT_Project/` and run the scripts in this order.

```sh
python src/sha256.py
python src/aes128.py
python src/diffie_hellman.py
python src/schnorr.py
python src/benchmark.py
```

| Command | Expected output |
| --- | --- |
| `python src/sha256.py` | Hexadecimal digests for `abc` and `Nguyễn Cẩm Tú`. The demo checks the `abc` digest against a known answer. |
| `python src/aes128.py` | The demo key and ciphertext in hexadecimal, followed by the recovered text. It also prints the original plaintext for comparison. |
| `python src/diffie_hellman.py` | The 64-bit group parameters, Alice's and Bob's demo key pairs, and their matching shared secrets. |
| `python src/schnorr.py` | `True` for the original message and `False` after changing one character and reusing the signature. |
| `python src/benchmark.py` | A table with operation names, input sizes, mean runtime in ms, peak traced Python allocations in KB, and Pass/Fail status. Each completed measurement uses ten timing runs and ten separate memory runs. |
