"""Minh họa hiệu ứng thác đổ (avalanche effect) của hàm băm SHA-256 (TV3)."""

from __future__ import annotations

import hashlib
import sys
from typing import Any

DEFAULT_TEXT_A = "An toan thong tin 2026"
DEFAULT_TEXT_B = "An toan thong tin 2027"  # khác đúng 1 ký tự so với A


def compute_avalanche(
    text_a: str = DEFAULT_TEXT_A,
    text_b: str = DEFAULT_TEXT_B,
    strict_one_char: bool = True,
) -> dict[str, Any]:
    """Tính toán hiệu ứng thác đổ SHA-256 và ma trận XOR 256 bit (MSB-first)."""
    if strict_one_char:
        if len(text_a) != len(text_b) or sum(x != y for x, y in zip(text_a, text_b)) != 1:
            raise ValueError("A và B phải khác nhau đúng 1 ký tự")

    ha = hashlib.sha256(text_a.encode("utf-8")).digest()
    hb = hashlib.sha256(text_b.encode("utf-8")).digest()

    bit_xor_matrix = [
        ((byte_a ^ byte_b) >> (7 - bit_idx)) & 1
        for byte_a, byte_b in zip(ha, hb)
        for bit_idx in range(8)
    ]
    diff_bits = sum(bit_xor_matrix)
    total_bits = 256
    raw_percent = diff_bits * 100.0 / total_bits
    percent = round(raw_percent, 2)
    percent_vi = f"{raw_percent:.2f}%".replace(".", ",")

    return {
        "text_a": text_a,
        "text_b": text_b,
        "sha256_a": ha.hex(),
        "sha256_b": hb.hex(),
        "diff_bits": diff_bits,
        "total_bits": total_bits,
        "percent": percent,
        "percent_vi": percent_vi,
        "bit_xor_matrix": bit_xor_matrix,
    }


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    res = compute_avalanche()
    print("| Chuỗi đầu vào | SHA-256 (64 ký tự hexa) |")
    print("|---|---|")
    print(f"| {res['text_a']} | {res['sha256_a']} |")
    print(f"| {res['text_b']} | {res['sha256_b']} |")
    print()
    print(f"Số bit khác nhau: {res['diff_bits']}/{res['total_bits']} ({res['percent_vi']})")


if __name__ == "__main__":
    main()
