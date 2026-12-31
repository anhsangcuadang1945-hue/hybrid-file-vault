#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Benchmark mã hóa đối xứng và so sánh AES-256-GCM vs RSA-2048-OAEP (TV2).
Yêu cầu: Python 3.10+, cryptography, pycryptodome, matplotlib.
Chạy từ thư mục gốc dự án:
    python benchmark/run_benchmark.py
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from Crypto.Cipher import DES, DES3
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent.parent
OUT_DIR = BASE_DIR / "benchmark"

RUNS_PER_CASE = 5
RUNS_PER_CASE_190B = 200
FILE_SIZES_MB: tuple[int, ...] = (1, 10, 50)
ALGORITHMS: tuple[str, ...] = ("DES-CBC", "3-DES-CBC", "AES-128-GCM", "AES-256-GCM")
RSA_LABEL = "RSA-2048-OAEP"


def get_ram_gb() -> float:
    """Đọc dung lượng RAM vật lý (GB) bằng thư viện chuẩn trên Linux, Windows, macOS."""
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        kb = int(line.split()[1])
                        return round(kb / (1024**2), 2)
        elif sys.platform == "win32":

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return round(status.ullTotalPhys / (1024**3), 2)
        elif sys.platform == "darwin":
            output = subprocess.check_output(
                ["sysctl", "-n", "hw.memsize"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            return round(int(output.strip()) / (1024**3), 2)
    except Exception:
        pass
    return 0.0


def get_cpu_name() -> str:
    """Lấy tên CPU từ hệ thống, hỗ trợ Windows 11 24H2+ (PowerShell Get-CimInstance)."""
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        name = line.split(":", 1)[1].strip()
                        if name:
                            return name
        elif sys.platform == "win32":
            try:
                ps_out = subprocess.check_output(
                    [
                        "powershell",
                        "-NoProfile",
                        "-Command",
                        "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)",
                    ],
                    text=True,
                    stderr=subprocess.DEVNULL,
                )
                ps_names = [line.strip() for line in ps_out.splitlines() if line.strip()]
                if ps_names:
                    return ps_names[0]
            except Exception:
                pass

            wmic_out = subprocess.check_output(
                ["wmic", "cpu", "get", "name"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            names = [
                line.strip()
                for line in wmic_out.splitlines()
                if line.strip() and line.strip().lower() != "name"
            ]
            if names:
                return names[0]
        elif sys.platform == "darwin":
            output = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            if output.strip():
                return output.strip()
    except Exception:
        pass
    return platform.processor() or "Không xác định"


def environment_info() -> dict[str, Any]:
    """Thu thập thông số phần cứng và môi trường chạy thực nghiệm."""
    return {
        "cpu": get_cpu_name(),
        "ram_gb": get_ram_gb(),
        "os": platform.platform(),
        "python": platform.python_version(),
    }


def _generate_3des_key() -> bytes:
    """Sinh khóa 3-DES 24 byte có bit chẵn lẻ hợp lệ và không suy biến về DES đơn."""
    while True:
        candidate = DES3.adjust_key_parity(os.urandom(24))
        if candidate[:8] != candidate[8:16] and candidate[8:16] != candidate[16:24]:
            return candidate


def encrypt_decrypt_once(algorithm: str, plaintext: bytes) -> tuple[float, float]:
    """Đo 1 lượt mã hóa + giải mã (giây) và đối chiếu toàn vẹn bản rõ sau giải mã."""
    if algorithm == "DES-CBC":
        key = os.urandom(8)
        iv = os.urandom(8)
        enc_cipher = DES.new(key, DES.MODE_CBC, iv)
        start = time.perf_counter()
        ciphertext = enc_cipher.encrypt(pad(plaintext, DES.block_size))
        encrypt_time = time.perf_counter() - start

        dec_cipher = DES.new(key, DES.MODE_CBC, iv)
        start = time.perf_counter()
        recovered = unpad(dec_cipher.decrypt(ciphertext), DES.block_size)
        decrypt_time = time.perf_counter() - start

    elif algorithm == "3-DES-CBC":
        key = _generate_3des_key()
        iv = os.urandom(8)
        enc_cipher = DES3.new(key, DES3.MODE_CBC, iv)
        start = time.perf_counter()
        ciphertext = enc_cipher.encrypt(pad(plaintext, DES3.block_size))
        encrypt_time = time.perf_counter() - start

        dec_cipher = DES3.new(key, DES3.MODE_CBC, iv)
        start = time.perf_counter()
        recovered = unpad(dec_cipher.decrypt(ciphertext), DES3.block_size)
        decrypt_time = time.perf_counter() - start

    elif algorithm in ("AES-128-GCM", "AES-256-GCM"):
        key_bits = 128 if algorithm == "AES-128-GCM" else 256
        key = AESGCM.generate_key(bit_length=key_bits)
        nonce = os.urandom(12)
        aes = AESGCM(key)
        start = time.perf_counter()
        ciphertext = aes.encrypt(nonce, plaintext, None)
        encrypt_time = time.perf_counter() - start

        start = time.perf_counter()
        recovered = aes.decrypt(nonce, ciphertext, None)
        decrypt_time = time.perf_counter() - start

    else:
        raise ValueError(f"Thuật toán không được hỗ trợ: {algorithm}")

    if recovered != plaintext:
        raise RuntimeError(f"Kiểm tra giải mã thất bại với {algorithm}")
    return encrypt_time, decrypt_time


def benchmark_file_algorithm(
    algorithm: str,
    size_mb: int,
    runs_per_case: int = RUNS_PER_CASE,
) -> dict[str, Any]:
    """Đo thời gian trung bình (ms) mã hóa và giải mã cho một kích thước dữ liệu (MB)."""
    data = os.urandom(int(size_mb) * 1024 * 1024)
    if runs_per_case > 1:
        encrypt_decrypt_once(algorithm, data)

    encrypt_times: list[float] = []
    decrypt_times: list[float] = []
    for _ in range(runs_per_case):
        enc_s, dec_s = encrypt_decrypt_once(algorithm, data)
        encrypt_times.append(enc_s)
        decrypt_times.append(dec_s)

    return {
        "algorithm": algorithm,
        "size_mb": int(size_mb),
        "encrypt_ms": round(statistics.mean(encrypt_times) * 1000.0, 3),
        "decrypt_ms": round(statistics.mean(decrypt_times) * 1000.0, 3),
    }


def benchmark_hybrid_190b(
    algorithm: str,
    runs_per_case_190b: int = RUNS_PER_CASE_190B,
) -> dict[str, Any]:
    """Đo thời gian trung bình (ms) trên khối dữ liệu 190 byte (ngưỡng tối đa RSA-2048-OAEP-SHA256)."""
    data = os.urandom(190)
    encrypt_times: list[float] = []
    decrypt_times: list[float] = []

    if algorithm == "AES-256-GCM":
        key = AESGCM.generate_key(bit_length=256)
        aes = AESGCM(key)
        if runs_per_case_190b > 1:
            warm_nonce = os.urandom(12)
            aes.decrypt(warm_nonce, aes.encrypt(warm_nonce, data, None), None)

        for _ in range(runs_per_case_190b):
            nonce = os.urandom(12)
            start = time.perf_counter()
            ciphertext = aes.encrypt(nonce, data, None)
            encrypt_times.append(time.perf_counter() - start)

            start = time.perf_counter()
            recovered = aes.decrypt(nonce, ciphertext, None)
            decrypt_times.append(time.perf_counter() - start)
            if recovered != data:
                raise RuntimeError("AES-GCM kiểm tra giải mã thất bại")

    elif algorithm == RSA_LABEL:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        oaep = padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )
        if runs_per_case_190b > 1:
            private_key.decrypt(public_key.encrypt(data, oaep), oaep)

        for _ in range(runs_per_case_190b):
            start = time.perf_counter()
            ciphertext = public_key.encrypt(data, oaep)
            encrypt_times.append(time.perf_counter() - start)

            start = time.perf_counter()
            recovered = private_key.decrypt(ciphertext, oaep)
            decrypt_times.append(time.perf_counter() - start)
            if recovered != data:
                raise RuntimeError("RSA-OAEP kiểm tra giải mã thất bại")
    else:
        raise ValueError(f"Thuật toán không được hỗ trợ: {algorithm}")

    return {
        "algorithm": algorithm,
        "encrypt_ms": round(statistics.mean(encrypt_times) * 1000.0, 6),
        "decrypt_ms": round(statistics.mean(decrypt_times) * 1000.0, 6),
    }


def save_symmetric_chart(rows: Sequence[dict[str, Any]], out_path: Path) -> None:
    """Xuất biểu đồ 300 DPI gồm 2 biểu đồ con (Mã hóa & Giải mã) cho 4 thuật toán đối xứng."""
    fig, (ax_enc, ax_dec) = plt.subplots(1, 2, figsize=(13, 5.5))
    sizes = sorted({int(r["size_mb"]) for r in rows})

    for algorithm in ALGORITHMS:
        selected = sorted(
            (r for r in rows if r["algorithm"] == algorithm),
            key=lambda r: int(r["size_mb"]),
        )
        if not selected:
            continue
        x_vals = [int(r["size_mb"]) for r in selected]
        ax_enc.plot(
            x_vals,
            [float(r["encrypt_ms"]) for r in selected],
            marker="o",
            linewidth=2.0,
            label=algorithm,
        )
        ax_dec.plot(
            x_vals,
            [float(r["decrypt_ms"]) for r in selected],
            marker="s",
            linewidth=2.0,
            label=algorithm,
        )

    ax_enc.set_title("Thời gian mã hóa (ms)")
    ax_enc.set_xlabel("Kích thước dữ liệu (MB)")
    ax_enc.set_ylabel("Thời gian mã hóa (ms)")
    ax_enc.set_xticks(sizes)
    ax_enc.grid(True, linestyle="--", alpha=0.4)
    ax_enc.legend()

    ax_dec.set_title("Thời gian giải mã (ms)")
    ax_dec.set_xlabel("Kích thước dữ liệu (MB)")
    ax_dec.set_ylabel("Thời gian giải mã (ms)")
    ax_dec.set_xticks(sizes)
    ax_dec.grid(True, linestyle="--", alpha=0.4)
    ax_dec.legend()

    fig.suptitle("So sánh hiệu năng mã hóa & giải mã đối xứng theo kích thước dữ liệu", fontsize=13)
    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def save_aes_rsa_chart(rows: Sequence[dict[str, Any]], out_path: Path) -> None:
    """Xuất biểu đồ cột đôi 300 DPI thang logarit kèm nhãn số ms cho dữ liệu 190 byte."""
    labels = [str(r["algorithm"]) for r in rows]
    encrypt_values = [max(float(r["encrypt_ms"]), 1e-6) for r in rows]
    decrypt_values = [max(float(r["decrypt_ms"]), 1e-6) for r in rows]
    x = list(range(len(labels)))
    width = 0.35

    fig, ax = plt.subplots(figsize=(8.5, 5.5))
    bars_enc = ax.bar([i - width / 2 for i in x], encrypt_values, width, label="Mã hóa")
    bars_dec = ax.bar([i + width / 2 for i in x], decrypt_values, width, label="Giải mã")

    ax.set_yscale("log")
    max_val = max(encrypt_values + decrypt_values)
    min_val = min(encrypt_values + decrypt_values)
    ax.set_ylim(min_val * 0.4, max_val * 5.0)

    for bars, raw_vals in ((bars_enc, [float(r["encrypt_ms"]) for r in rows]), (bars_dec, [float(r["decrypt_ms"]) for r in rows])):
        for bar, val in zip(bars, raw_vals):
            ax.annotate(
                f"{val:.4f} ms",
                xy=(bar.get_x() + bar.get_width() / 2, bar.get_height()),
                xytext=(0, 5),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=9,
                fontweight="bold",
            )

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_title("So sánh AES-256-GCM và RSA-2048-OAEP trên dữ liệu 190 byte")
    ax.set_ylabel("Thời gian trung bình (ms, thang đo logarit)")
    ax.grid(axis="y", which="both", linestyle="--", alpha=0.4)
    ax.legend()

    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def run_full_benchmark(
    sizes_mb: Sequence[int] = FILE_SIZES_MB,
    runs_per_case: int = RUNS_PER_CASE,
    runs_per_case_190b: int = RUNS_PER_CASE_190B,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Thực thi trọn bộ phép đo hiệu năng TV2 và xuất JSON cùng 2 biểu đồ PNG 300 DPI."""
    target_dir = Path(out_dir) if out_dir is not None else OUT_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    env = environment_info()
    print("Thông tin môi trường:", env)
    print("Bắt đầu Benchmark dữ liệu đối xứng; thời gian phụ thuộc cấu hình máy...")

    file_results: list[dict[str, Any]] = []
    for size_mb in sizes_mb:
        for algorithm in ALGORITHMS:
            print(f"Đo {algorithm} với dữ liệu {size_mb} MB...")
            file_results.append(
                benchmark_file_algorithm(
                    algorithm=algorithm,
                    size_mb=int(size_mb),
                    runs_per_case=int(runs_per_case),
                )
            )

    print("Đo so sánh AES-256-GCM và RSA-2048-OAEP với dữ liệu 190 byte...")
    hybrid_results = [
        benchmark_hybrid_190b("AES-256-GCM", runs_per_case_190b=int(runs_per_case_190b)),
        benchmark_hybrid_190b(RSA_LABEL, runs_per_case_190b=int(runs_per_case_190b)),
    ]

    result: dict[str, Any] = {
        "environment": env,
        "runs_per_case": int(runs_per_case),
        "runs_per_case_190b": int(runs_per_case_190b),
        "file_benchmarks": file_results,
        "hybrid_comparison_190b": hybrid_results,
    }

    json_path = target_dir / "benchmark_results.json"
    with json_path.open("w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    sym_chart_path = target_dir / "chart_symmetric_speed.png"
    hyb_chart_path = target_dir / "chart_aes_vs_rsa.png"
    save_symmetric_chart(file_results, sym_chart_path)
    save_aes_rsa_chart(hybrid_results, hyb_chart_path)

    print("\nHoàn tất! Đã lưu kết quả tại:", json_path)
    print(f"Biểu đồ đối xứng: {sym_chart_path}")
    print(f"Biểu đồ AES vs RSA: {hyb_chart_path}")
    print("Lưu ý: DES/3-DES được đo ở CBC + PKCS#7; AES-GCM tích hợp xác thực toàn vẹn.")
    return result


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    run_full_benchmark()


if __name__ == "__main__":
    main()
