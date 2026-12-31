"""Kiểm thử tự động cho scripts/avalanche_demo.py (TV3) và benchmark/run_benchmark.py (TV2)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def test_avalanche_default_pair_exact_metrics() -> None:
    from scripts.avalanche_demo import compute_avalanche

    res = compute_avalanche()
    assert res["text_a"] == "An toan thong tin 2026"
    assert res["text_b"] == "An toan thong tin 2027"
    assert res["sha256_a"] == "05f747407bad41d7ae93892f2d1b366738e7fa520f0bfc3b7c761d42701b1f7c"
    assert res["sha256_b"] == "222bbcbe23dcb0e1c1947aa17ab6975c2b49e8d8cedf1ec77bef557c82d7d889"
    assert res["diff_bits"] == 140
    assert res["total_bits"] == 256
    assert res["percent"] == 54.69
    assert res["percent_vi"] == "54,69%"
    assert len(res["bit_xor_matrix"]) == 256
    assert set(res["bit_xor_matrix"]) <= {0, 1}
    assert res["bit_xor_matrix"][:8] == [0, 0, 1, 0, 0, 1, 1, 1]
    assert sum(res["bit_xor_matrix"]) == 140


def test_avalanche_strict_vs_free_mode_and_cli() -> None:
    from scripts.avalanche_demo import compute_avalanche

    with pytest.raises(ValueError, match="1 ký tự"):
        compute_avalanche("abc", "xyz", strict_one_char=True)

    with pytest.raises(ValueError, match="1 ký tự"):
        compute_avalanche("abc", "abcd", strict_one_char=True)

    with pytest.raises(ValueError, match="1 ký tự"):
        compute_avalanche("abc", "abc", strict_one_char=True)

    same_free = compute_avalanche("abc", "abc", strict_one_char=False)
    assert same_free["diff_bits"] == 0
    assert same_free["percent"] == 0.0
    assert same_free["percent_vi"] == "0,00%"

    free_res = compute_avalanche("abc", "xyz99", strict_one_char=False)
    assert free_res["total_bits"] == 256
    assert 0 < free_res["diff_bits"] < 256

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "avalanche_demo.py")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert "An toan thong tin 2026" in proc.stdout
    assert "An toan thong tin 2027" in proc.stdout
    assert "140/256" in proc.stdout
    assert "54,69%" in proc.stdout


def test_run_benchmark_schema_and_charts(tmp_path: Path) -> None:
    from benchmark.run_benchmark import encrypt_decrypt_once, run_full_benchmark

    with pytest.raises(ValueError):
        encrypt_decrypt_once("UNSUPPORTED-CIPHER", b"test")

    data = run_full_benchmark(
        sizes_mb=(1,),
        runs_per_case=1,
        runs_per_case_190b=10,
        out_dir=tmp_path,
    )
    json_file = tmp_path / "benchmark_results.json"
    sym_png = tmp_path / "chart_symmetric_speed.png"
    hyb_png = tmp_path / "chart_aes_vs_rsa.png"

    assert json_file.is_file()
    assert sym_png.is_file() and sym_png.stat().st_size > 5000
    assert hyb_png.is_file() and hyb_png.stat().st_size > 5000

    loaded = json.loads(json_file.read_text(encoding="utf-8"))
    assert loaded == data
    assert set(loaded.keys()) == {
        "environment",
        "runs_per_case",
        "runs_per_case_190b",
        "file_benchmarks",
        "hybrid_comparison_190b",
    }
    assert loaded["runs_per_case"] == 1
    assert loaded["runs_per_case_190b"] == 10
    assert set(loaded["environment"].keys()) == {"cpu", "ram_gb", "os", "python"}
    assert isinstance(loaded["environment"]["cpu"], str) and loaded["environment"]["cpu"]
    assert isinstance(loaded["environment"]["ram_gb"], float) and loaded["environment"]["ram_gb"] >= 0.0

    algos = [row["algorithm"] for row in loaded["file_benchmarks"]]
    assert algos == ["DES-CBC", "3-DES-CBC", "AES-128-GCM", "AES-256-GCM"]
    for row in loaded["file_benchmarks"]:
        assert set(row.keys()) == {"algorithm", "size_mb", "encrypt_ms", "decrypt_ms"}
        assert row["size_mb"] == 1
        assert row["encrypt_ms"] > 0.0
        assert row["decrypt_ms"] > 0.0

    hyb_algos = [row["algorithm"] for row in loaded["hybrid_comparison_190b"]]
    assert hyb_algos == ["AES-256-GCM", "RSA-2048-OAEP"]
    for row in loaded["hybrid_comparison_190b"]:
        assert set(row.keys()) == {"algorithm", "encrypt_ms", "decrypt_ms"}
        assert row["encrypt_ms"] > 0.0
        assert row["decrypt_ms"] > 0.0
