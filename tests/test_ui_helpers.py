"""Bộ kiểm thử đơn vị tự động cho ui/helpers.py và giao diện Streamlit ui/app.py (TV5)."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.exceptions import (  # noqa: E402
    IntegrityError,
    InvalidPasswordError,
    InvalidSignatureError,
    MalformedVaultError,
    VaultError,
    WrongKeyError,
)
from core.vault import (  # noqa: E402
    encrypt_and_sign,
    generate_rsa_keypair,
    verify_and_decrypt,
)
from ui.helpers import (  # noqa: E402
    compute_public_key_fingerprint,
    evaluate_password_strength,
    format_vault_error_vi,
    load_benchmark_results,
    tamper_and_resign_layer2,
)


@pytest.fixture(scope="module")
def sample_keypairs() -> dict[str, tuple[bytes, bytes, str]]:
    alice_pw = "Alice#2026!Strong"
    bob_pw = "Bob#2026!Strong"
    alice_priv, alice_pub = generate_rsa_keypair(alice_pw, key_size=2048)
    bob_priv, bob_pub = generate_rsa_keypair(bob_pw, key_size=2048)
    return {
        "alice": (alice_priv, alice_pub, alice_pw),
        "bob": (bob_priv, bob_pub, bob_pw),
    }


def test_compute_public_key_fingerprint_crlf_invariance_and_validation(
    sample_keypairs: dict[str, tuple[bytes, bytes, str]],
) -> None:
    """Kiểm chứng SHA-256 SPKI DER Fingerprint: bất biến CRLF/LF, đúng định dạng hex & colon, chặn khóa yếu/sai loại."""
    alice_priv, alice_pub, _ = sample_keypairs["alice"]

    lf_pem = alice_pub.replace(b"\r\n", b"\n")
    crlf_pem = lf_pem.replace(b"\n", b"\r\n")

    fp_lf = compute_public_key_fingerprint(lf_pem)
    fp_crlf = compute_public_key_fingerprint(crlf_pem)

    assert fp_lf == fp_crlf
    assert set(fp_lf.keys()) == {"sha256_hex", "colon_hex", "key_size"}
    assert fp_lf["key_size"] == 2048
    assert len(fp_lf["sha256_hex"]) == 64
    assert re.fullmatch(r"[0-9a-f]{64}", fp_lf["sha256_hex"])
    assert len(fp_lf["colon_hex"]) == 95
    assert re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){31}", fp_lf["colon_hex"])

    pub_obj = serialization.load_pem_public_key(lf_pem)
    expected_der = pub_obj.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert fp_lf["sha256_hex"] == hashlib.sha256(expected_der).hexdigest()

    # Từ chối PEM hỏng, kiểu sai, truyền nhầm khóa riêng, khóa ECDSA hoặc RSA-1024 (< 2048 bit)
    with pytest.raises(WrongKeyError):
        compute_public_key_fingerprint(b"khong-phai-pem-hop-le")
    with pytest.raises(WrongKeyError):
        compute_public_key_fingerprint("chuoi-khong-phai-bytes")  # type: ignore[arg-type]
    with pytest.raises(WrongKeyError):
        compute_public_key_fingerprint(alice_priv)

    ec_pub = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(WrongKeyError):
        compute_public_key_fingerprint(ec_pub)

    weak_rsa_pub = (
        rsa.generate_private_key(public_exponent=65537, key_size=1024)
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(WrongKeyError):
        compute_public_key_fingerprint(weak_rsa_pub)


def test_evaluate_password_strength_ptit_policy() -> None:
    """Kiểm chứng đánh giá mật khẩu theo Giáo trình Cơ sở ATTT PTIT §3.3.1.3 (>=8 chuẩn cơ bản, >=10 quản trị, 4 nhóm ký tự)."""
    empty_res = evaluate_password_strength("")
    assert set(empty_res.keys()) == {
        "score",
        "level_vi",
        "length",
        "groups",
        "meets_basic_ptit",
        "meets_admin_ptit",
        "hints_vi",
    }
    assert empty_res["score"] == 0
    assert empty_res["length"] == 0
    assert empty_res["groups"] == 0
    assert empty_res["meets_basic_ptit"] is False
    assert empty_res["meets_admin_ptit"] is False
    assert len(empty_res["hints_vi"]) >= 1

    weak_res = evaluate_password_strength("12345")
    assert weak_res["length"] == 5
    assert weak_res["groups"] == 1
    assert weak_res["meets_basic_ptit"] is False
    assert weak_res["meets_admin_ptit"] is False
    assert 0 < weak_res["score"] < 50
    assert len(weak_res["hints_vi"]) >= 2

    basic_res = evaluate_password_strength("Abc#2026")
    assert basic_res["length"] == 8
    assert basic_res["groups"] == 4
    assert basic_res["meets_basic_ptit"] is True
    assert basic_res["meets_admin_ptit"] is False

    strong_res = evaluate_password_strength("Alice#2026!Strong")
    assert strong_res["length"] == 17
    assert strong_res["groups"] == 4
    assert strong_res["meets_basic_ptit"] is True
    assert strong_res["meets_admin_ptit"] is True
    assert strong_res["score"] >= 90
    assert strong_res["hints_vi"] == []


def test_tamper_and_resign_layer2_ciphertext_and_aad(
    sample_keypairs: dict[str, tuple[bytes, bytes, str]],
) -> None:
    """Kiểm chứng giả lập tấn công Lớp 2: vượt qua Lớp 1 RSA-PSS nhưng bị chặn bởi AES-256-GCM IntegrityError."""
    alice_priv, alice_pub, alice_pw = sample_keypairs["alice"]
    bob_priv, bob_pub, bob_pw = sample_keypairs["bob"]

    vault_bytes, _ = encrypt_and_sign(
        file_bytes="Hợp đồng mật phục vụ kiểm thử phòng thủ Lớp 2".encode("utf-8"),
        filename="báo_cáo_mật.pdf",
        recipient_pub_pem=bob_pub,
        sender_priv_pem=alice_priv,
        sender_password=alice_pw,
    )

    # Chế độ 1: Sửa 1 byte ciphertext rồi ký lại bằng khóa riêng người gửi
    tampered_ct = tamper_and_resign_layer2(
        vault_bytes=vault_bytes,
        sender_priv_pem=alice_priv,
        sender_password=alice_pw,
        mode="ciphertext",
    )
    # Nếu đưa sai mật khẩu Bob mà ném InvalidPasswordError (thay vì InvalidSignatureError) => đã vượt qua Lớp 1 RSA-PSS!
    with pytest.raises(InvalidPasswordError):
        verify_and_decrypt(tampered_ct, bob_priv, "SaiMatKhauBob!", alice_pub)
    with pytest.raises(IntegrityError):
        verify_and_decrypt(tampered_ct, bob_priv, bob_pw, alice_pub)

    # Chế độ 2: Sửa tên tệp AAD (kèm tiếng Việt để kiểm tra canonical JSON ensure_ascii=True) rồi ký lại
    tampered_aad = tamper_and_resign_layer2(
        vault_bytes=vault_bytes,
        sender_priv_pem=alice_priv,
        sender_password=alice_pw,
        mode="aad",
        new_filename="tài_liệu_giả_mạo_aad.pdf",
    )
    parsed_aad = json.loads(tampered_aad.decode("utf-8"))
    assert parsed_aad["original_filename"] == "tài_liệu_giả_mạo_aad.pdf"

    with pytest.raises(InvalidPasswordError):
        verify_and_decrypt(tampered_aad, bob_priv, "SaiMatKhauBob!", alice_pub)
    with pytest.raises(IntegrityError):
        verify_and_decrypt(tampered_aad, bob_priv, bob_pw, alice_pub)

    # Kiểm tra lỗi đầu vào
    with pytest.raises(ValueError):
        tamper_and_resign_layer2(vault_bytes, alice_priv, alice_pw, mode="invalid_mode")
    with pytest.raises(InvalidPasswordError):
        tamper_and_resign_layer2(vault_bytes, alice_priv, "SaiMatKhauAlice!", mode="ciphertext")
    with pytest.raises(MalformedVaultError):
        tamper_and_resign_layer2(b"{json-hong", alice_priv, alice_pw, mode="ciphertext")


def test_format_vault_error_vi_and_load_benchmark_results(tmp_path: Path) -> None:
    """Kiểm chứng chuyển đổi thông báo lỗi tiếng Việt không lộ traceback và nạp an toàn benchmark_results.json."""
    cases: list[tuple[Exception, str]] = [
        (InvalidPasswordError("Mật khẩu trống"), "InvalidPasswordError"),
        (WrongKeyError("Sai khóa RSA"), "WrongKeyError"),
        (InvalidSignatureError("Sai chữ ký PSS"), "InvalidSignatureError"),
        (IntegrityError("Sai thẻ GCM"), "IntegrityError"),
        (MalformedVaultError("JSON lỗi"), "MalformedVaultError"),
        (VaultError("Lỗi chung"), "VaultError"),
        (ValueError("Tham số sai"), "ValueError"),
    ]
    for exc, expected_code in cases:
        code, msg_vi = format_vault_error_vi(exc)
        assert code == expected_code
        assert isinstance(msg_vi, str) and len(msg_vi) > 5
        assert "Traceback" not in msg_vi

    # 1. Nạp tệp thật trong repo
    real_path = REPO_ROOT / "benchmark" / "benchmark_results.json"
    data, err = load_benchmark_results(real_path)
    assert err is None
    assert data is not None
    assert set(data.keys()) == {
        "environment",
        "runs_per_case",
        "runs_per_case_190b",
        "file_benchmarks",
        "hybrid_comparison_190b",
    }

    # 2. Tệp không tồn tại -> không raise, trả về thông báo hướng dẫn chạy run_benchmark.py
    missing_data, missing_err = load_benchmark_results(tmp_path / "khong_ton_tai.json")
    assert missing_data is None
    assert missing_err is not None and "run_benchmark.py" in missing_err

    # 3. Tệp JSON bị hỏng cú pháp
    corrupt_file = tmp_path / "corrupt.json"
    corrupt_file.write_text("{khong_phai_json", encoding="utf-8")
    corrupt_data, corrupt_err = load_benchmark_results(corrupt_file)
    assert corrupt_data is None
    assert corrupt_err is not None

    # 4. Tệp JSON sai cấu trúc schema 5 trường
    bad_schema_file = tmp_path / "bad_schema.json"
    bad_schema_file.write_text(json.dumps({"environment": {}}), encoding="utf-8")
    bad_data, bad_err = load_benchmark_results(bad_schema_file)
    assert bad_data is None
    assert bad_err is not None


def test_ui_app_ast_imports_and_headless_render() -> None:
    """Kiểm chứng AST ui/app.py không import gói lạ ngoài chuẩn và render headless bằng Streamlit AppTest không lỗi."""
    app_path = REPO_ROOT / "ui" / "app.py"
    assert app_path.is_file(), "Chưa tạo ui/app.py"

    source = app_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(app_path))

    allowed_roots = set(sys.stdlib_module_names) | {
        "streamlit",
        "matplotlib",
        "core",
        "scripts",
        "benchmark",
        "ui",
    }

    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    unexpected = imported_roots - allowed_roots
    assert not unexpected, f"ui/app.py import thư viện ngoài danh mục cho phép: {unexpected}"
    assert "pandas" not in imported_roots

    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(app_path), default_timeout=30)
    at.run()
    assert len(at.exception) == 0, f"ui/app.py phát sinh exception khi khởi chạy: {at.exception}"
    assert len(at.tabs) == 4

    # 1. Bấm tạo khóa khi chưa nhập mật khẩu -> hiện st.error chứa InvalidPasswordError, tuyệt đối không có exception
    at.button(key="btn_generate_keypair").click().run()
    assert len(at.exception) == 0
    assert any("InvalidPasswordError" in err.value for err in at.error)

    # 2. Nhập tên & mật khẩu mạnh ở Tab 1 rồi tạo cặp khóa -> lưu session_state và hiển thị st.success + Fingerprint
    at.text_input(key="tab1_owner_name").set_value("Alice Nguyễn")
    at.text_input(key="tab1_password").set_value("Alice#2026!Strong")
    at.button(key="btn_generate_keypair").click().run()
    assert len(at.exception) == 0
    assert "generated_keypair" in at.session_state
    saved_kp = at.session_state["generated_keypair"]
    assert saved_kp["slug"] == "alice_nguyen"
    assert saved_kp["key_size"] == 2048
    assert any(saved_kp["fingerprint"]["colon_hex"] in c.value for c in at.code)

    # 3. Nhập 2 chuỗi khác > 1 ký tự ở Tab 4B khi bật chế độ nghiêm ngặt -> hiện st.warning nhẹ nhàng, không crash
    at.text_input(key="tab4_av_b").set_value("Chuoi khac hoan toan")
    at.run()
    assert len(at.exception) == 0
    assert any("1 ký tự" in w.value for w in at.warning)


def test_unsupported_algorithm_maps_to_wrong_key_error(
    monkeypatch: pytest.MonkeyPatch,
    sample_keypairs: dict[str, tuple[bytes, bytes, str]],
) -> None:
    """Kiểm chứng UnsupportedAlgorithm từ cryptography được chuyển sang WrongKeyError ở cả 2 hàm nạp khóa."""
    import ui.helpers as ui_helpers

    alice_priv, alice_pub, alice_pw = sample_keypairs["alice"]
    bob_priv, bob_pub, _ = sample_keypairs["bob"]
    vault_bytes, _ = encrypt_and_sign(
        file_bytes=b"payload-unsupported-algo",
        filename="sample.txt",
        recipient_pub_pem=bob_pub,
        sender_priv_pem=alice_priv,
        sender_password=alice_pw,
    )

    def _raise_unsupported(*args: Any, **kwargs: Any) -> Any:
        raise UnsupportedAlgorithm("Thuật toán giả lập không được hỗ trợ")

    monkeypatch.setattr(ui_helpers.serialization, "load_pem_public_key", _raise_unsupported)
    with pytest.raises(WrongKeyError):
        compute_public_key_fingerprint(alice_pub)

    monkeypatch.setattr(ui_helpers.serialization, "load_pem_private_key", _raise_unsupported)
    with pytest.raises(WrongKeyError):
        tamper_and_resign_layer2(vault_bytes, alice_priv, alice_pw, mode="ciphertext")


def test_load_benchmark_results_rejects_non_numeric_and_bool(tmp_path: Path) -> None:
    """Kiểm chứng load_benchmark_results từ chối an toàn giá trị bool/chuỗi/None/NaN cho các trường số."""
    base_data: dict[str, Any] = {
        "environment": {
            "cpu": "Test CPU",
            "ram_gb": 16.0,
            "os": "Test OS",
            "python": "3.14.0",
        },
        "runs_per_case": 5,
        "runs_per_case_190b": 200,
        "file_benchmarks": [
            {
                "algorithm": "AES-256-GCM",
                "size_mb": 1,
                "encrypt_ms": 0.1,
                "decrypt_ms": 0.1,
            }
        ],
        "hybrid_comparison_190b": [
            {
                "algorithm": "AES-256-GCM",
                "encrypt_ms": 0.001,
                "decrypt_ms": 0.001,
            }
        ],
    }

    valid_file = tmp_path / "valid.json"
    valid_file.write_text(json.dumps(base_data), encoding="utf-8")
    loaded, err = load_benchmark_results(valid_file)
    assert err is None and loaded is not None

    mutations: list[tuple[str, Any]] = [
        ("runs_per_case_bool", lambda d: d.__setitem__("runs_per_case", True)),
        ("runs_per_case_str", lambda d: d.__setitem__("runs_per_case", "5")),
        ("runs_per_case_zero", lambda d: d.__setitem__("runs_per_case", 0)),
        ("runs_per_case_190b_bool", lambda d: d.__setitem__("runs_per_case_190b", False)),
        ("runs_per_case_190b_float", lambda d: d.__setitem__("runs_per_case_190b", 200.5)),
        ("ram_gb_bool", lambda d: d["environment"].__setitem__("ram_gb", True)),
        ("ram_gb_str", lambda d: d["environment"].__setitem__("ram_gb", "16 GB")),
        ("ram_gb_none", lambda d: d["environment"].__setitem__("ram_gb", None)),
        ("size_mb_bool", lambda d: d["file_benchmarks"][0].__setitem__("size_mb", True)),
        ("size_mb_str", lambda d: d["file_benchmarks"][0].__setitem__("size_mb", "1")),
        ("file_encrypt_ms_bool", lambda d: d["file_benchmarks"][0].__setitem__("encrypt_ms", False)),
        ("file_encrypt_ms_str", lambda d: d["file_benchmarks"][0].__setitem__("encrypt_ms", "0.1")),
        ("file_decrypt_ms_str", lambda d: d["file_benchmarks"][0].__setitem__("decrypt_ms", "bad")),
        ("hybrid_encrypt_ms_bool", lambda d: d["hybrid_comparison_190b"][0].__setitem__("encrypt_ms", True)),
        ("hybrid_decrypt_ms_none", lambda d: d["hybrid_comparison_190b"][0].__setitem__("decrypt_ms", None)),
    ]

    for label, mutate in mutations:
        bad = copy.deepcopy(base_data)
        mutate(bad)
        bad_file = tmp_path / f"{label}.json"
        bad_file.write_text(json.dumps(bad), encoding="utf-8")
        res, res_err = load_benchmark_results(bad_file)
        assert res is None, f"Phải từ chối cấu trúc lỗi '{label}'"
        assert res_err is not None and len(res_err) > 0


def test_tab3_autofill_sha256_updates_when_second_file_encrypted() -> None:
    """Hồi quy: Khi last_encrypted_sha256 đổi từ Tệp 1 sang Tệp 2, ô SHA-256 tự điền ở Tab 3 phải cập nhật theo Tệp 2."""
    from streamlit.testing.v1 import AppTest

    app_path = REPO_ROOT / "ui" / "app.py"
    sha_file1 = hashlib.sha256(b"noi-dung-tep-1").hexdigest()
    sha_file2 = hashlib.sha256(b"noi-dung-tep-2").hexdigest()

    at = AppTest.from_file(str(app_path), default_timeout=30)
    at.session_state["last_encrypted_sha256"] = sha_file1
    at.run()
    assert len(at.exception) == 0

    at.checkbox(key="tab3_use_last_sha").check().run()
    assert len(at.exception) == 0
    sha_inputs_1 = [ti for ti in at.text_input if ti.label.startswith("5. Mã băm SHA-256")]
    assert len(sha_inputs_1) == 1
    assert sha_inputs_1[0].value == sha_file1

    # Giả lập Tab 2 vừa mã hóa Tệp 2 -> cập nhật last_encrypted_sha256
    at.session_state["last_encrypted_sha256"] = sha_file2
    at.run()
    assert len(at.exception) == 0
    sha_inputs_2 = [ti for ti in at.text_input if ti.label.startswith("5. Mã băm SHA-256")]
    assert len(sha_inputs_2) == 1
    assert sha_inputs_2[0].value == sha_file2
    assert at.text_input(key=f"tab3_expected_sha_auto_{sha_file2[:12]}").value == sha_file2


def test_tab1_failed_retry_clears_stale_success_state() -> None:
    """Hồi quy: Khi tạo khóa thành công ở Tab 1 rồi bấm lại với mật khẩu rỗng, phải xóa generated_keypair và banner cũ."""
    from streamlit.testing.v1 import AppTest

    app_path = REPO_ROOT / "ui" / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=30)
    at.run()

    at.text_input(key="tab1_owner_name").set_value("Alice")
    at.text_input(key="tab1_password").set_value("Alice#2026!Strong")
    at.button(key="btn_generate_keypair").click().run()
    assert len(at.exception) == 0
    assert "generated_keypair" in at.session_state
    assert any("Đã tạo thành công cặp khóa" in s.value for s in at.success)

    # Thử lại với mật khẩu rỗng -> phải hiển thị InvalidPasswordError và xóa sạch kết quả cũ
    at.text_input(key="tab1_password").set_value("")
    at.button(key="btn_generate_keypair").click().run()
    assert len(at.exception) == 0
    assert "generated_keypair" not in at.session_state
    assert any("InvalidPasswordError" in err.value for err in at.error)
    assert not any("Đã tạo thành công cặp khóa" in s.value for s in at.success)

    # Kiểm chứng các nút hành động ở Tab 2 & Tab 4A cũng xóa kết quả cũ khi bấm lại thiếu đầu vào
    at.session_state["encrypt_result"] = {
        "vault_bytes": b"{}",
        "summary": {
            "original_filename": "old.txt",
            "plaintext_size": 10,
            "vault_size": 20,
            "elapsed_ms": 1.0,
            "sha256_plaintext": "0" * 64,
        },
    }
    at.session_state["tamper_l1_state"] = {
        "bytes": b"{}",
        "target": "ciphertext",
        "file_name": "tampered_ciphertext.vault",
    }
    at.session_state["tamper_l2_state"] = {
        "bytes": b"{}",
        "mode": "ciphertext",
        "file_name": "tampered_layer2_ciphertext.vault",
    }
    at.button(key="btn_encrypt_and_sign").click().run()
    assert "encrypt_result" not in at.session_state
    at.button(key="btn_tamper_l1").click().run()
    assert "tamper_l1_state" not in at.session_state
    at.button(key="btn_tamper_l2").click().run()
    assert "tamper_l2_state" not in at.session_state


def test_quick_benchmark_uses_temp_dir_and_preserves_tv2_artifacts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hồi quy: Chế độ 'quick' chạy vào TemporaryDirectory (không ghi đè benchmark/), chỉ 'full' mới ghi BENCHMARK_DIR."""
    import benchmark.run_benchmark as bm_mod
    from streamlit.testing.v1 import AppTest

    recorded_dirs: list[Path] = []
    real_json = REPO_ROOT / "benchmark" / "benchmark_results.json"
    sample_payload = json.loads(real_json.read_text(encoding="utf-8"))

    def _fake_run_full_benchmark(
        sizes_mb: Any = (1, 10, 50),
        runs_per_case: int = 5,
        runs_per_case_190b: int = 200,
        out_dir: Path | None = None,
    ) -> dict[str, Any]:
        assert out_dir is not None
        recorded_dirs.append(Path(out_dir).resolve())
        return copy.deepcopy(sample_payload)

    monkeypatch.setattr(bm_mod, "run_full_benchmark", _fake_run_full_benchmark)

    app_path = REPO_ROOT / "ui" / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=30)
    at.run()

    # Mặc định preset là "quick"
    at.button(key="btn_run_live_benchmark").click().run()
    assert len(at.exception) == 0
    assert len(recorded_dirs) == 1
    assert recorded_dirs[0] != (REPO_ROOT / "benchmark").resolve()
    assert "live_benchmark_data" in at.session_state

    # Chuyển sang "full" -> ghi đúng vào BENCHMARK_DIR
    at.selectbox(key="tab4_bm_preset").select("full")
    at.button(key="btn_run_live_benchmark").click().run()
    assert len(at.exception) == 0
    assert len(recorded_dirs) == 2
    assert recorded_dirs[1] == (REPO_ROOT / "benchmark").resolve()

