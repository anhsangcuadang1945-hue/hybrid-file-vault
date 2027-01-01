"""Kiểm thử tương thích hai chiều Python ↔ Desktop JS (Node & Electron BoringSSL) cho Hybrid File Vault (Task 4)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.exceptions import (  # noqa: E402
    IntegrityError,
    InvalidPasswordError,
    InvalidSignatureError,
    WrongKeyError,
)
from core.vault import (  # noqa: E402
    encrypt_and_sign,
    generate_rsa_keypair,
    tamper_vault_bytes,
    verify_and_decrypt,
)
from scripts.avalanche_demo import compute_avalanche  # noqa: E402
from ui.helpers import (  # noqa: E402
    compute_public_key_fingerprint,
    load_benchmark_results,
    tamper_and_resign_layer2,
)

CLI_BRIDGE_PATH = REPO_ROOT / "desktop" / "scripts" / "cli-interop.js"
ELECTRON_PKG_DIR = REPO_ROOT / "desktop" / "node_modules" / "electron"


def _resolve_electron_command() -> list[str]:
    """Xác định lệnh thực thi Electron đa nền tảng (đọc path.txt -> dist/<rel_path>, fallback node cli.js)."""
    path_txt = ELECTRON_PKG_DIR / "path.txt"
    if path_txt.is_file():
        rel_path = path_txt.read_text(encoding="utf-8").strip()
        if rel_path:
            electron_bin = ELECTRON_PKG_DIR / "dist" / rel_path
            if electron_bin.is_file():
                return [str(electron_bin)]

    cli_js = ELECTRON_PKG_DIR / "cli.js"
    assert cli_js.is_file(), f"Thiếu binary hoặc cli.js của Electron tại: {ELECTRON_PKG_DIR}"
    return ["node", str(cli_js)]


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(encoded: str) -> bytes:
    return base64.b64decode(encoded.encode("ascii"), validate=True)


def run_desktop_cli(payload: dict[str, Any], *, use_electron: bool = False) -> dict[str, Any]:
    """Gọi desktop/scripts/cli-interop.js qua stdin/stdout JSON (trên Node hoặc Electron BoringSSL)."""
    assert CLI_BRIDGE_PATH.is_file(), f"Thiếu cầu nối CLI Desktop: {CLI_BRIDGE_PATH}"

    env = os.environ.copy()
    if use_electron:
        cmd = [*_resolve_electron_command(), str(CLI_BRIDGE_PATH)]
        env["ELECTRON_RUN_AS_NODE"] = "1"
    else:
        cmd = ["node", str(CLI_BRIDGE_PATH)]

    proc = subprocess.run(
        cmd,
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=60,
    )
    assert proc.returncode == 0, (
        f"CLI bridge thoát với mã lỗi {proc.returncode} (stderr={proc.stderr!r}, stdout={proc.stdout!r})"
    )
    assert proc.stdout.strip(), (
        f"CLI bridge không xuất JSON stdout (rc={proc.returncode}, stderr={proc.stderr!r})"
    )
    return json.loads(proc.stdout)


def test_resolve_electron_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Đảm bảo _resolve_electron_command phân giải đúng binary Electron gốc đa nền tảng và fallback cli.js."""
    cmd = _resolve_electron_command()
    if len(cmd) == 1:
        resolved = Path(cmd[0])
        assert resolved.is_file(), f"Binary Electron không tồn tại: {resolved}"
        assert ".bin" not in resolved.parts
        assert "dist" in resolved.parts
    else:
        assert len(cmd) == 2 and cmd[0] == "node"
        assert Path(cmd[1]).is_file() and Path(cmd[1]).name == "cli.js"

    # Kiểm thử đường dẫn Windows (dist/electron.exe) và nhánh fallback khi thiếu path.txt
    fake_pkg = tmp_path / "electron"
    (fake_pkg / "dist").mkdir(parents=True)
    win_exe = fake_pkg / "dist" / "electron.exe"
    win_exe.write_bytes(b"MZ")
    cli_js = fake_pkg / "cli.js"
    cli_js.write_text("// stub\n", encoding="utf-8")
    (fake_pkg / "path.txt").write_text("electron.exe\n", encoding="utf-8")

    monkeypatch.setattr(sys.modules[__name__], "ELECTRON_PKG_DIR", fake_pkg)
    assert _resolve_electron_command() == [str(win_exe)]

    (fake_pkg / "path.txt").unlink()
    assert _resolve_electron_command() == ["node", str(cli_js)]


@pytest.fixture(scope="module")
def python_keypairs() -> dict[str, dict[str, Any]]:
    alice_pw = "Alice#PyPass2026!"
    bob_pw = "Bob#PyPass2026!"
    charlie_pw = "Charlie#PyPass2026!"
    alice3072_pw = "Alice3072#PyPass2026!"
    bob3072_pw = "Bob3072#PyPass2026!"

    alice_priv, alice_pub = generate_rsa_keypair(alice_pw, key_size=2048)
    bob_priv, bob_pub = generate_rsa_keypair(bob_pw, key_size=2048)
    charlie_priv, charlie_pub = generate_rsa_keypair(charlie_pw, key_size=2048)
    alice3072_priv, alice3072_pub = generate_rsa_keypair(alice3072_pw, key_size=3072)
    bob3072_priv, bob3072_pub = generate_rsa_keypair(bob3072_pw, key_size=3072)

    return {
        "alice": {"priv": alice_priv, "pub": alice_pub, "pw": alice_pw},
        "bob": {"priv": bob_priv, "pub": bob_pub, "pw": bob_pw},
        "charlie": {"priv": charlie_priv, "pub": charlie_pub, "pw": charlie_pw},
        "alice3072": {"priv": alice3072_priv, "pub": alice3072_pub, "pw": alice3072_pw},
        "bob3072": {"priv": bob3072_priv, "pub": bob3072_pub, "pw": bob3072_pw},
    }


@pytest.mark.parametrize("key_bits", [2048, 3072])
def test_python_to_desktop_js_binary_and_vietnamese_filename(
    python_keypairs: dict[str, dict[str, Any]],
    key_bits: int,
) -> None:
    """Python -> Desktop JS: khóa RSA 2048/3072, tệp nhị phân + tên tệp tiếng Việt + đối chiếu fingerprint."""
    sender = python_keypairs["alice" if key_bits == 2048 else "alice3072"]
    recipient = python_keypairs["bob" if key_bits == 2048 else "bob3072"]

    plaintext = b"%PDF-1.7\x00\xff\xfe\x89PNG\r\n" + os.urandom(4096)
    filename = "Hợp đồng mật 2026 — Đợt 1.pdf"

    vault_bytes, summary = encrypt_and_sign(
        file_bytes=plaintext,
        filename=filename,
        recipient_pub_pem=recipient["pub"],
        sender_priv_pem=sender["priv"],
        sender_password=sender["pw"],
    )

    resp = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(vault_bytes),
            "recipient_priv_pem_b64": _b64e(recipient["priv"]),
            "recipient_password": recipient["pw"],
            "sender_pub_pem_b64": _b64e(sender["pub"]),
        }
    )
    assert resp["ok"] is True, resp
    res = resp["result"]
    assert _b64d(res["plaintext_bytes_b64"]) == plaintext
    assert res["filename"] == filename
    assert res["signature_valid"] is True
    assert res["integrity_valid"] is True
    assert res["sha256_plaintext"] == summary["sha256_plaintext"]
    assert res["sha256_plaintext"] == hashlib.sha256(plaintext).hexdigest()

    # Fingerprint parity (including CRLF vs LF invariance)
    py_fp = compute_public_key_fingerprint(sender["pub"])
    crlf_pub = sender["pub"].replace(b"\n", b"\r\n")
    js_fp_resp = run_desktop_cli(
        {
            "cmd": "fingerprint",
            "public_pem_b64": _b64e(crlf_pub),
        }
    )
    assert js_fp_resp["ok"] is True, js_fp_resp
    assert js_fp_resp["result"] == py_fp
    assert js_fp_resp["result"]["key_size"] == key_bits


def test_python_to_desktop_js_empty_file_zero_bytes(
    python_keypairs: dict[str, dict[str, Any]],
) -> None:
    """Python -> Desktop JS: tệp rỗng 0 byte giải mã chính xác 100%."""
    sender = python_keypairs["alice"]
    recipient = python_keypairs["bob"]

    vault_bytes, summary = encrypt_and_sign(
        file_bytes=b"",
        filename="tệp_rỗng_0_byte.txt",
        recipient_pub_pem=recipient["pub"],
        sender_priv_pem=sender["priv"],
        sender_password=sender["pw"],
    )

    resp = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(vault_bytes),
            "recipient_priv_pem_b64": _b64e(recipient["priv"]),
            "recipient_password": recipient["pw"],
            "sender_pub_pem_b64": _b64e(sender["pub"]),
        }
    )
    assert resp["ok"] is True, resp
    res = resp["result"]
    assert _b64d(res["plaintext_bytes_b64"]) == b""
    assert res["filename"] == "tệp_rỗng_0_byte.txt"
    assert res["sha256_plaintext"] == summary["sha256_plaintext"]
    assert res["sha256_plaintext"] == hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize("key_bits", [2048, 3072])
def test_desktop_js_to_python_keygen_encrypt_and_empty_file(key_bits: int) -> None:
    """Desktop JS -> Python: Desktop sinh khóa + mã hóa tệp tiếng Việt & tệp 0 byte -> Python giải mã 100%."""
    sender_pw = "JsSender#2026!"
    recipient_pw = "JsRecipient#2026!"

    s_resp = run_desktop_cli({"cmd": "keygen", "password": sender_pw, "keySize": key_bits})
    r_resp = run_desktop_cli({"cmd": "keygen", "password": recipient_pw, "keySize": key_bits})
    assert s_resp["ok"] is True and r_resp["ok"] is True

    sender_priv = _b64d(s_resp["result"]["private_pem_b64"])
    sender_pub = _b64d(s_resp["result"]["public_pem_b64"])
    recipient_priv = _b64d(r_resp["result"]["private_pem_b64"])
    recipient_pub = _b64d(r_resp["result"]["public_pem_b64"])

    # Fingerprint matches ui.helpers.compute_public_key_fingerprint 100%
    assert compute_public_key_fingerprint(sender_pub) == s_resp["result"]["fingerprint"]
    assert compute_public_key_fingerprint(recipient_pub) == r_resp["result"]["fingerprint"]

    # Binary payload with Vietnamese filename
    plaintext = b"PK\x03\x04\x14\x00\x00\x00" + os.urandom(3072)
    filename = "Báo cáo tài chính_Q4.xlsx"

    enc_resp = run_desktop_cli(
        {
            "cmd": "encrypt",
            "file_bytes_b64": _b64e(plaintext),
            "filename": filename,
            "recipient_pub_pem_b64": _b64e(recipient_pub),
            "sender_priv_pem_b64": _b64e(sender_priv),
            "sender_password": sender_pw,
        }
    )
    assert enc_resp["ok"] is True, enc_resp
    vault_bytes = _b64d(enc_resp["result"]["vault_bytes_b64"])
    js_summary = enc_resp["result"]["summary"]

    py_out = verify_and_decrypt(
        vault_bytes=vault_bytes,
        recipient_priv_pem=recipient_priv,
        recipient_password=recipient_pw,
        sender_pub_pem=sender_pub,
    )
    assert py_out["plaintext_bytes"] == plaintext
    assert py_out["filename"] == filename
    assert py_out["signature_valid"] is True
    assert py_out["integrity_valid"] is True
    assert py_out["sha256_plaintext"] == js_summary["sha256_plaintext"]
    assert py_out["sha256_plaintext"] == hashlib.sha256(plaintext).hexdigest()

    # Empty 0-byte file from Desktop JS -> Python
    empty_enc = run_desktop_cli(
        {
            "cmd": "encrypt",
            "file_bytes_b64": _b64e(b""),
            "filename": "rong_js.bin",
            "recipient_pub_pem_b64": _b64e(recipient_pub),
            "sender_priv_pem_b64": _b64e(sender_priv),
            "sender_password": sender_pw,
        }
    )
    assert empty_enc["ok"] is True, empty_enc
    py_empty = verify_and_decrypt(
        vault_bytes=_b64d(empty_enc["result"]["vault_bytes_b64"]),
        recipient_priv_pem=recipient_priv,
        recipient_password=recipient_pw,
        sender_pub_pem=sender_pub,
    )
    assert py_empty["plaintext_bytes"] == b""
    assert py_empty["filename"] == "rong_js.bin"
    assert py_empty["sha256_plaintext"] == hashlib.sha256(b"").hexdigest()


def test_cross_engine_tamper_defense_layer1_and_layer2(
    python_keypairs: dict[str, dict[str, Any]],
) -> None:
    """Phòng thủ 2 lớp (L1 RSA-PSS & L2 AES-GCM+AAD) và lỗi khóa/mật khẩu khớp 100% hai chiều."""
    alice = python_keypairs["alice"]
    bob = python_keypairs["bob"]
    charlie = python_keypairs["charlie"]

    plaintext = b"Du lieu mat kiem thu phong thu 2 lop Python <-> Desktop JS"
    filename = "Hợp đồng mật 2026 — Đợt 1.pdf"

    py_vault, _ = encrypt_and_sign(
        file_bytes=plaintext,
        filename=filename,
        recipient_pub_pem=bob["pub"],
        sender_priv_pem=alice["priv"],
        sender_password=alice["pw"],
    )

    # --- Python tamper -> Desktop JS decrypt ---
    for target in ("ciphertext", "signature"):
        tampered_l1 = tamper_vault_bytes(py_vault, target=target)
        resp = run_desktop_cli(
            {
                "cmd": "decrypt",
                "vault_bytes_b64": _b64e(tampered_l1),
                "recipient_priv_pem_b64": _b64e(bob["priv"]),
                "recipient_password": bob["pw"],
                "sender_pub_pem_b64": _b64e(alice["pub"]),
            }
        )
        assert resp["ok"] is False
        assert resp["errorCode"] == "InvalidSignatureError"

    for mode in ("ciphertext", "aad"):
        tampered_l2 = tamper_and_resign_layer2(
            py_vault,
            sender_priv_pem=alice["priv"],
            sender_password=alice["pw"],
            mode=mode,
            new_filename="tai_lieu_gia_mao_aad.pdf",
        )
        resp = run_desktop_cli(
            {
                "cmd": "decrypt",
                "vault_bytes_b64": _b64e(tampered_l2),
                "recipient_priv_pem_b64": _b64e(bob["priv"]),
                "recipient_password": bob["pw"],
                "sender_pub_pem_b64": _b64e(alice["pub"]),
            }
        )
        assert resp["ok"] is False
        assert resp["errorCode"] == "IntegrityError"

    # Wrong recipient password & wrong recipient key in Desktop JS on Python vault
    wrong_pw_resp = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(py_vault),
            "recipient_priv_pem_b64": _b64e(bob["priv"]),
            "recipient_password": "SaiMatKhau#999!",
            "sender_pub_pem_b64": _b64e(alice["pub"]),
        }
    )
    assert wrong_pw_resp["ok"] is False
    assert wrong_pw_resp["errorCode"] == "InvalidPasswordError"

    wrong_key_resp = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(py_vault),
            "recipient_priv_pem_b64": _b64e(charlie["priv"]),
            "recipient_password": charlie["pw"],
            "sender_pub_pem_b64": _b64e(alice["pub"]),
        }
    )
    assert wrong_key_resp["ok"] is False
    assert wrong_key_resp["errorCode"] == "WrongKeyError"

    # --- Desktop JS tamper -> Python verify_and_decrypt ---
    js_enc = run_desktop_cli(
        {
            "cmd": "encrypt",
            "file_bytes_b64": _b64e(plaintext),
            "filename": "Báo cáo tài chính_Q4.xlsx",
            "recipient_pub_pem_b64": _b64e(bob["pub"]),
            "sender_priv_pem_b64": _b64e(alice["priv"]),
            "sender_password": alice["pw"],
        }
    )
    assert js_enc["ok"] is True
    js_vault_b64 = js_enc["result"]["vault_bytes_b64"]

    for target in ("ciphertext", "signature"):
        t1_resp = run_desktop_cli(
            {"cmd": "tamper_l1", "vault_bytes_b64": js_vault_b64, "target": target}
        )
        assert t1_resp["ok"] is True
        with pytest.raises(InvalidSignatureError):
            verify_and_decrypt(
                vault_bytes=_b64d(t1_resp["result"]["vault_bytes_b64"]),
                recipient_priv_pem=bob["priv"],
                recipient_password=bob["pw"],
                sender_pub_pem=alice["pub"],
            )

    for mode in ("ciphertext", "aad"):
        t2_resp = run_desktop_cli(
            {
                "cmd": "tamper_l2",
                "vault_bytes_b64": js_vault_b64,
                "sender_priv_pem_b64": _b64e(alice["priv"]),
                "sender_password": alice["pw"],
                "mode": mode,
                "new_filename": "gia_mao_tu_desktop.xlsx",
            }
        )
        assert t2_resp["ok"] is True
        with pytest.raises(IntegrityError):
            verify_and_decrypt(
                vault_bytes=_b64d(t2_resp["result"]["vault_bytes_b64"]),
                recipient_priv_pem=bob["priv"],
                recipient_password=bob["pw"],
                sender_pub_pem=alice["pub"],
            )

    # Wrong password & wrong key in Python on Desktop JS vault
    with pytest.raises(InvalidPasswordError):
        verify_and_decrypt(
            vault_bytes=_b64d(js_vault_b64),
            recipient_priv_pem=bob["priv"],
            recipient_password="SaiMatKhau#Py!",
            sender_pub_pem=alice["pub"],
        )

    with pytest.raises(WrongKeyError):
        verify_and_decrypt(
            vault_bytes=_b64d(js_vault_b64),
            recipient_priv_pem=charlie["priv"],
            recipient_password=charlie["pw"],
            sender_pub_pem=alice["pub"],
        )

    # Malformed .vault & unsupported command error reporting on CLI bridge
    malformed_resp = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(b'{"version":"1.0","version":"1.0"}'),
            "recipient_priv_pem_b64": _b64e(bob["priv"]),
            "recipient_password": bob["pw"],
            "sender_pub_pem_b64": _b64e(alice["pub"]),
        }
    )
    assert malformed_resp["ok"] is False
    assert malformed_resp["errorCode"] == "MalformedVaultError"

    bad_cmd_resp = run_desktop_cli({"cmd": "unknown_cmd"})
    assert bad_cmd_resp["ok"] is False
    assert bad_cmd_resp["errorCode"] == "RangeError"


def test_electron_boringssl_bidirectional_interop_and_benchmark_schema(
    python_keypairs: dict[str, dict[str, Any]],
    tmp_path: Path,
) -> None:
    """Chứng minh tương thích hai chiều trực tiếp giữa Python (OpenSSL) và Electron (BoringSSL) + benchmark TV2."""
    alice = python_keypairs["alice"]
    bob = python_keypairs["bob"]

    # 1. Python -> Electron BoringSSL decrypt + L1/L2 defense
    payload_bytes = b"\x00Electron-BoringSSL-Interop\xff" + os.urandom(1024)
    filename = "Hợp đồng mật 2026 — Đợt 1.pdf"
    py_vault, py_summary = encrypt_and_sign(
        file_bytes=payload_bytes,
        filename=filename,
        recipient_pub_pem=bob["pub"],
        sender_priv_pem=alice["priv"],
        sender_password=alice["pw"],
    )

    el_dec = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(py_vault),
            "recipient_priv_pem_b64": _b64e(bob["priv"]),
            "recipient_password": bob["pw"],
            "sender_pub_pem_b64": _b64e(alice["pub"]),
        },
        use_electron=True,
    )
    assert el_dec["ok"] is True, el_dec
    assert _b64d(el_dec["result"]["plaintext_bytes_b64"]) == payload_bytes
    assert el_dec["result"]["filename"] == filename
    assert el_dec["result"]["sha256_plaintext"] == py_summary["sha256_plaintext"]

    # Layer-1 & Layer-2 tamper verification under Electron BoringSSL
    el_l1 = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(tamper_vault_bytes(py_vault, target="ciphertext")),
            "recipient_priv_pem_b64": _b64e(bob["priv"]),
            "recipient_password": bob["pw"],
            "sender_pub_pem_b64": _b64e(alice["pub"]),
        },
        use_electron=True,
    )
    assert el_l1["ok"] is False and el_l1["errorCode"] == "InvalidSignatureError"

    el_l2 = run_desktop_cli(
        {
            "cmd": "decrypt",
            "vault_bytes_b64": _b64e(
                tamper_and_resign_layer2(py_vault, alice["priv"], alice["pw"], mode="aad")
            ),
            "recipient_priv_pem_b64": _b64e(bob["priv"]),
            "recipient_password": bob["pw"],
            "sender_pub_pem_b64": _b64e(alice["pub"]),
        },
        use_electron=True,
    )
    assert el_l2["ok"] is False and el_l2["errorCode"] == "IntegrityError"

    # 2. Electron BoringSSL keygen + encrypt -> Python verify_and_decrypt
    el_pw = "Electron#BoringSSL2026!"
    el_keygen = run_desktop_cli({"cmd": "keygen", "password": el_pw, "keySize": 2048}, use_electron=True)
    assert el_keygen["ok"] is True, el_keygen
    el_priv = _b64d(el_keygen["result"]["private_pem_b64"])
    el_pub = _b64d(el_keygen["result"]["public_pem_b64"])
    assert compute_public_key_fingerprint(el_pub) == el_keygen["result"]["fingerprint"]

    el_enc = run_desktop_cli(
        {
            "cmd": "encrypt",
            "file_bytes_b64": _b64e(payload_bytes),
            "filename": "Báo cáo tài chính_Q4.xlsx",
            "recipient_pub_pem_b64": _b64e(bob["pub"]),
            "sender_priv_pem_b64": _b64e(el_priv),
            "sender_password": el_pw,
        },
        use_electron=True,
    )
    assert el_enc["ok"] is True, el_enc

    py_dec = verify_and_decrypt(
        vault_bytes=_b64d(el_enc["result"]["vault_bytes_b64"]),
        recipient_priv_pem=bob["priv"],
        recipient_password=bob["pw"],
        sender_pub_pem=el_pub,
    )
    assert py_dec["plaintext_bytes"] == payload_bytes
    assert py_dec["filename"] == "Báo cáo tài chính_Q4.xlsx"
    assert py_dec["sha256_plaintext"] == hashlib.sha256(payload_bytes).hexdigest()

    # 3. Avalanche parity & Live Benchmark JSON under Electron BoringSSL accepted by ui.helpers.load_benchmark_results
    el_av = run_desktop_cli({"cmd": "avalanche"}, use_electron=True)
    assert el_av["ok"] is True, el_av
    assert el_av["result"] == compute_avalanche()

    bm_file = tmp_path / "electron_benchmark_results.json"
    el_bm = run_desktop_cli(
        {
            "cmd": "benchmark",
            "sizes_mb": [1],
            "runs_per_case": 1,
            "runs_per_case_190b": 10,
            "save_path": str(bm_file),
        },
        use_electron=True,
    )
    assert el_bm["ok"] is True, el_bm
    assert bm_file.is_file()
    assert "Electron" in el_bm["result"]["environment"]["python"]

    loaded_data, err_msg = load_benchmark_results(bm_file)
    assert err_msg is None
    assert loaded_data == el_bm["result"]
