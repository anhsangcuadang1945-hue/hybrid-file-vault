"""Giao diện ứng dụng Streamlit 4 Tab cho Hybrid File Vault (TV5).

Chạy hoàn toàn ngoại tuyến (100% offline local) từ bất kỳ thư mục làm việc nào:
    streamlit run ui/app.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import matplotlib

matplotlib.use("Agg")
from matplotlib.colors import ListedColormap
import matplotlib.pyplot as plt
import streamlit as st

from benchmark.run_benchmark import ALGORITHMS, run_full_benchmark
from core.exceptions import (
    IntegrityError,
    InvalidPasswordError,
    InvalidSignatureError,
    MalformedVaultError,
    VaultError,
    WrongKeyError,
)
from core.vault import (
    encrypt_and_sign,
    generate_rsa_keypair,
    tamper_vault_bytes,
    verify_and_decrypt,
)
from scripts.avalanche_demo import DEFAULT_TEXT_A, DEFAULT_TEXT_B, compute_avalanche
from ui.helpers import (
    compute_public_key_fingerprint,
    evaluate_password_strength,
    format_vault_error_vi,
    load_benchmark_results,
    sanitize_owner_slug,
    tamper_and_resign_layer2,
)

MAX_FILE_BYTES = 512 * 1024 * 1024  # Giới hạn 512 MB xử lý an toàn trong RAM phiên bản 1.0
BENCHMARK_DIR = BASE_DIR / "benchmark"
BENCHMARK_JSON_PATH = BENCHMARK_DIR / "benchmark_results.json"
CHART_SYMMETRIC_PATH = BENCHMARK_DIR / "chart_symmetric_speed.png"
CHART_HYBRID_PATH = BENCHMARK_DIR / "chart_aes_vs_rsa.png"


def _render_vault_error(exc: Exception) -> None:
    """Hiển thị thông báo lỗi tiếng Việt kèm đúng tên lớp ngoại lệ, tuyệt đối không lộ traceback."""
    code, msg_vi = format_vault_error_vi(exc)
    st.error(f"**[{code}]** {msg_vi}")


def _render_pubkey_fingerprint_badge(pem_bytes: bytes, role_label: str) -> None:
    """Hiển thị trực tiếp dấu vân tay SHA-256 của khóa công khai vừa tải lên để chống MITM."""
    try:
        fp = compute_public_key_fingerprint(pem_bytes)
        st.caption(
            f"🔎 Dấu vân tay **khóa công khai {role_label}** (`RSA-{fp['key_size']}` bit — đối chiếu qua kênh độc lập):"
        )
        st.code(fp["colon_hex"], language="text")
    except WrongKeyError as exc:
        _render_vault_error(exc)


def _build_avalanche_heatmap(bit_xor_matrix: list[int], diff_bits: int, percent_vi: str) -> plt.Figure:
    """Vẽ ma trận nhiệt 16×16 (256 bit) biểu diễn các vị trí bit SHA-256 bị đảo."""
    grid_16x16 = [bit_xor_matrix[row * 16 : (row + 1) * 16] for row in range(16)]
    cmap = ListedColormap(["#e2e8f0", "#dc2626"])

    fig, ax = plt.subplots(figsize=(7.5, 5.2))
    ax.imshow(grid_16x16, cmap=cmap, vmin=0, vmax=1, aspect="equal")

    for r in range(16):
        for c in range(16):
            val = grid_16x16[r][c]
            ax.text(
                c,
                r,
                str(val),
                ha="center",
                va="center",
                fontsize=7.5,
                fontweight="bold" if val == 1 else "normal",
                color="#ffffff" if val == 1 else "#334155",
            )

    ax.set_xticks(list(range(16)))
    ax.set_xticklabels([f"b{idx}" for idx in range(16)], fontsize=8)
    ax.set_yticks(list(range(16)))
    ax.set_yticklabels([f"Bit {r * 16:03d}..{r * 16 + 15:03d}" for r in range(16)], fontsize=8)
    ax.set_title(
        f"Ma trận XOR 256 bit SHA-256 — Đảo {diff_bits}/256 bit ({percent_vi}) | Đỏ (1) = Đảo bit, Xám (0) = Giữ nguyên",
        fontsize=9.5,
    )
    fig.tight_layout()
    return fig


def _build_symmetric_chart(rows: list[dict[str, Any]]) -> plt.Figure:
    """Vẽ biểu đồ tốc độ mã hóa & giải mã của 4 thuật toán đối xứng theo kích thước tệp."""
    fig, (ax_enc, ax_dec) = plt.subplots(1, 2, figsize=(11.5, 4.4))
    sizes = sorted({int(r["size_mb"]) for r in rows})

    for algo in ALGORITHMS:
        algo_rows = sorted(
            (r for r in rows if r["algorithm"] == algo),
            key=lambda item: int(item["size_mb"]),
        )
        if not algo_rows:
            continue
        xs = [int(r["size_mb"]) for r in algo_rows]
        ax_enc.plot(xs, [float(r["encrypt_ms"]) for r in algo_rows], marker="o", linewidth=2.0, label=algo)
        ax_dec.plot(xs, [float(r["decrypt_ms"]) for r in algo_rows], marker="s", linewidth=2.0, label=algo)

    for ax, title_vi in ((ax_enc, "Thời gian mã hóa (ms)"), (ax_dec, "Thời gian giải mã (ms)")):
        ax.set_title(title_vi, fontsize=10.5)
        ax.set_xlabel("Kích thước dữ liệu (MB)")
        ax.set_ylabel("Thời gian trung bình (ms)")
        if sizes:
            ax.set_xticks(sizes)
        ax.grid(True, linestyle="--", alpha=0.4)
        ax.legend(fontsize=8.5)

    fig.suptitle("So sánh tốc độ Mã hóa & Giải mã đối xứng (DES-CBC, 3-DES-CBC, AES-128-GCM, AES-256-GCM)", fontsize=11.5)
    fig.tight_layout()
    return fig


def _build_hybrid_log_chart(rows: list[dict[str, Any]]) -> plt.Figure:
    """Vẽ biểu đồ cột đôi thang đo logarit kèm nhãn số ms cho dữ liệu 190 byte (AES-256-GCM vs RSA-2048-OAEP)."""
    labels = [str(r["algorithm"]) for r in rows]
    raw_enc = [float(r["encrypt_ms"]) for r in rows]
    raw_dec = [float(r["decrypt_ms"]) for r in rows]
    enc_vals = [max(v, 1e-6) for v in raw_enc]
    dec_vals = [max(v, 1e-6) for v in raw_dec]
    x_pos = list(range(len(labels)))
    width = 0.34

    fig, ax = plt.subplots(figsize=(7.8, 4.4))
    bars_enc = ax.bar([i - width / 2 for i in x_pos], enc_vals, width, label="Mã hóa", color="#2563eb")
    bars_dec = ax.bar([i + width / 2 for i in x_pos], dec_vals, width, label="Giải mã", color="#ea580c")

    ax.set_yscale("log")
    all_vals = enc_vals + dec_vals
    ax.set_ylim(min(all_vals) * 0.35, max(all_vals) * 6.0)

    for bars, raw_values in ((bars_enc, raw_enc), (bars_dec, raw_dec)):
        for bar, val in zip(bars, raw_values):
            ax.annotate(
                f"{val:.4f} ms",
                xy=(bar.get_x() + bar.get_width() / 2, bar.get_height()),
                xytext=(0, 5),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )

    ax.set_xticks(x_pos)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Thời gian trung bình (ms — thang log10)")
    ax.set_title("So sánh AES-256-GCM và RSA-2048-OAEP trên khối dữ liệu 190 byte", fontsize=10.5)
    ax.grid(axis="y", which="both", linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()
    return fig


def _render_tab1_key_manager() -> None:
    st.subheader("1. Sinh cặp khóa RSA & Bảo vệ khóa riêng PKCS#8")
    st.markdown(
        "Mỗi chủ thể (ví dụ `alice`, `bob`, `eve`) sở hữu một cặp khóa **RSA**: "
        "**khóa riêng** được mã hóa bảo vệ bằng mật khẩu theo chuẩn `PKCS#8` (`PBES2-PBKDF2-HMAC-SHA256` + `AES-256-CBC`), "
        "còn **khóa công khai** (`SPKI PEM`) dùng để chia sẻ cho đối tác."
    )

    col_left, col_right = st.columns([3, 2])
    with col_left:
        owner_name = st.text_input(
            "Tên định danh người dùng (dùng đặt tên tệp .pem)",
            value="alice",
            placeholder="Ví dụ: alice, bob, eve...",
            key="tab1_owner_name",
        )
        key_size = st.selectbox(
            "Độ dài mô-đun khóa RSA (bit)",
            options=[2048, 3072, 4096],
            index=0,
            help="Chuẩn khóa cứng mặc định là RSA-2048 bit (hỗ trợ mở rộng 3072 và 4096 bit).",
            key="tab1_key_size",
        )
        key_password = st.text_input(
            "Mật khẩu bảo vệ khóa riêng",
            type="password",
            placeholder="Nhập mật khẩu khác rỗng (khuyến nghị ≥ 10 ký tự đủ 4 nhóm)...",
            key="tab1_password",
        )

    with col_right:
        pw_eval = evaluate_password_strength(key_password)
        st.markdown("**Đánh giá mật khẩu (Giáo trình PTIT §3.3.1.3)**")
        st.progress(pw_eval["score"] / 100.0)
        st.caption(
            f"Mức độ: **{pw_eval['level_vi']}** | Độ dài: `{pw_eval['length']}` ký tự | "
            f"Nhóm ký tự: `{pw_eval['groups']}/4`"
        )
        if pw_eval["hints_vi"]:
            for hint in pw_eval["hints_vi"]:
                st.caption(f"• {hint}")
        else:
            st.caption("✅ Đạt đầy đủ khuyến nghị mật khẩu mạnh cho khóa riêng.")

    if st.button("🔑 Tạo cặp khóa RSA", type="primary", key="btn_generate_keypair"):
        st.session_state.pop("generated_keypair", None)
        if not owner_name or not owner_name.strip():
            st.warning("Vui lòng nhập tên định danh người dùng trước khi tạo khóa.")
        elif not key_password or not key_password.strip():
            _render_vault_error(InvalidPasswordError("Mật khẩu bảo vệ khóa riêng không được để trống."))
        else:
            try:
                priv_pem, pub_pem = generate_rsa_keypair(password=key_password, key_size=int(key_size))
                fp = compute_public_key_fingerprint(pub_pem)
                slug = sanitize_owner_slug(owner_name)
                st.session_state["generated_keypair"] = {
                    "slug": slug,
                    "owner_display": owner_name.strip(),
                    "key_size": int(key_size),
                    "private_pem": priv_pem,
                    "public_pem": pub_pem,
                    "fingerprint": fp,
                }
            except (InvalidPasswordError, WrongKeyError, VaultError, ValueError, TypeError) as exc:
                _render_vault_error(exc)
            except Exception as exc:  # pragma: no cover - lưới an toàn chống lộ traceback
                _render_vault_error(exc)

    saved_kp = st.session_state.get("generated_keypair")
    if isinstance(saved_kp, dict):
        fp_info = saved_kp["fingerprint"]
        slug = saved_kp["slug"]
        st.success(
            f"Đã tạo thành công cặp khóa `RSA-{saved_kp['key_size']}` cho **{saved_kp['owner_display']}** "
            f"(tệp `{slug}_private.pem` & `{slug}_public.pem`)."
        )
        st.markdown("**Dấu vân tay khóa công khai SHA-256 (`Public Key Fingerprint` — SPKI DER):**")
        st.code(fp_info["colon_hex"], language="text")
        st.caption(f"Mã SHA-256 (64 ký tự hex): `{fp_info['sha256_hex']}`")

        dl_col1, dl_col2 = st.columns(2)
        with dl_col1:
            st.download_button(
                label=f"⬇️ Tải khóa riêng ({slug}_private.pem)",
                data=saved_kp["private_pem"],
                file_name=f"{slug}_private.pem",
                mime="application/x-pem-file",
                width="stretch",
                key="dl_private_pem",
            )
        with dl_col2:
            st.download_button(
                label=f"⬇️ Tải khóa công khai ({slug}_public.pem)",
                data=saved_kp["public_pem"],
                file_name=f"{slug}_public.pem",
                mime="application/x-pem-file",
                width="stretch",
                key="dl_public_pem",
            )

    st.divider()
    with st.expander("🔍 Công cụ kiểm tra nhanh Dấu vân tay (Fingerprint) tệp khóa công khai .pem"):
        inspected_pub = st.file_uploader(
            "Tải lên tệp khóa công khai (.pem) cần xác minh trước khi trao đổi ngoại tuyến",
            type=["pem"],
            key="tab1_inspect_pub_uploader",
        )
        if inspected_pub is not None:
            try:
                fp_check = compute_public_key_fingerprint(inspected_pub.getvalue())
                st.info(
                    f"Tệp `{inspected_pub.name}` là **khóa công khai RSA hợp lệ** (`{fp_check['key_size']}` bit)."
                )
                st.code(fp_check["colon_hex"], language="text")
                st.caption(f"SHA-256 (hex): `{fp_check['sha256_hex']}`")
            except (WrongKeyError, VaultError, ValueError, TypeError) as exc:
                _render_vault_error(exc)


def _render_tab2_encrypt_and_sign() -> None:
    st.subheader("2. Mã hóa lai & Ký số gói dữ liệu (Encrypt-then-Sign)")
    st.markdown(
        "Hệ thống sinh ngẫu nhiên **khóa phiên** `AES-256` (32 byte) và `nonce` (12 byte) cho mỗi lần mã hóa, "
        "ràng buộc tên **tệp** gốc vào `AAD`, bọc **khóa phiên** bằng **khóa công khai** người nhận (`RSA-OAEP-SHA256`) "
        "và ký số toàn bộ 6 trường bằng **khóa riêng** người gửi (`RSA-PSS-SHA256`)."
    )

    plain_file = st.file_uploader(
        "1. Chọn tệp bản rõ cần bảo vệ (hỗ trợ mọi định dạng, tên tệp tiếng Việt và tệp rỗng 0 byte)",
        key="tab2_plain_file",
    )

    col_rec, col_snd = st.columns(2)
    with col_rec:
        recipient_pub_file = st.file_uploader(
            "2. Tải lên khóa công khai của người nhận (.pem)",
            type=["pem"],
            key="tab2_recipient_pub",
        )
        if recipient_pub_file is not None:
            _render_pubkey_fingerprint_badge(recipient_pub_file.getvalue(), "người nhận")

    with col_snd:
        sender_priv_file = st.file_uploader(
            "3. Tải lên khóa riêng của người gửi (.pem)",
            type=["pem"],
            key="tab2_sender_priv",
        )
        sender_password = st.text_input(
            "4. Mật khẩu mở khóa riêng người gửi",
            type="password",
            key="tab2_sender_password",
        )

    if st.button("🔒 Mã hóa & Ký số tệp", type="primary", key="btn_encrypt_and_sign"):
        st.session_state.pop("encrypt_result", None)
        if plain_file is None:
            st.warning("Vui lòng chọn tệp bản rõ cần mã hóa.")
        elif recipient_pub_file is None:
            st.warning("Vui lòng tải lên tệp khóa công khai (.pem) của người nhận.")
        elif sender_priv_file is None:
            st.warning("Vui lòng tải lên tệp khóa riêng (.pem) của người gửi.")
        elif not sender_password or not sender_password.strip():
            _render_vault_error(InvalidPasswordError("Mật khẩu mở khóa riêng người gửi không được để trống."))
        elif getattr(plain_file, "size", 0) > MAX_FILE_BYTES:
            st.error(
                "Tệp đầu vào vượt quá giới hạn 512 MB xử lý trực tiếp trong bộ nhớ RAM của phiên bản 1.0."
            )
        else:
            raw_bytes = plain_file.getvalue()
            if len(raw_bytes) > MAX_FILE_BYTES:
                st.error(
                    "Tệp đầu vào vượt quá giới hạn 512 MB xử lý trực tiếp trong bộ nhớ RAM của phiên bản 1.0."
                )
            else:
                try:
                    vault_bytes, summary = encrypt_and_sign(
                        file_bytes=raw_bytes,
                        filename=plain_file.name,
                        recipient_pub_pem=recipient_pub_file.getvalue(),
                        sender_priv_pem=sender_priv_file.getvalue(),
                        sender_password=sender_password,
                    )
                    st.session_state["encrypt_result"] = {
                        "vault_bytes": vault_bytes,
                        "summary": summary,
                    }
                    st.session_state["last_encrypted_sha256"] = summary["sha256_plaintext"]
                except (InvalidPasswordError, WrongKeyError, VaultError, ValueError, TypeError) as exc:
                    _render_vault_error(exc)
                except Exception as exc:  # pragma: no cover
                    _render_vault_error(exc)

    enc_state = st.session_state.get("encrypt_result")
    if isinstance(enc_state, dict):
        summary = enc_state["summary"]
        vault_filename = f"{summary['original_filename']}.vault"

        st.success(f"Đã đóng gói & ký số thành công: **{vault_filename}**")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Tên tệp chuẩn hóa (AAD)", summary["original_filename"])
        m2.metric("Kích thước bản rõ", f"{summary['plaintext_size']:,} byte")
        m3.metric("Kích thước gói .vault", f"{summary['vault_size']:,} byte")
        m4.metric("Thời gian xử lý", f"{summary['elapsed_ms']:.3f} ms")

        st.markdown("**Mã băm `SHA-256` của bản rõ** *(tính cục bộ để đối chiếu `TC-01`, không lưu vào tệp `.vault` nhằm bảo toàn tính bất định IND-CPA)*:")
        st.code(summary["sha256_plaintext"], language="text")

        st.download_button(
            label=f"⬇️ Tải gói mã hóa ({vault_filename})",
            data=enc_state["vault_bytes"],
            file_name=vault_filename,
            mime="application/json",
            type="primary",
            width="stretch",
            key="dl_encrypted_vault",
        )


def _render_tab3_decrypt_and_verify() -> None:
    st.subheader("3. Xác thực chữ ký số 2 lớp & Giải mã khôi phục tệp")
    st.markdown(
        "Trình tự phòng thủ 5 bước: kiểm tra cấu trúc `.vault` 7 trường → **xác thực chữ ký số `RSA-PSS` (Lớp 1) "
        "trước khi chạm vào khóa riêng người nhận** → giải bọc **khóa phiên** `RSA-OAEP` → "
        "**xác thực thẻ `AES-256-GCM` & `AAD` (Lớp 2)**."
    )

    vault_file = st.file_uploader(
        "1. Tải lên gói dữ liệu cần giải mã (.vault)",
        type=["vault", "json"],
        key="tab3_vault_file",
    )

    col_snd, col_rec = st.columns(2)
    with col_snd:
        sender_pub_file = st.file_uploader(
            "2. Tải lên khóa công khai của người gửi (.pem)",
            type=["pem"],
            key="tab3_sender_pub",
        )
        if sender_pub_file is not None:
            _render_pubkey_fingerprint_badge(sender_pub_file.getvalue(), "người gửi")

    with col_rec:
        recipient_priv_file = st.file_uploader(
            "3. Tải lên khóa riêng của người nhận (.pem)",
            type=["pem"],
            key="tab3_recipient_priv",
        )
        recipient_password = st.text_input(
            "4. Mật khẩu mở khóa riêng người nhận",
            type="password",
            key="tab3_recipient_password",
        )

    last_sha = str(st.session_state.get("last_encrypted_sha256") or "")
    use_last_sha = False
    if last_sha:
        use_last_sha = st.checkbox(
            f"Tự động điền mã băm SHA-256 vừa mã hóa ở Tab 2 ({last_sha[:16]}...)",
            value=False,
            key="tab3_use_last_sha",
        )

    expected_sha_input = st.text_input(
        "5. Mã băm SHA-256 bản rõ kỳ vọng (tùy chọn — dùng để đối chiếu tự động TC-01)",
        value=last_sha if use_last_sha else "",
        placeholder="Dán chuỗi 64 ký tự hex SHA-256 của tệp gốc (nếu có)...",
        key="tab3_expected_sha_manual" if not use_last_sha else f"tab3_expected_sha_auto_{last_sha[:12]}",
    )

    if st.button("🔓 Xác thực chữ ký & Giải mã", type="primary", key="btn_verify_and_decrypt"):
        st.session_state.pop("decrypt_result", None)
        if vault_file is None:
            st.warning("Vui lòng tải lên tệp .vault cần xác thực và giải mã.")
        elif sender_pub_file is None:
            st.warning("Vui lòng tải lên tệp khóa công khai (.pem) của người gửi.")
        elif recipient_priv_file is None:
            st.warning("Vui lòng tải lên tệp khóa riêng (.pem) của người nhận.")
        elif not recipient_password or not recipient_password.strip():
            _render_vault_error(InvalidPasswordError("Mật khẩu mở khóa riêng người nhận không được để trống."))
        elif getattr(vault_file, "size", 0) > MAX_FILE_BYTES * 2:
            st.error("Kích thước tệp .vault vượt quá ngưỡng an toàn bộ nhớ RAM của phiên bản 1.0.")
        else:
            try:
                result = verify_and_decrypt(
                    vault_bytes=vault_file.getvalue(),
                    recipient_priv_pem=recipient_priv_file.getvalue(),
                    recipient_password=recipient_password,
                    sender_pub_pem=sender_pub_file.getvalue(),
                )
                st.session_state["decrypt_result"] = {
                    "result": result,
                    "expected_sha": expected_sha_input.strip().lower(),
                }
            except (
                InvalidSignatureError,
                IntegrityError,
                InvalidPasswordError,
                WrongKeyError,
                MalformedVaultError,
                VaultError,
                ValueError,
                TypeError,
            ) as exc:
                _render_vault_error(exc)
            except Exception as exc:  # pragma: no cover
                _render_vault_error(exc)

    dec_state = st.session_state.get("decrypt_result")
    if isinstance(dec_state, dict):
        res = dec_state["result"]
        expected_sha = dec_state.get("expected_sha", "")

        b_col1, b_col2 = st.columns(2)
        with b_col1:
            if res["signature_valid"]:
                st.success("✅ Chữ ký số RSA-PSS: HỢP LỆ")
        with b_col2:
            if res["integrity_valid"]:
                st.success("✅ Toàn vẹn AES-256-GCM: HỢP LỆ")

        d1, d2, d3 = st.columns(3)
        d1.metric("Tên tệp khôi phục", res["filename"])
        d2.metric("Kích thước bản rõ", f"{len(res['plaintext_bytes']):,} byte")
        d3.metric("Thời gian xác thực & giải mã", f"{res['elapsed_ms']:.3f} ms")

        st.markdown("**Mã băm `SHA-256` bản rõ sau giải mã:**")
        st.code(res["sha256_plaintext"], language="text")

        if expected_sha:
            if expected_sha == res["sha256_plaintext"].lower():
                st.success("🎯 Đối chiếu SHA-256 (TC-01): TRÙNG KHỚP 100% với tệp bản rõ gốc.")
            else:
                st.warning(
                    "⚠️ Chuỗi SHA-256 nhập đối chiếu KHÔNG khớp với mã băm của tệp vừa giải mã. "
                    "Vui lòng kiểm tra lại chuỗi SHA-256 đã dán."
                )

        st.download_button(
            label=f"⬇️ Tải tệp gốc đã khôi phục ({res['filename']})",
            data=res["plaintext_bytes"],
            file_name=res["filename"],
            mime="application/octet-stream",
            type="primary",
            width="stretch",
            key="dl_decrypted_file",
        )


def _render_tab4_security_lab_and_benchmark() -> None:
    st.subheader("4A. Phòng thí nghiệm Giả lập tấn công gói `.vault` (Phòng thủ 2 Lớp)")

    col_l1, col_l2 = st.columns(2)

    with col_l1:
        st.markdown("#### 🛡️ Kịch bản Lớp 1 — Kẻ tấn công không có khóa ký (`TC-03` & `TC-04`)")
        st.caption(
            "Lật 1 byte đầu (`b[0] ^= 0xFF`) trong trường `ciphertext_b64` hoặc `signature_b64` "
            "nhưng vẫn giữ nguyên cú pháp JSON hợp lệ. Khi nạp sang Tab 3, Lớp 1 `RSA-PSS` sẽ chặn ngay bằng `InvalidSignatureError`."
        )
        l1_vault_file = st.file_uploader(
            "Tải lên tệp .vault gốc (Lớp 1)",
            type=["vault", "json"],
            key="tab4_l1_vault",
        )
        l1_target = st.radio(
            "Chọn trường dữ liệu cần lật 1 byte",
            options=["ciphertext", "signature"],
            format_func=lambda x: (
                "ciphertext — Sửa 1 byte bản mã AES-GCM (TC-03)"
                if x == "ciphertext"
                else "signature — Sửa 1 byte chữ ký số RSA-PSS (TC-04)"
            ),
            key="tab4_l1_target",
        )
        if st.button("⚡ Giả lập sửa 1 byte", key="btn_tamper_l1"):
            st.session_state.pop("tamper_l1_state", None)
            if l1_vault_file is None:
                st.warning("Vui lòng tải lên tệp .vault trước khi giả lập sửa 1 byte.")
            elif getattr(l1_vault_file, "size", 0) > MAX_FILE_BYTES * 2:
                st.error("Kích thước tệp .vault vượt quá ngưỡng an toàn bộ nhớ RAM của phiên bản 1.0.")
            else:
                try:
                    tampered_l1 = tamper_vault_bytes(l1_vault_file.getvalue(), target=l1_target)
                    st.session_state["tamper_l1_state"] = {
                        "bytes": tampered_l1,
                        "target": l1_target,
                        "file_name": f"tampered_{l1_target}.vault",
                    }
                except (MalformedVaultError, VaultError, ValueError, TypeError) as exc:
                    _render_vault_error(exc)
                except Exception as exc:  # pragma: no cover
                    _render_vault_error(exc)

        l1_saved = st.session_state.get("tamper_l1_state")
        if isinstance(l1_saved, dict):
            st.info(
                f"Đã tạo gói `{l1_saved['file_name']}`. Hãy tải về và đưa sang **Tab 3** để kiểm chứng `InvalidSignatureError`."
            )
            st.download_button(
                label=f"⬇️ Tải {l1_saved['file_name']}",
                data=l1_saved["bytes"],
                file_name=l1_saved["file_name"],
                mime="application/json",
                width="stretch",
                key="dl_tampered_l1",
            )

    with col_l2:
        st.markdown("#### 🛡️ Kịch bản Lớp 2 — Giả lập lộ khóa ký người gửi (`AES-256-GCM` + `AAD`)")
        st.caption(
            "Giả định kẻ tấn công chiếm được khóa riêng người gửi: sửa 1 byte bản mã hoặc sửa tên tệp gốc (`AAD`), "
            "rồi **ký lại chữ ký `RSA-PSS` hợp lệ**. Khi nạp sang Tab 3, gói tin vượt qua Lớp 1 nhưng vẫn bị Lớp 2 chặn bằng `IntegrityError`."
        )
        l2_vault_file = st.file_uploader(
            "Tải lên tệp .vault gốc (Lớp 2)",
            type=["vault", "json"],
            key="tab4_l2_vault",
        )
        l2_priv_file = st.file_uploader(
            "Tải lên khóa riêng người gửi (.pem) để ký lại",
            type=["pem"],
            key="tab4_l2_priv",
        )
        l2_password = st.text_input(
            "Mật khẩu khóa riêng người gửi",
            type="password",
            key="tab4_l2_password",
        )
        l2_mode = st.radio(
            "Hình thức can thiệp trước khi ký lại",
            options=["ciphertext", "aad"],
            format_func=lambda x: (
                "ciphertext — Lật 1 byte bản mã rồi ký lại RSA-PSS"
                if x == "ciphertext"
                else "aad — Thay đổi tên tệp gốc (AAD) rồi ký lại RSA-PSS"
            ),
            key="tab4_l2_mode",
        )
        l2_new_filename = "tai_lieu_gia_mao_aad.pdf"
        if l2_mode == "aad":
            l2_new_filename = st.text_input(
                "Tên tệp giả mạo ghi vào trường original_filename",
                value="tai_lieu_gia_mao_aad.pdf",
                key="tab4_l2_new_filename",
            )

        if st.button("⚡ Giả lập tấn công Lớp 2 & Ký lại", key="btn_tamper_l2"):
            st.session_state.pop("tamper_l2_state", None)
            if l2_vault_file is None:
                st.warning("Vui lòng tải lên tệp .vault gốc.")
            elif l2_priv_file is None:
                st.warning("Vui lòng tải lên khóa riêng người gửi (.pem) để giả lập ký lại.")
            elif not l2_password or not l2_password.strip():
                _render_vault_error(InvalidPasswordError("Mật khẩu khóa riêng người gửi không được để trống."))
            elif getattr(l2_vault_file, "size", 0) > MAX_FILE_BYTES * 2:
                st.error("Kích thước tệp .vault vượt quá ngưỡng an toàn bộ nhớ RAM của phiên bản 1.0.")
            else:
                try:
                    tampered_l2 = tamper_and_resign_layer2(
                        vault_bytes=l2_vault_file.getvalue(),
                        sender_priv_pem=l2_priv_file.getvalue(),
                        sender_password=l2_password,
                        mode=l2_mode,
                        new_filename=l2_new_filename,
                    )
                    st.session_state["tamper_l2_state"] = {
                        "bytes": tampered_l2,
                        "mode": l2_mode,
                        "file_name": f"tampered_layer2_{l2_mode}.vault",
                    }
                except (
                    InvalidPasswordError,
                    WrongKeyError,
                    MalformedVaultError,
                    VaultError,
                    ValueError,
                    TypeError,
                ) as exc:
                    _render_vault_error(exc)
                except Exception as exc:  # pragma: no cover
                    _render_vault_error(exc)

        l2_saved = st.session_state.get("tamper_l2_state")
        if isinstance(l2_saved, dict):
            st.info(
                f"Đã tạo gói `{l2_saved['file_name']}` (chữ ký RSA-PSS hợp lệ). Đưa sang **Tab 3** để kiểm chứng Lớp 2 `IntegrityError`."
            )
            st.download_button(
                label=f"⬇️ Tải {l2_saved['file_name']}",
                data=l2_saved["bytes"],
                file_name=l2_saved["file_name"],
                mime="application/json",
                width="stretch",
                key="dl_tampered_l2",
            )

    st.divider()
    st.subheader("4B. Thực nghiệm Hiệu ứng thác đổ hàm băm SHA-256 (Avalanche Effect — TV3)")
    st.markdown(
        "Minh họa trực quan tính chất khuếch tán mạnh của `SHA-256`: chỉ thay đổi **1 ký tự** ở đầu vào "
        "làm xấp xỉ **50% số bit** đầu ra bị đảo ngẫu nhiên."
    )

    av_col1, av_col2 = st.columns(2)
    with av_col1:
        av_text_a = st.text_input("Chuỗi đầu vào A", value=DEFAULT_TEXT_A, key="tab4_av_a")
    with av_col2:
        av_text_b = st.text_input("Chuỗi đầu vào B", value=DEFAULT_TEXT_B, key="tab4_av_b")

    strict_one_char = st.checkbox(
        "Chế độ kiểm định nghiêm ngặt (bắt buộc A và B cùng độ dài và khác nhau đúng 1 ký tự)",
        value=True,
        key="tab4_av_strict",
    )

    try:
        av_res = compute_avalanche(av_text_a, av_text_b, strict_one_char=strict_one_char)
        am1, am2, am3 = st.columns(3)
        am1.metric("Số bit bị đảo / Tổng số bit", f"{av_res['diff_bits']} / {av_res['total_bits']}")
        am2.metric("Tỷ lệ bit thay đổi", av_res["percent_vi"])
        am3.metric("Kỳ vọng lý thuyết SHA-256", "~50,00% (128/256 bit)")

        st.caption(f"**SHA-256 (A):** `{av_res['sha256_a']}`")
        st.caption(f"**SHA-256 (B):** `{av_res['sha256_b']}`")

        av_fig = _build_avalanche_heatmap(
            av_res["bit_xor_matrix"],
            av_res["diff_bits"],
            av_res["percent_vi"],
        )
        st.pyplot(av_fig)
        plt.close(av_fig)
    except ValueError as exc:
        st.warning(f"Lưu ý đầu vào Hiệu ứng thác đổ: {exc} (Bỏ chọn chế độ nghiêm ngặt nếu muốn so sánh 2 chuỗi bất kỳ).")

    st.divider()
    st.subheader("4C. Đo kiểm Hiệu năng Mật mã (Benchmark — TV2)")

    bm_ctrl_col1, bm_ctrl_col2 = st.columns([3, 2])
    with bm_ctrl_col1:
        bm_preset = st.selectbox(
            "Chế độ chạy lại Benchmark trực tiếp trên máy này",
            options=["quick", "full"],
            format_func=lambda mode: (
                "Chế độ Nhanh (1, 5, 10 MB × 3 lần + 190B × 100 lần — vài giây)"
                if mode == "quick"
                else "Chế độ Chuẩn báo cáo TV2 (1, 10, 50 MB × 5 lần + 190B × 200 lần)"
            ),
            key="tab4_bm_preset",
        )
    with bm_ctrl_col2:
        st.write("")
        if st.button("🚀 Chạy Benchmark trực tiếp", key="btn_run_live_benchmark", width="stretch"):
            try:
                with st.spinner("Đang thực thi phép đo hiệu năng mật mã trên phần cứng hiện tại..."):
                    if bm_preset == "quick":
                        with tempfile.TemporaryDirectory() as tmp_dir:
                            fresh_data = run_full_benchmark(
                                sizes_mb=(1, 5, 10),
                                runs_per_case=3,
                                runs_per_case_190b=100,
                                out_dir=Path(tmp_dir),
                            )
                    else:
                        fresh_data = run_full_benchmark(
                            sizes_mb=(1, 10, 50),
                            runs_per_case=5,
                            runs_per_case_190b=200,
                            out_dir=BENCHMARK_DIR,
                        )
                    st.session_state["live_benchmark_data"] = fresh_data
                if bm_preset == "quick":
                    st.success(
                        "Đã hoàn tất đo hiệu năng ở chế độ Nhanh (cập nhật kết quả trực tiếp trong phiên làm việc, "
                        "giữ nguyên bộ tệp chuẩn báo cáo TV2 trong `benchmark/`)."
                    )
                else:
                    st.success(
                        "Đã hoàn tất đo hiệu năng chuẩn TV2 và cập nhật `benchmark/benchmark_results.json` cùng 2 biểu đồ PNG!"
                    )
            except Exception as exc:  # pragma: no cover
                _render_vault_error(exc)

    bm_data = st.session_state.get("live_benchmark_data")
    bm_err: str | None = None
    if bm_data is None:
        bm_data, bm_err = load_benchmark_results(BENCHMARK_JSON_PATH)

    if bm_data is None:
        st.info(bm_err or "Chưa có dữ liệu Benchmark. Hãy chạy `python benchmark/run_benchmark.py`.")
        return

    env = bm_data["environment"]
    st.markdown("**Cấu hình phần cứng & môi trường thực nghiệm:**")
    e1, e2, e3, e4 = st.columns(4)
    e1.metric("Vi xử lý (CPU)", str(env["cpu"]))
    e2.metric("Bộ nhớ RAM", f"{env['ram_gb']} GB")
    e3.metric("Python Runtime", str(env["python"]))
    e4.metric(
        "Số lần lặp trung bình",
        f"{bm_data['runs_per_case']} lần (tệp) / {bm_data['runs_per_case_190b']} lần (190B)",
    )
    st.caption(f"Hệ điều hành: `{env['os']}`")

    sym_table = [
        {
            "Thuật toán": row["algorithm"],
            "Kích thước (MB)": row["size_mb"],
            "Mã hóa trung bình (ms)": round(float(row["encrypt_ms"]), 3),
            "Giải mã trung bình (ms)": round(float(row["decrypt_ms"]), 3),
        }
        for row in bm_data["file_benchmarks"]
    ]
    hyb_table = [
        {
            "Thuật toán (Khối 190 byte)": row["algorithm"],
            "Mã hóa trung bình (ms)": round(float(row["encrypt_ms"]), 6),
            "Giải mã trung bình (ms)": round(float(row["decrypt_ms"]), 6),
        }
        for row in bm_data["hybrid_comparison_190b"]
    ]

    t_col1, t_col2 = st.columns([3, 2])
    with t_col1:
        st.markdown("**Bảng 1. Thời gian mã hóa & giải mã đối xứng theo dung lượng tệp**")
        st.dataframe(sym_table, hide_index=True)
    with t_col2:
        st.markdown("**Bảng 2. So sánh AES-256-GCM vs RSA-2048-OAEP (190 byte)**")
        st.dataframe(hyb_table, hide_index=True)

    c_col1, c_col2 = st.columns([3, 2])
    with c_col1:
        sym_fig = _build_symmetric_chart(bm_data["file_benchmarks"])
        st.pyplot(sym_fig)
        plt.close(sym_fig)
    with c_col2:
        hyb_fig = _build_hybrid_log_chart(bm_data["hybrid_comparison_190b"])
        st.pyplot(hyb_fig)
        plt.close(hyb_fig)

    if CHART_SYMMETRIC_PATH.is_file() or CHART_HYBRID_PATH.is_file():
        with st.expander("🖼️ Xem tệp ảnh biểu đồ chuẩn 300 DPI đã xuất trong thư mục benchmark/"):
            img_col1, img_col2 = st.columns(2)
            if CHART_SYMMETRIC_PATH.is_file():
                with img_col1:
                    st.image(
                        str(CHART_SYMMETRIC_PATH),
                        caption="chart_symmetric_speed.png (300 DPI)",
                        width="stretch",
                    )
            if CHART_HYBRID_PATH.is_file():
                with img_col2:
                    st.image(
                        str(CHART_HYBRID_PATH),
                        caption="chart_aes_vs_rsa.png (300 DPI — Thang logarit & nhãn số)",
                        width="stretch",
                    )


def main() -> None:
    st.set_page_config(
        page_title="Hybrid File Vault",
        page_icon="🔐",
        layout="wide",
    )

    st.title("🔐 Hybrid File Vault — Hệ thống Mã hóa lai & Chữ ký số bảo vệ tệp")
    st.caption(
        "Ứng dụng ngoại tuyến 100% (Offline Local) | AES-256-GCM + AAD • RSA-2048-OAEP-SHA256 • RSA-2048-PSS-SHA256 • PKCS#8 Encrypted PEM"
    )

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "🔑 Tab 1 — Quản lý khóa",
            "🔒 Tab 2 — Mã hóa & Ký số",
            "🔓 Tab 3 — Giải mã & Xác thực",
            "🧪 Tab 4 — Tamper Demo & Benchmark",
        ]
    )

    with tab1:
        _render_tab1_key_manager()
    with tab2:
        _render_tab2_encrypt_and_sign()
    with tab3:
        _render_tab3_decrypt_and_verify()
    with tab4:
        _render_tab4_security_lab_and_benchmark()


if __name__ == "__main__":
    main()
