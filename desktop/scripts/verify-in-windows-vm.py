#!/usr/bin/env python3
"""Live Windows 11 Enterprise LTSC x64 KVM VM verifier for HybridFileVault.exe.

Safety invariants:
- NEVER mounts, opens writable, or modifies the backing image (~/winboat/data.img)
  or original UEFI firmware files (windows.rom / windows.vars).
- Boots strictly from a disposable QCOW2 copy-on-write overlay + copied firmware in /tmp/hfv-win11-vm/.
- Always quits QEMU and removes /tmp/hfv-win11-vm/ on exit, then verifies the backing image's
  size and mtime are 100% unchanged.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BACKING_IMG = Path(
    os.environ.get("HFV_WIN_VM_BACKING_IMG") or (Path.home() / "winboat" / "data.img")
)
DEFAULT_ROM = Path(
    os.environ.get("HFV_WIN_VM_ROM") or (Path.home() / "winboat" / "windows.rom")
)
DEFAULT_VARS = Path(
    os.environ.get("HFV_WIN_VM_VARS") or (Path.home() / "winboat" / "windows.vars")
)
DEFAULT_APP_DIR = REPO_ROOT / "desktop" / "release" / "HybridFileVault-win32-x64"
DEFAULT_OUT_SCREENSHOT = REPO_ROOT / "desktop" / "release" / "win11-vm-live-screenshot.png"
DEFAULT_OUT_JSON = REPO_ROOT / "desktop" / "release" / "win11-vm-selftest.json"
TEMP_VM_DIR = Path("/tmp/hfv-win11-vm")

RUN_WIN_VERIFY_PS1 = r"""$ErrorActionPreference = 'Stop'
$script:comPort = $null

function Send-Serial {
  param([string]$Line)
  try {
    if ($null -eq $script:comPort) {
      $script:comPort = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
      $script:comPort.NewLine = "`n"
      $script:comPort.Encoding = [System.Text.Encoding]::UTF8
      $script:comPort.WriteTimeout = 5000
      $script:comPort.Open()
    }
    $script:comPort.WriteLine($Line)
    $script:comPort.BaseStream.Flush()
    Start-Sleep -Milliseconds 5
  } catch {
    # Ignore serial write errors inside fallback
  }
}

try {
  Send-Serial "HFV_SCRIPT_START"
  $srcDir = Join-Path $PSScriptRoot "HybridFileVault-win32-x64"
  $destDir = "C:\HybridFileVault"

  if (-not (Test-Path $srcDir)) {
    throw "Missing source folder on media: $srcDir"
  }

  if (Test-Path $destDir) {
    Remove-Item -Path $destDir -Recurse -Force
  }

  Send-Serial "HFV_COPY_START"
  Copy-Item -Path $srcDir -Destination $destDir -Recurse -Force
  Send-Serial "HFV_COPY_DONE"

  $exe = Join-Path $destDir "HybridFileVault.exe"
  $jsonPath = Join-Path $destDir "win11_selftest.json"

  if (-not (Test-Path $exe)) {
    throw "Missing executable after copy: $exe"
  }

  Send-Serial "HFV_SELFTEST_START"
  $stProc = Start-Process -FilePath $exe `
    -ArgumentList @("--disable-gpu", "--self-test", $jsonPath) `
    -WorkingDirectory $destDir `
    -Wait -PassThru
  Send-Serial ("HFV_SELFTEST_EXIT:" + $stProc.ExitCode)

  if (-not (Test-Path $jsonPath)) {
    throw "Self-test did not write JSON report to $jsonPath"
  }

  $rawJson = [System.IO.File]::ReadAllText($jsonPath, [System.Text.Encoding]::UTF8)
  Send-Serial "SELFTEST_BEGIN"
  foreach ($ln in ($rawJson -split "`r?`n")) {
    Send-Serial $ln
  }
  Send-Serial "SELFTEST_END"

  Add-Type @"
using System;
using System.Runtime.InteropServices;
public class HfvWin32 {
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}
"@

  Send-Serial "HFV_GUI_LAUNCH"
  $guiProc = Start-Process -FilePath $exe `
    -ArgumentList @("--disable-gpu", "--demo-screenshot") `
    -WorkingDirectory $destDir `
    -PassThru

  $hwnd = [IntPtr]::Zero
  for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    $procs = Get-Process -Name "HybridFileVault" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
        $hwnd = $p.MainWindowHandle
        break
      }
    }
    if ($hwnd -ne [IntPtr]::Zero) {
      break
    }
  }

  if ($hwnd -ne [IntPtr]::Zero) {
    [HfvWin32]::ShowWindow($hwnd, 3) | Out-Null
    [HfvWin32]::SetForegroundWindow($hwnd) | Out-Null
  }

  Start-Sleep -Seconds 6

  $alive = Get-Process -Name "HybridFileVault" -ErrorAction SilentlyContinue
  if ($alive) {
    $firstPid = ($alive | Select-Object -First 1 -ExpandProperty Id)
    Send-Serial ("GUI_READY:PID=" + $firstPid + ":HWND=" + $hwnd.ToInt64())
  } else {
    Send-Serial "HFV_ERROR:HybridFileVault GUI process exited unexpectedly"
  }
} catch {
  Send-Serial ("HFV_ERROR:" + $_.Exception.ToString().Replace("`r", " ").Replace("`n", " "))
} finally {
  if ($null -ne $script:comPort) {
    try { $script:comPort.Close() } catch {}
  }
}
"""

LAUNCH_CMD = (
    "@echo off\r\n"
    'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Minimized -File "%~dp0run_win_verify.ps1"\r\n'
)

QCODE_MAP: dict[str, list[str]] = {
    " ": ["spc"],
    "\n": ["ret"],
    "-": ["minus"],
    "_": ["shift", "minus"],
    "=": ["equal"],
    "+": ["shift", "equal"],
    ".": ["dot"],
    ",": ["comma"],
    "/": ["slash"],
    "\\": ["backslash"],
    ":": ["shift", "semicolon"],
    ";": ["semicolon"],
    "'": ["apostrophe"],
    '"': ["shift", "apostrophe"],
    "(": ["shift", "9"],
    ")": ["shift", "0"],
    "{": ["shift", "bracket_left"],
    "}": ["shift", "bracket_right"],
    "[": ["bracket_left"],
    "]": ["bracket_right"],
    "$": ["shift", "4"],
    "%": ["shift", "5"],
    "&": ["shift", "7"],
    "!": ["shift", "1"],
    "@": ["shift", "2"],
}


def char_to_qcodes(ch: str) -> list[str]:
    if "a" <= ch <= "z" or "0" <= ch <= "9":
        return [ch]
    if "A" <= ch <= "Z":
        return ["shift", ch.lower()]
    if ch in QCODE_MAP:
        return QCODE_MAP[ch]
    raise ValueError(f"Unsupported QMP character: {ch!r}")


class QmpClient:
    def __init__(self, sock_path: Path, timeout: float = 30.0) -> None:
        self.sock_path = sock_path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(sock_path))
        self.rfile = self.sock.makefile("r", encoding="utf-8", errors="replace")
        self.wfile = self.sock.makefile("w", encoding="utf-8")

        greeting = self._read_msg()
        if "QMP" not in greeting:
            raise RuntimeError(f"Unexpected QMP greeting: {greeting}")
        self.execute("qmp_capabilities")

    def _read_msg(self) -> dict[str, Any]:
        line = self.rfile.readline()
        if not line:
            raise RuntimeError("QMP socket closed unexpectedly")
        return json.loads(line)

    def execute(self, command: str, arguments: dict[str, Any] | None = None) -> Any:
        payload: dict[str, Any] = {"execute": command}
        if arguments is not None:
            payload["arguments"] = arguments
        self.wfile.write(json.dumps(payload) + "\n")
        self.wfile.flush()
        while True:
            msg = self._read_msg()
            if "event" in msg:
                continue
            if "error" in msg:
                raise RuntimeError(f"QMP error on {command}: {msg['error']}")
            if "return" in msg:
                return msg["return"]

    def screendump_png(self, ppm_path: Path, png_path: Path) -> Image.Image:
        self.execute("screendump", {"filename": str(ppm_path)})
        with Image.open(ppm_path) as img:
            rgb = img.convert("RGB")
            png_path.parent.mkdir(parents=True, exist_ok=True)
            rgb.save(png_path, format="PNG")
            return rgb

    def send_key(self, qcodes: list[str], hold_time: int = 45) -> None:
        keys = [{"type": "qcode", "data": k} for k in qcodes]
        self.execute("send-key", {"keys": keys, "hold-time": hold_time})

    def type_text(self, text: str, delay: float = 0.07) -> None:
        for ch in text:
            self.send_key(char_to_qcodes(ch))
            time.sleep(delay)

    def close(self) -> None:
        for obj in (self.wfile, self.rfile, self.sock):
            try:
                obj.close()
            except OSError:
                pass


def frame_stats(img: Image.Image) -> tuple[float, float, int]:
    """Return (mean_luma, non_black_ratio, unique_sampled_colors)."""
    small = img.resize((160, 100)).convert("RGB")
    raw = small.tobytes()
    total = len(raw) // 3
    non_black = 0
    luma_sum = 0.0
    sampled_colors = set()
    for i in range(0, len(raw), 3):
        r, g, b = raw[i], raw[i + 1], raw[i + 2]
        luma = 0.299 * r + 0.587 * g + 0.114 * b
        luma_sum += luma
        if luma > 22:
            non_black += 1
        sampled_colors.add((r >> 4, g >> 4, b >> 4))
    return luma_sum / total, non_black / total, len(sampled_colors)


def read_serial_text(serial_log: Path) -> str:
    if not serial_log.exists():
        return ""
    return serial_log.read_text(encoding="utf-8", errors="replace")


def wait_for_serial_marker(serial_log: Path, marker: str, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        text = read_serial_text(serial_log)
        if "HFV_ERROR:" in text:
            raise RuntimeError(f"Guest verifier reported error while waiting for {marker}:\n{text}")
        if marker in text:
            return True
        time.sleep(1.0)
    text = read_serial_text(serial_log)
    if "HFV_ERROR:" in text:
        raise RuntimeError(f"Guest verifier reported error while waiting for {marker}:\n{text}")
    return marker in text


def attempt_windows_sign_in(qmp: QmpClient, password: str, *, retry: bool = False) -> None:
    if not password:
        print(
            "[win11-vm] No VM password provided (set HFV_WIN_VM_PASSWORD or --password); "
            "skipping lock-screen password entry."
        )
        return
    if retry:
        qmp.send_key(["ret"])
        time.sleep(1.5)
        qmp.send_key(["ctrl", "a"])
        time.sleep(0.2)
        qmp.send_key(["backspace"])
        time.sleep(0.4)
        qmp.type_text(password, delay=0.09)
        time.sleep(0.4)
        qmp.send_key(["ret"])
        return
    qmp.send_key(["ctrl", "a"])
    time.sleep(0.3)
    qmp.send_key(["backspace"])
    time.sleep(1.5)
    qmp.send_key(["ctrl", "a"])
    time.sleep(0.3)
    qmp.send_key(["backspace"])
    time.sleep(0.5)
    qmp.type_text(password, delay=0.09)
    time.sleep(0.5)
    qmp.send_key(["ret"])


def trigger_run_cmd(qmp: QmpClient, command: str) -> None:
    qmp.send_key(["esc"])
    time.sleep(0.4)
    qmp.send_key(["meta_l", "r"])
    time.sleep(2.2)
    qmp.type_text(command)
    time.sleep(0.4)
    qmp.send_key(["ret"])


def parse_selftest_from_serial(serial_text: str) -> dict[str, Any]:
    start_tag = "SELFTEST_BEGIN"
    end_tag = "SELFTEST_END"
    start_idx = serial_text.find(start_tag)
    end_idx = serial_text.find(end_tag, start_idx + len(start_tag) if start_idx >= 0 else 0)
    if start_idx < 0 or end_idx < 0:
        raise RuntimeError(
            f"Could not locate {start_tag}..{end_tag} in serial log.\nSerial log:\n{serial_text}"
        )
    json_block = serial_text[start_idx + len(start_tag) : end_idx].strip()
    return json.loads(json_block)


def assert_windows_selftest(report: dict[str, Any]) -> None:
    if report.get("allPassed") is not True:
        raise RuntimeError(f"Expected allPassed=True, got: {report}")
    if report.get("platform") != "win32":
        raise RuntimeError(f"Expected platform='win32', got: {report.get('platform')!r}")
    if report.get("arch") != "x64":
        raise RuntimeError(f"Expected arch='x64', got: {report.get('arch')!r}")
    if report.get("domTabsCount") != 4:
        raise RuntimeError(f"Expected domTabsCount=4, got: {report.get('domTabsCount')!r}")
    if report.get("domPanelsCount") != 4:
        raise RuntimeError(f"Expected domPanelsCount=4, got: {report.get('domPanelsCount')!r}")
    if report.get("avalancheBitCells") != 256:
        raise RuntimeError(f"Expected avalancheBitCells=256, got: {report.get('avalancheBitCells')!r}")
    if report.get("symmetricChartSvg") is not True:
        raise RuntimeError(f"Expected symmetricChartSvg=True, got: {report.get('symmetricChartSvg')!r}")
    if report.get("hybridChartSvg") is not True:
        raise RuntimeError(f"Expected hybridChartSvg=True, got: {report.get('hybridChartSvg')!r}")
    if report.get("contextIsolated") is not True:
        raise RuntimeError(f"Expected contextIsolated=True, got: {report.get('contextIsolated')!r}")
    if report.get("uint8IpcRoundtripOk") is not True:
        raise RuntimeError(f"Expected uint8IpcRoundtripOk=True, got: {report.get('uint8IpcRoundtripOk')!r}")
    if report.get("consoleErrors") != []:
        raise RuntimeError(f"Unexpected consoleErrors: {report.get('consoleErrors')!r}")
    if report.get("pageErrors") != []:
        raise RuntimeError(f"Unexpected pageErrors: {report.get('pageErrors')!r}")
    st = report.get("selfTest")
    if not (isinstance(st, dict) and st.get("allPassed") is True):
        raise RuntimeError(f"Expected selfTest.allPassed=True, got: {st!r}")


def build_iso(app_dir: Path, work_dir: Path) -> Path:
    ps1_path = work_dir / "run_win_verify.ps1"
    cmd_path = work_dir / "v.cmd"
    iso_path = work_dir / "app.iso"

    ps1_path.write_text(RUN_WIN_VERIFY_PS1, encoding="utf-8", newline="\r\n")
    cmd_path.write_text(LAUNCH_CMD, encoding="ascii")

    xorriso_cmd = [
        "xorriso",
        "-as",
        "mkisofs",
        "-o",
        str(iso_path),
        "-J",
        "-R",
        "-V",
        "HFVTEST",
        "-graft-points",
        f"/run_win_verify.ps1={ps1_path}",
        f"/v.cmd={cmd_path}",
        f"/HybridFileVault-win32-x64={app_dir}",
    ]
    res = subprocess.run(xorriso_cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"xorriso failed ({res.returncode}):\n{res.stderr}\n{res.stdout}")
    return iso_path


def run_verification(args: argparse.Namespace) -> int:
    backing_img = Path(args.backing_img).resolve()
    rom_src = Path(args.rom).resolve()
    vars_src = Path(args.vars).resolve()
    app_dir = Path(args.app_dir).resolve()
    out_screenshot = Path(args.out_screenshot).resolve()
    out_json = Path(args.out_json).resolve()
    extra_screenshot = Path(args.extra_screenshot).resolve() if args.extra_screenshot else None

    for req_path in (backing_img, rom_src, vars_src, app_dir / "HybridFileVault.exe"):
        if not req_path.exists():
            raise FileNotFoundError(f"Required input missing: {req_path}")

    backing_stat_before = os.stat(backing_img)
    rom_stat_before = os.stat(rom_src)
    vars_stat_before = os.stat(vars_src)

    if TEMP_VM_DIR.exists():
        shutil.rmtree(TEMP_VM_DIR)
    TEMP_VM_DIR.mkdir(parents=True, exist_ok=True)

    qemu_proc: subprocess.Popen[str] | None = None
    qmp: QmpClient | None = None

    try:
        rom_copy = TEMP_VM_DIR / "windows.rom"
        vars_copy = TEMP_VM_DIR / "windows.vars"
        overlay_qcow2 = TEMP_VM_DIR / "disk.qcow2"
        qmp_sock = TEMP_VM_DIR / "qmp.sock"
        serial_log = TEMP_VM_DIR / "serial.log"
        qemu_stderr_log = TEMP_VM_DIR / "qemu-stderr.log"
        ppm_tmp = TEMP_VM_DIR / "frame.ppm"

        shutil.copy2(rom_src, rom_copy)
        shutil.copy2(vars_src, vars_copy)

        print(f"[win11-vm] Creating disposable COW overlay over read-only {backing_img}")
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                "-b",
                str(backing_img),
                "-F",
                "raw",
                str(overlay_qcow2),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        print(f"[win11-vm] Building verification ISO from {app_dir}")
        app_iso = build_iso(app_dir, TEMP_VM_DIR)
        serial_log.touch()

        qemu_cmd = [
            "qemu-system-x86_64",
            "-nodefaults",
            "-name",
            "hfv-win11-verify",
            "-enable-kvm",
            "-global",
            "kvm-pit.lost_tick_policy=discard",
            "-machine",
            "type=q35,smm=off,graphics=off,vmport=off,dump-guest-core=off,hpet=off,accel=kvm",
            "-cpu",
            "host,kvm=on,l3-cache=on,+hypervisor,migratable=no,-vmx,arch_capabilities=off,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time",
            "-smp",
            "4,sockets=1,dies=1,cores=4,threads=1",
            "-m",
            "4G",
            "-rtc",
            "base=localtime",
            "-global",
            "ICH9-LPC.disable_s3=1",
            "-global",
            "ICH9-LPC.disable_s4=1",
            "-drive",
            f"file={rom_copy},if=pflash,unit=0,format=raw,readonly=on",
            "-drive",
            f"file={vars_copy},if=pflash,unit=1,format=raw",
            "-display",
            "none",
            "-device",
            "virtio-vga,xres=1440,yres=900",
            "-device",
            "qemu-xhci,id=xhci,p2=7,p3=7",
            "-device",
            "usb-tablet",
            "-device",
            "usb-kbd",
            "-object",
            "iothread,id=io2",
            "-drive",
            f"file={overlay_qcow2},id=data3,format=qcow2,cache=writeback,aio=threads,if=none",
            "-device",
            "virtio-scsi-pci,id=data3b,bus=pcie.0,addr=0xa,iothread=io2",
            "-device",
            "scsi-hd,drive=data3,bus=data3b.0,channel=0,scsi-id=0,lun=0,rotation_rate=1,bootindex=3",
            "-drive",
            f"file={app_iso},id=cdrom1,format=raw,cache=unsafe,readonly=on,media=cdrom,if=none",
            "-device",
            "scsi-cd,drive=cdrom1,bus=data3b.0,channel=0,scsi-id=1,lun=0",
            "-object",
            "rng-random,id=objrng0,filename=/dev/urandom",
            "-device",
            "virtio-rng-pci,rng=objrng0,id=rng0,bus=pcie.0",
            "-chardev",
            f"file,id=ser0,path={serial_log}",
            "-device",
            "isa-serial,chardev=ser0",
            "-qmp",
            f"unix:{qmp_sock},server=on,wait=off",
            "-nic",
            "none",
        ]

        print("[win11-vm] Starting disposable Windows 11 Enterprise LTSC x64 KVM VM...")
        with qemu_stderr_log.open("w", encoding="utf-8") as stderr_f:
            qemu_proc = subprocess.Popen(
                qemu_cmd,
                stdout=subprocess.DEVNULL,
                stderr=stderr_f,
                text=True,
            )

        # Wait for QMP socket
        qmp_deadline = time.monotonic() + 20.0
        while time.monotonic() < qmp_deadline:
            if qemu_proc.poll() is not None:
                raise RuntimeError(
                    f"QEMU exited early ({qemu_proc.returncode}): {qemu_stderr_log.read_text(errors='replace')}"
                )
            if qmp_sock.exists():
                try:
                    qmp = QmpClient(qmp_sock)
                    break
                except OSError:
                    pass
            time.sleep(0.3)

        if qmp is None:
            raise RuntimeError("Timed out connecting to QEMU QMP socket")

        print("[win11-vm] Connected to QMP. Waiting for Windows 11 GUI boot...")
        boot_deadline = time.monotonic() + args.boot_timeout
        graphical_frames = 0
        while time.monotonic() < boot_deadline:
            if qemu_proc.poll() is not None:
                raise RuntimeError(
                    f"QEMU terminated during boot ({qemu_proc.returncode}): {qemu_stderr_log.read_text(errors='replace')}"
                )
            img = qmp.screendump_png(ppm_tmp, TEMP_VM_DIR / "boot_latest.png")
            mean_luma, non_black_ratio, uniq_colors = frame_stats(img)
            print(
                f"[win11-vm] Frame {img.size[0]}x{img.size[1]} luma={mean_luma:.1f} non_black={non_black_ratio:.2f} colors={uniq_colors}"
            )
            if non_black_ratio > 0.20 and uniq_colors > 25:
                graphical_frames += 1
                if graphical_frames >= 3:
                    break
            else:
                graphical_frames = 0
            time.sleep(5.0)

        if graphical_frames < 3:
            raise RuntimeError("Timed out waiting for Windows 11 graphical Desktop/Lock screen")

        print("[win11-vm] Windows 11 graphics active. Signing into Windows Desktop...")
        time.sleep(8.0)

        # Sign in cleanly first: dismiss lock curtain if present, clear password box, enter password.
        # (Skipped cleanly if no password is configured.)
        attempt_windows_sign_in(qmp, args.password, retry=False)

        print("[win11-vm] Waiting 20s for Windows 11 Desktop session to finish loading...")
        time.sleep(20.0)
        qmp.screendump_png(ppm_tmp, TEMP_VM_DIR / "post_login.png")

        started = False
        for drive in ("D", "E", "F", "G"):
            print(f"[win11-vm] Launching Win+R -> {drive}:\\v.cmd")
            trigger_run_cmd(qmp, f"{drive}:\\v.cmd")
            if wait_for_serial_marker(serial_log, "HFV_SCRIPT_START", 12.0):
                started = True
                break

        # Fallback retry in case Explorer shell took extra seconds on first sign-in
        if not started:
            print("[win11-vm] Retrying sign-in dismissal + Win+R after 10s...")
            time.sleep(10.0)
            attempt_windows_sign_in(qmp, args.password, retry=True)
            time.sleep(15.0)
            for drive in ("D", "E", "F"):
                print(f"[win11-vm] Retry Win+R -> {drive}:\\v.cmd")
                trigger_run_cmd(qmp, f"{drive}:\\v.cmd")
                if wait_for_serial_marker(serial_log, "HFV_SCRIPT_START", 12.0):
                    started = True
                    break

        if not started:
            qmp.screendump_png(ppm_tmp, out_screenshot.with_name("win11-vm-debug-stuck.png"))
            raise RuntimeError(
                "Windows verification script never signaled HFV_SCRIPT_START over COM1.\n"
                f"Diagnostic screenshot saved to {out_screenshot.with_name('win11-vm-debug-stuck.png')}\n"
                f"Serial log:\n{read_serial_text(serial_log)}"
            )

        print("[win11-vm] PowerShell verifier active inside Windows 11! Waiting for SELFTEST_END and GUI_READY...")
        deadline = time.monotonic() + args.test_timeout
        last_len = 0
        gui_ready = False
        while time.monotonic() < deadline:
            text = read_serial_text(serial_log)
            if len(text) > last_len:
                delta = text[last_len:]
                for ln in delta.splitlines():
                    if ln.startswith(("HFV_", "GUI_", "SELFTEST_BEGIN", "SELFTEST_END")):
                        print(f"[win11-guest] {ln}")
                last_len = len(text)
            if "HFV_ERROR:" in text:
                raise RuntimeError(f"Guest verifier reported error:\n{text}")
            if "SELFTEST_END" in text and "GUI_READY" in text:
                gui_ready = True
                break
            time.sleep(2.0)

        serial_text = read_serial_text(serial_log)
        if not gui_ready:
            qmp.screendump_png(ppm_tmp, out_screenshot.with_name("win11-vm-debug-timeout.png"))
            raise RuntimeError(
                f"Timed out waiting for SELFTEST_END + GUI_READY.\nSerial log:\n{serial_text}"
            )

        print("[win11-vm] HybridFileVault.exe GUI is live on Windows 11 Desktop! Capturing QMP screendump...")
        time.sleep(2.0)
        qmp.screendump_png(ppm_tmp, out_screenshot)
        print(f"[win11-vm] Saved live screenshot: {out_screenshot}")

        if extra_screenshot and extra_screenshot.parent.exists():
            shutil.copy2(out_screenshot, extra_screenshot)
            print(f"[win11-vm] Copied live screenshot to: {extra_screenshot}")

        report = parse_selftest_from_serial(serial_text)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"[win11-vm] Saved Windows 11 self-test JSON: {out_json}")

        assert_windows_selftest(report)
        print(
            "[win11-vm] PASS! Windows 11 HybridFileVault.exe --self-test verified: "
            f"allPassed={report['allPassed']} platform={report['platform']} arch={report['arch']} "
            f"electron={report.get('electronVersion')} tabs={report['domTabsCount']} "
            f"consoleErrors={len(report['consoleErrors'])}"
        )
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.execute("quit")
            except Exception:
                pass
            qmp.close()

        if qemu_proc is not None:
            try:
                qemu_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                qemu_proc.terminate()
                try:
                    qemu_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    qemu_proc.kill()

        if not args.keep_temp and TEMP_VM_DIR.exists():
            shutil.rmtree(TEMP_VM_DIR, ignore_errors=True)
            print(f"[win11-vm] Cleaned disposable VM workspace: {TEMP_VM_DIR}")

        # Verify backing image & original UEFI files were never modified
        for label, path, before in (
            ("backing data.img", backing_img, backing_stat_before),
            ("windows.rom", rom_src, rom_stat_before),
            ("windows.vars", vars_src, vars_stat_before),
        ):
            after = os.stat(path)
            if after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
                raise RuntimeError(
                    f"SAFETY VIOLATION: {label} changed! before=({before.st_size}, {before.st_mtime_ns}) "
                    f"after=({after.st_size}, {after.st_mtime_ns})"
                )
        print(f"[win11-vm] Verified {backing_img}, {rom_src.name}, {vars_src.name} are 100% untouched.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify HybridFileVault.exe inside a disposable Windows 11 KVM VM")
    parser.add_argument("--backing-img", default=str(DEFAULT_BACKING_IMG))
    parser.add_argument("--rom", default=str(DEFAULT_ROM))
    parser.add_argument("--vars", default=str(DEFAULT_VARS))
    parser.add_argument("--app-dir", default=str(DEFAULT_APP_DIR))
    parser.add_argument("--out-screenshot", default=str(DEFAULT_OUT_SCREENSHOT))
    parser.add_argument("--extra-screenshot", default="")
    parser.add_argument("--out-json", default=str(DEFAULT_OUT_JSON))
    parser.add_argument("--password", default=os.environ.get("HFV_WIN_VM_PASSWORD", ""))
    parser.add_argument("--boot-timeout", type=int, default=240)
    parser.add_argument("--test-timeout", type=int, default=240)
    parser.add_argument("--keep-temp", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    sys.exit(run_verification(parse_args()))
