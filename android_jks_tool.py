#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Android JKS 签名密钥生成 / 转换工具（仅依赖 Python 标准库 + OpenSSL + keytool）。

功能
----
0. 交互向导：不带任何参数运行脚本时，进入分步问答模式，逐项填写信息完成生成、转换或签名。
1. generate：按用户提供的主体信息，用 OpenSSL 生成 RSA 私钥和自签名 X.509 证书，
   再通过 keytool 封装为标准 JKS 密钥库（可设置独立的密钥库密码与别名密码）。
2. convert ：用“密钥库密码 + 别名密码”读取 JKS，经临时 PKCS#12 桥接后由 OpenSSL
   输出 Android 可直接使用的未加密 PKCS#8 DER 私钥（.pk8）和 PEM 证书（.x509.pem）。
3. sign    ：用 JKS（输入两个密码，可选 Windows DPAPI 记住密码）或 .pk8/.x509.pem
   （免密）给 APK 签名，可选择 v1/v2/v3/v4 签名方案。
4. forget-passwords：删除本机用 DPAPI 保存的 JKS 签名密码。

说明
----
OpenSSL 本身不能写 Java JKS 格式，因此 JKS 的读写由 JDK 自带的 keytool 完成；
密钥、证书、PKCS#12 的生成/解包以及最终 .pk8/.x509.pem 均由 OpenSSL 完成。
APK 签名由 Android SDK Build Tools 的 apksigner 完成。
所有密码只通过隐藏输入或环境变量传入，不出现在命令行参数、输出文件或日志中。

依赖：Python 3.10+、OpenSSL 1.1.1+（建议 3.x）、keytool（JDK 9+，建议 17+）、
      apksigner（Android SDK Build Tools 24.0.3+；建议 30+ 以支持 v3/v4）。

用法示例
--------
  # 0) 分步交互向导（推荐新手；不带任何参数启动）
  python android_jks_tool.py

  # 1) 生成 JKS（未设置环境变量时会隐藏提示输入两个密码）
  python android_jks_tool.py generate -o release.jks --alias release ^
      --cn "Example App" --org "Example Inc." --ou "Mobile" ^
      --locality "Beijing" --state "Beijing" --country CN

  # 非交互方式：两个密码分别放在环境变量中（至少 6 位）
  set ANDROID_JKS_STORE_PASS=StorePass123
  set ANDROID_JKS_KEY_PASS=KeyPass456
  python android_jks_tool.py generate -o release.jks --alias release --cn "Example App" --country CN

  # 2) JKS -> release.pk8 + release.x509.pem
  python android_jks_tool.py convert -k release.jks --alias release --out-dir dist --name release

  # 3) 用 JKS 给 APK 签名（可选 --remember-passwords 在本机记住密码）
  python android_jks_tool.py sign -t jks --key-path release.jks --alias release ^
      --apk app.apk --schemes v1,v2,v3

  # 用 .pk8 / .x509.pem 免密签名
  python android_jks_tool.py sign -t pk8 --key-path release.pk8 ^
      --cert-path release.x509.pem --apk app.apk --schemes v2,v3
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import locale
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable, Optional, Sequence

APP_NAME = "android_jks_tool"
VERSION = "1.2.0"

DEFAULT_STORE_ENV = "ANDROID_JKS_STORE_PASS"
DEFAULT_KEY_ENV = "ANDROID_JKS_KEY_PASS"
OPENSSL_ENV = "ANDROID_JKS_OPENSSL"
KEYTOOL_ENV = "ANDROID_JKS_KEYTOOL"
APKSIGNER_ENV = "ANDROID_JKS_APKSIGNER"

MIN_PASSWORD_LEN = 6
DEFAULT_ALIAS = "android"
DEFAULT_KEY_SIZE = 4096
DEFAULT_VALIDITY_DAYS = 10000
KEY_SIZES = (2048, 3072, 4096)

# 防止别名/输出前缀造成路径穿越或参数歧义。
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# 子进程内部使用的一次性密码环境变量名（值不会出现在 argv 中）。
ENV_SRC_STORE = "_ANDROID_JKS_TOOL_SRC_STORE_PASS"
ENV_SRC_KEY = "_ANDROID_JKS_TOOL_SRC_KEY_PASS"
ENV_TEMP = "_ANDROID_JKS_TOOL_TEMP_PASS"
ENV_DEST_STORE = "_ANDROID_JKS_TOOL_DEST_STORE_PASS"
ENV_DEST_KEY = "_ANDROID_JKS_TOOL_DEST_KEY_PASS"
ENV_APKSIGNER_STORE = "_ANDROID_JKS_TOOL_APKSIGNER_STORE_PASS"
ENV_APKSIGNER_KEY = "_ANDROID_JKS_TOOL_APKSIGNER_KEY_PASS"

# APK 签名方案：v4 会额外生成 .idsig 文件。
SCHEME_CHOICES = ("v1", "v2", "v3", "v4")
PASSWORD_CACHE_VERSION = 1

# 不依赖系统 openssl.cnf，保证不同机器上的扩展与行为一致。
OPENSSL_CONFIG = """\
[ req ]
distinguished_name = req_dn
prompt = no
x509_extensions = v3_android_signing

[ req_dn ]
CN = placeholder

[ v3_android_signing ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


class ToolError(RuntimeError):
    """向用户展示的可预期错误。"""


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _decode_output(raw: bytes) -> str:
    if not raw:
        return ""
    encodings: list[str] = ["utf-8"]
    if os.name == "nt":
        encodings.extend(["mbcs", locale.getpreferredencoding(False)])
    else:
        encodings.append(locale.getpreferredencoding(False))
    for enc in encodings:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    # 去掉会向 stdout/stderr 注入 “Picked up ...” 或额外 JVM 选项的变量。
    for name in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
        env.pop(name, None)
    if os.name == "nt":
        # Git for Windows 的 OpenSSL 是 MSYS2 程序；禁止其把 -subj "/C=CN/..." 当路径转换。
        env["MSYS2_ARG_CONV_EXCL"] = "*"
        env["MSYS_NO_PATHCONV"] = "1"
    return env


def _run(
    cmd: Sequence[object],
    *,
    input_text: Optional[str] = None,
    env_extra: Optional[dict[str, str]] = None,
    timeout: int = 180,
) -> subprocess.CompletedProcess:
    env = _clean_env()
    if env_extra:
        env.update(env_extra)
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    argv = [str(part) for part in cmd]
    if os.name == "nt" and Path(argv[0]).suffix.lower() in (".bat", ".cmd"):
        # Windows 上批处理必须由 cmd.exe 解释执行。
        argv = [os.environ.get("ComSpec", "cmd.exe"), "/d", "/c", *argv]
    try:
        return subprocess.run(
            argv,
            input=None if input_text is None else input_text.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=timeout,
            creationflags=creationflags,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"无法启动程序：{argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"命令执行超时（{timeout} 秒）：{Path(argv[0]).name}") from exc
    except OSError as exc:
        raise ToolError(f"无法启动程序 {argv[0]}：{exc}") from exc


def _require_ok(proc: subprocess.CompletedProcess, label: str) -> subprocess.CompletedProcess:
    if proc.returncode == 0:
        return proc
    detail_parts = []
    err = _decode_output(proc.stderr).strip()
    out = _decode_output(proc.stdout).strip()
    if err:
        detail_parts.append(err)
    if out:
        detail_parts.append(out)
    detail = "\n".join(detail_parts)
    if len(detail) > 4000:
        detail = detail[-4000:]
    msg = f"{label}失败（退出码 {proc.returncode}）"
    if detail:
        msg += f"：\n{detail}"
    raise ToolError(msg)


def _abs_path(raw: str) -> Path:
    return Path(os.path.abspath(os.path.expanduser(raw)))


def _chmod_private_file(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _chmod_private_dir(path: Path) -> None:
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _write_text(path: Path, text: str, encoding: str = "utf-8") -> None:
    with open(path, "w", encoding=encoding, newline="\n") as fh:
        fh.write(text)


# ---------------------------------------------------------------------------
# 工具定位
# ---------------------------------------------------------------------------

def _build_tools_version_key(path: Path) -> tuple[int, ...]:
    match = re.search(r"(\d+(?:\.\d+)*)", path.name)
    if not match:
        return (0,)
    return tuple(int(part) for part in match.group(1).split("."))


def _tool_candidates(kind: str) -> Iterable[Path]:
    if kind == "apksigner":
        sdk_roots = [
            os.environ.get("ANDROID_HOME", ""),
            os.environ.get("ANDROID_SDK_ROOT", ""),
            str(Path.home() / "Android" / "Sdk"),
            str(Path.home() / "AppData" / "Local" / "Android" / "Sdk"),
            r"C:\Android\Sdk",
            r"D:\Android\Sdk",
            r"D:\AndroidSdk",
            "/opt/android-sdk",
            "/usr/lib/android-sdk",
            "/usr/local/share/android-sdk",
        ]
        seen_roots: set[str] = set()
        for root in sdk_roots:
            if not root or root in seen_roots:
                continue
            seen_roots.add(root)
            build_tools = Path(root).expanduser() / "build-tools"
            if not build_tools.is_dir():
                continue
            version_dirs = [p for p in build_tools.iterdir() if p.is_dir()]
            for version_dir in sorted(version_dirs, key=_build_tools_version_key, reverse=True):
                names = ("apksigner.bat", "apksigner") if os.name == "nt" else ("apksigner",)
                for name in names:
                    path = version_dir / name
                    if path.is_file():
                        yield path
        return

    if kind == "keytool":
        java_home = os.environ.get("JAVA_HOME", "").strip()
        if java_home:
            exe = "keytool.exe" if os.name == "nt" else "keytool"
            path = Path(java_home).expanduser() / "bin" / exe
            if path.is_file():
                yield path
    if os.name != "nt":
        return
    pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    system_drive = Path(os.environ.get("SystemDrive", "C:") + "\\")

    if kind == "openssl":
        fixed = [
            pf / "Git" / "usr" / "bin" / "openssl.exe",
            pf / "Git" / "mingw64" / "bin" / "openssl.exe",
            pf / "Git" / "usr" / "local" / "bin" / "openssl.exe",
            local / "Programs" / "Git" / "usr" / "bin" / "openssl.exe",
            local / "Programs" / "Git" / "mingw64" / "bin" / "openssl.exe",
            pf / "OpenSSL-Win64" / "bin" / "openssl.exe",
            pf / "OpenSSL-Win32" / "bin" / "openssl.exe",
            system_drive / "OpenSSL-Win64" / "bin" / "openssl.exe",
            pf86 / "OpenSSL-Win32" / "bin" / "openssl.exe",
        ]
        for path in fixed:
            if path.is_file():
                yield path
        return

    # keytool
    fixed = [
        pf / "Android" / "Android Studio" / "jbr" / "bin" / "keytool.exe",
        local / "Programs" / "Android Studio" / "jbr" / "bin" / "keytool.exe",
        pf / "Android" / "Android Studio Preview" / "jbr" / "bin" / "keytool.exe",
    ]
    for path in fixed:
        if path.is_file():
            yield path

    glob_roots = [
        pf / "Java",
        pf / "Eclipse Adoptium",
        pf / "Eclipse Foundation",
        pf / "Microsoft",
        pf / "Zulu",
        pf / "BellSoft",
        pf / "Amazon Corretto",
        pf / "Android" / "Android Studio" / "jbr",
        local / "Programs" / "Eclipse Adoptium",
    ]
    for root in glob_roots:
        if not root.is_dir():
            continue
        patterns = ["jdk*/bin/keytool.exe", "*/bin/keytool.exe"] if root.name != "jbr" else ["bin/keytool.exe"]
        for pattern in patterns:
            for path in sorted(root.glob(pattern), reverse=True):
                if path.is_file():
                    yield path


def _locate_tool(
    explicit: Optional[str],
    env_name: str,
    which_name: str,
    kind: str,
    option_name: str,
    label: str,
) -> str:
    def resolve(raw: str) -> Optional[str]:
        candidate = Path(raw).expanduser()
        if candidate.is_file():
            return str(candidate if candidate.is_absolute() else _abs_path(str(candidate)))
        found = shutil.which(raw)
        return found

    if explicit:
        resolved = resolve(explicit)
        if resolved:
            return resolved
        raise ToolError(f"找不到{label}：{explicit}（请用 {option_name} 指定可执行文件完整路径）")

    env_value = os.environ.get(env_name, "").strip()
    if env_value:
        resolved = resolve(env_value)
        if resolved:
            return resolved
        raise ToolError(f"环境变量 {env_name} 指向的{label}不存在：{env_value}")

    found = shutil.which(which_name)
    if found:
        return found

    for path in _tool_candidates(kind):
        return str(path)

    raise ToolError(
        f"未找到{label}。请先安装并加入 PATH，或用 {option_name} 指定完整路径"
        f"（也可设置环境变量 {env_name}）。"
    )


def _locate_openssl(explicit: Optional[str]) -> str:
    return _locate_tool(explicit, OPENSSL_ENV, "openssl", "openssl", "--openssl", "OpenSSL")


def _locate_keytool(explicit: Optional[str]) -> str:
    return _locate_tool(explicit, KEYTOOL_ENV, "keytool", "keytool", "--keytool", "keytool（JDK）")


def _locate_apksigner(explicit: Optional[str]) -> str:
    return _locate_tool(explicit, APKSIGNER_ENV, "apksigner", "apksigner", "--apksigner", "apksigner（Android SDK Build Tools）")


# ---------------------------------------------------------------------------
# 参数校验与密码输入
# ---------------------------------------------------------------------------

def _clean_dn_value(value: Optional[str], label: str, max_len: int, *, required: bool = False) -> Optional[str]:
    if value is None:
        if required:
            raise ToolError(f"缺少{label}")
        return None
    cleaned = value.strip()
    if not cleaned:
        if required:
            raise ToolError(f"{label}不能为空")
        return None
    if len(cleaned) > max_len:
        raise ToolError(f"{label}过长（最多 {max_len} 个字符）")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ToolError(f"{label}不能包含控制字符或换行")
    return cleaned


def _escape_subject_value(value: str) -> str:
    """转义 OpenSSL `-subj /type=value/...` 中的分隔符。"""
    escaped: list[str] = []
    for index, ch in enumerate(value):
        if ch in "\\/+=#":
            escaped.append("\\")
        elif ch == " " and (index == 0 or index == len(value) - 1):
            escaped.append("\\")
        escaped.append(ch)
    return "".join(escaped)


def _normalize_country(value: Optional[str]) -> Optional[str]:
    country = _clean_dn_value(value, "C（Country）", 2)
    if country is None:
        return None
    if len(country) != 2 or not country.isascii() or not country.isalpha():
        raise ToolError("C（Country）必须是两个字母的国家/地区代码，例如 CN、US")
    return country.upper()


def _build_subject(args: argparse.Namespace) -> str:
    cn = _clean_dn_value(args.cn, "CN（Common Name）", 64, required=True)
    org = _clean_dn_value(args.org, "O（Organization）", 64)
    ou = _clean_dn_value(args.ou, "OU（Organizational Unit）", 64)
    locality = _clean_dn_value(args.locality, "L（Locality）", 64)
    state = _clean_dn_value(args.state, "ST（State/Province）", 64)
    country = _normalize_country(args.country)

    parts = [
        ("C", country),
        ("ST", state),
        ("L", locality),
        ("O", org),
        ("OU", ou),
        ("CN", cn),
    ]
    return "".join(
        "/" + key + "=" + _escape_subject_value(value)
        for key, value in parts
        if value is not None
    )


def _normalize_new_alias(raw: Optional[str]) -> str:
    alias = (raw or "").strip()
    if not alias:
        raise ToolError("别名不能为空")
    if not ALIAS_RE.fullmatch(alias):
        raise ToolError("别名只能由字母、数字、点、下划线和连字符组成，以字母或数字开头，总长不超过 64")
    # JKS 的别名不区分大小写，keytool 内部按小写保存。
    return alias.lower()


def _clean_existing_alias(raw: Optional[str]) -> str:
    """读取已有 JKS 时允许任意可用别名（包括空格、中文等），由 keytool 自行匹配。"""
    alias = raw if raw is not None else ""
    if not alias.strip():
        raise ToolError("别名不能为空")
    if len(alias) > 256:
        raise ToolError("别名过长（最多 256 个字符）")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in alias):
        raise ToolError("别名不能包含控制字符或换行")
    return alias


def _normalize_prefix(raw: Optional[str]) -> str:
    prefix = (raw or "").strip()
    if not prefix:
        raise ToolError("输出文件名前缀不能为空")
    if not NAME_RE.fullmatch(prefix):
        raise ToolError("输出文件名前缀只能由字母、数字、点、下划线和连字符组成，以字母或数字开头，总长不超过 64")
    return prefix


def _validate_password(password: str, label: str) -> None:
    if not password:
        raise ToolError(f"{label}不能为空")
    if len(password) < MIN_PASSWORD_LEN:
        raise ToolError(f"{label}至少需要 {MIN_PASSWORD_LEN} 个字符（keytool 的强制要求）")
    if any(ch in password for ch in ("\x00", "\r", "\n")):
        raise ToolError(f"{label}不能包含空字符或换行")


def _prompt_password_interactive(
    label: str,
    *,
    confirm: bool,
    reuse_password: Optional[str] = None,
) -> str:
    """隐藏回显地提示输入密码；reuse_password 不为 None 时允许直接回车复用。"""
    hint = f"请输入{label}（至少 {MIN_PASSWORD_LEN} 位，输入不回显"
    if reuse_password is not None:
        hint += "；直接回车表示与密钥库密码相同"
    hint += "）: "
    while True:
        try:
            password = getpass.getpass(hint)
        except EOFError as exc:
            raise ToolError("已取消输入（输入流结束）") from exc
        if not password and reuse_password is not None:
            return reuse_password
        if len(password) < MIN_PASSWORD_LEN:
            print(f"  {label}至少需要 {MIN_PASSWORD_LEN} 个字符，请重试。", file=sys.stderr)
            continue
        if any(ch in password for ch in ("\x00", "\r", "\n")):
            print(f"  {label}不能包含换行或控制字符，请重试。", file=sys.stderr)
            continue
        if confirm:
            try:
                again = getpass.getpass(f"请再次输入{label}: ")
            except EOFError as exc:
                raise ToolError("已取消输入（输入流结束）") from exc
            if again != password:
                print("  两次输入不一致，请重试。", file=sys.stderr)
                continue
        return password


def _resolve_password(
    label: str,
    explicit_env: Optional[str],
    default_env: str,
    option_name: str,
    *,
    confirm: bool,
    reuse_password: Optional[str] = None,
) -> str:
    """从指定环境变量、默认环境变量或交互式隐藏输入取得密码。"""
    use_env = explicit_env is not None or default_env in os.environ
    if use_env:
        var = explicit_env if explicit_env is not None else default_env
        if var not in os.environ:
            raise ToolError(f"环境变量 {var} 不存在（由 {option_name} 指定），无法读取{label}")
        password = os.environ[var]
        _validate_password(password, label)
        return password

    if not sys.stdin.isatty():
        raise ToolError(
            f"未提供{label}。非交互环境请设置环境变量 {default_env}，"
            f"或用 {option_name} 指定保存密码的环境变量名。"
        )

    return _prompt_password_interactive(label, confirm=confirm, reuse_password=reuse_password)


def _resolve_passwords_generate(args: argparse.Namespace) -> tuple[str, str]:
    store_pw = _resolve_password(
        "密钥库密码（storepass）",
        args.store_pass_env,
        DEFAULT_STORE_ENV,
        "--store-pass-env",
        confirm=True,
    )
    key_pw = _resolve_password(
        "密钥别名密码（keypass）",
        args.key_pass_env,
        DEFAULT_KEY_ENV,
        "--key-pass-env",
        confirm=True,
        reuse_password=store_pw,
    )
    return store_pw, key_pw


def _resolve_passwords_convert(args: argparse.Namespace) -> tuple[str, str]:
    store_pw = _resolve_password(
        "密钥库密码（storepass）",
        args.store_pass_env,
        DEFAULT_STORE_ENV,
        "--store-pass-env",
        confirm=False,
    )
    key_pw = _resolve_password(
        "密钥别名密码（keypass）",
        args.key_pass_env,
        DEFAULT_KEY_ENV,
        "--key-pass-env",
        confirm=False,
        reuse_password=store_pw,
    )
    return store_pw, key_pw


def _resolve_passwords_sign(args: argparse.Namespace) -> tuple[str, str]:
    store_pw = _resolve_password(
        "密钥库密码（storepass）",
        args.store_pass_env,
        DEFAULT_STORE_ENV,
        "--store-pass-env",
        confirm=False,
    )
    key_pw = _resolve_password(
        "密钥别名密码（keypass）",
        args.key_pass_env,
        DEFAULT_KEY_ENV,
        "--key-pass-env",
        confirm=False,
        reuse_password=store_pw,
    )
    return store_pw, key_pw


# ---------------------------------------------------------------------------
# 本机密码缓存（Windows DPAPI，仅存密文）
# ---------------------------------------------------------------------------

def _password_cache_file() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home())
    return Path(base).expanduser() / "android_jks_tool" / "passwords.json"


def _password_entry_id(keystore: Path, alias: str) -> str:
    canonical = os.path.normcase(os.path.realpath(str(keystore)))
    payload = f"{APP_NAME}:v{PASSWORD_CACHE_VERSION}:{canonical}:{alias.lower()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _ensure_password_cache_supported() -> None:
    if os.name != "nt":
        raise ToolError("记住密码当前仅支持 Windows（DPAPI）。请改用环境变量或每次输入。")


def _dpapi_protect(data: bytes) -> str:
    if os.name != "nt":
        raise ToolError("记住密码当前仅支持 Windows（DPAPI）。")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    entropy = b"android_jks_tool:password-cache:v1"
    data_buf = ctypes.create_string_buffer(data, len(data))
    entropy_buf = ctypes.create_string_buffer(entropy, len(entropy))
    blob_in = DATA_BLOB(len(data), ctypes.cast(data_buf, ctypes.POINTER(ctypes.c_char)))
    blob_entropy = DATA_BLOB(len(entropy), ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        None,
        ctypes.byref(blob_entropy),
        None,
        None,
        0x1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(blob_out),
    )
    if not ok:
        raise ToolError(f"Windows DPAPI 加密失败（错误码 {ctypes.GetLastError()}）")
    try:
        protected = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return base64.b64encode(protected).decode("ascii")
    finally:
        ctypes.windll.kernel32.LocalFree(
            ctypes.c_void_p(ctypes.cast(blob_out.pbData, ctypes.c_void_p).value)
        )


def _dpapi_unprotect(encoded: str) -> str:
    if os.name != "nt":
        raise ToolError("本机保存的密码只能在 Windows 上读取。")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    try:
        encrypted = base64.b64decode(encoded, validate=True)
    except Exception as exc:
        raise ToolError("本机密码缓存中的密文无效") from exc
    entropy = b"android_jks_tool:password-cache:v1"
    data_buf = ctypes.create_string_buffer(encrypted, len(encrypted))
    entropy_buf = ctypes.create_string_buffer(entropy, len(entropy))
    blob_in = DATA_BLOB(len(encrypted), ctypes.cast(data_buf, ctypes.POINTER(ctypes.c_char)))
    blob_entropy = DATA_BLOB(len(entropy), ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        ctypes.byref(blob_entropy),
        None,
        None,
        0x1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(blob_out),
    )
    if not ok:
        raise ToolError("无法解密本机保存的密码（可能来自其他 Windows 用户或已损坏）")
    try:
        raw = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return raw.decode("utf-8")
    finally:
        ctypes.windll.kernel32.LocalFree(
            ctypes.c_void_p(ctypes.cast(blob_out.pbData, ctypes.c_void_p).value)
        )


def _read_password_cache() -> dict:
    path = _password_cache_file()
    if not path.exists():
        return {"version": PASSWORD_CACHE_VERSION, "entries": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ToolError(f"本机密码缓存损坏：{path}（{exc}）") from exc
    if (
        not isinstance(data, dict)
        or data.get("version") != PASSWORD_CACHE_VERSION
        or not isinstance(data.get("entries"), dict)
    ):
        raise ToolError(f"本机密码缓存格式不支持：{path}。请删除该文件后重新保存。")
    return data


def _write_password_cache(data: dict) -> Path:
    path = _password_cache_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _chmod_private_dir(path.parent)
        tmp = path.with_name(path.name + ".tmp")
        _write_text(
            tmp,
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        _chmod_private_file(tmp)
        os.replace(tmp, path)
        _chmod_private_file(path)
    except OSError as exc:
        raise ToolError(f"无法写入本机密码缓存：{exc}") from exc
    return path


def _save_jks_passwords(keystore: Path, alias: str, store_pw: str, key_pw: str) -> Path:
    _ensure_password_cache_supported()
    _validate_password(store_pw, "密钥库密码")
    _validate_password(key_pw, "密钥别名密码")
    data = _read_password_cache()
    entry_id = _password_entry_id(keystore, alias)
    data.setdefault("version", PASSWORD_CACHE_VERSION)
    data.setdefault("entries", {})[entry_id] = {
        "store_password": _dpapi_protect(store_pw.encode("utf-8")),
        "key_password": _dpapi_protect(key_pw.encode("utf-8")),
    }
    return _write_password_cache(data)


def _load_saved_jks_passwords(keystore: Path, alias: str) -> Optional[tuple[str, str]]:
    data = _read_password_cache()
    entry = data.get("entries", {}).get(_password_entry_id(keystore, alias))
    if not entry:
        return None
    try:
        store_pw = _dpapi_unprotect(entry["store_password"])
        key_pw = _dpapi_unprotect(entry["key_password"])
    except KeyError as exc:
        raise ToolError("本机密码缓存条目不完整") from exc
    _validate_password(store_pw, "已保存的密钥库密码")
    _validate_password(key_pw, "已保存的密钥别名密码")
    return store_pw, key_pw


def _forget_saved_jks_passwords(keystore: Path, alias: str) -> bool:
    data = _read_password_cache()
    entries = data.setdefault("entries", {})
    entry_id = _password_entry_id(keystore, alias)
    if entry_id not in entries:
        return False
    del entries[entry_id]
    _write_password_cache(data)
    return True


# ---------------------------------------------------------------------------
# APK 签名
# ---------------------------------------------------------------------------

def _normalize_schemes(raw: str) -> list[str]:
    parts = [part.strip().lower() for part in re.split(r"[,\s]+", raw.strip()) if part.strip()]
    if not parts:
        raise ToolError("签名方案不能为空")
    invalid = sorted({part for part in parts if part not in SCHEME_CHOICES})
    if invalid:
        raise ToolError(
            "签名方案仅支持：v1、v2、v3、v4；收到："
            + ", ".join(invalid)
        )
    return list(dict.fromkeys(parts))


def _default_signed_apk(apk: Path) -> Path:
    stem = apk.stem
    if stem.lower().endswith("-unsigned"):
        stem = stem[: -len("-unsigned")]
    return apk.with_name(f"{stem}-signed.apk")


def _sign_command(
    args: argparse.Namespace,
    *,
    passwords: Optional[tuple[str, str]] = None,
) -> int:
    apk = _abs_path(args.apk)
    if not apk.is_file():
        raise ToolError(f"待签名 APK 不存在：{apk}")

    key_path = _abs_path(args.key_path)
    if not key_path.is_file():
        raise ToolError(f"签名密钥文件不存在：{key_path}")

    schemes = _normalize_schemes(args.schemes)

    if args.min_sdk_version is not None and args.min_sdk_version < 1:
        raise ToolError("--min-sdk-version 必须大于 0")
    if args.max_sdk_version is not None and args.max_sdk_version < 1:
        raise ToolError("--max-sdk-version 必须大于 0")
    if (
        args.min_sdk_version is not None
        and args.max_sdk_version is not None
        and args.min_sdk_version > args.max_sdk_version
    ):
        raise ToolError("--min-sdk-version 不能大于 --max-sdk-version")

    cert_path: Optional[Path] = None
    alias: Optional[str] = None
    store_pw: Optional[str] = None
    key_pw: Optional[str] = None

    if args.key_type == "jks":
        if not args.alias:
            raise ToolError("JKS 签名必须提供 --alias（密钥别名）")
        if args.cert_path:
            raise ToolError("JKS 签名不需要 --cert-path")
        if args.use_saved_passwords and args.remember_passwords:
            raise ToolError("--use-saved-passwords 和 --remember-passwords 不能同时使用")
        if args.remember_passwords:
            _ensure_password_cache_supported()
        alias = _clean_existing_alias(args.alias)

        if args.use_saved_passwords:
            saved = _load_saved_jks_passwords(key_path, alias)
            if saved is None:
                raise ToolError(
                    "未找到本机保存的密码。可先带 --remember-passwords 成功签名一次，"
                    "或改用环境变量 / 交互输入。"
                )
            store_pw, key_pw = saved
        elif passwords is not None:
            store_pw, key_pw = passwords
        else:
            store_pw, key_pw = _resolve_passwords_sign(args)
    else:
        if not args.cert_path:
            raise ToolError("PKCS#8 签名必须提供 --cert-path（X.509 证书路径）")
        if args.alias:
            raise ToolError("PKCS#8 签名不需要 --alias")
        if args.remember_passwords or args.use_saved_passwords:
            raise ToolError("PKCS#8 签名不需要密码，也不支持记住密码")
        if args.store_pass_env or args.key_pass_env:
            raise ToolError("PKCS#8 签名不需要密码环境变量")
        cert_path = _abs_path(args.cert_path)
        if not cert_path.is_file():
            raise ToolError(f"X.509 证书文件不存在：{cert_path}")

    out = _abs_path(args.out) if args.out else _default_signed_apk(apk)
    if out.exists() and out.is_dir():
        raise ToolError(f"输出路径是目录，无法写入 APK：{out}")
    if out.exists() and not args.force:
        raise ToolError(f"目标 APK 已存在：{out}（确认覆盖请加 --force）")

    apksigner = _locate_apksigner(args.apksigner)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ToolError(f"无法创建输出目录 {out.parent}：{exc}") from exc

    temp_root = tempfile.TemporaryDirectory(prefix=".android_jks_sign_", dir=str(out.parent))
    with temp_root as temp_name:
        td = Path(temp_name)
        _chmod_private_dir(td)
        temp_out = td / out.name
        temp_idsig = Path(str(temp_out) + ".idsig")

        cmd = [apksigner, "sign"]
        if args.min_sdk_version is not None:
            cmd += ["--min-sdk-version", str(args.min_sdk_version)]
        if args.max_sdk_version is not None:
            cmd += ["--max-sdk-version", str(args.max_sdk_version)]
        for scheme in SCHEME_CHOICES:
            cmd += [f"--{scheme}-signing-enabled", "true" if scheme in schemes else "false"]

        env_extra: Optional[dict[str, str]] = None
        if args.key_type == "jks":
            assert alias is not None
            assert store_pw is not None and key_pw is not None
            cmd += [
                "--ks", str(key_path),
                "--ks-type", "JKS",
                "--ks-key-alias", alias,
                "--ks-pass", f"env:{ENV_APKSIGNER_STORE}",
                "--key-pass", f"env:{ENV_APKSIGNER_KEY}",
            ]
            env_extra = {
                ENV_APKSIGNER_STORE: store_pw,
                ENV_APKSIGNER_KEY: key_pw,
            }
        else:
            assert cert_path is not None
            cmd += ["--key", str(key_path), "--cert", str(cert_path)]

        cmd += ["--out", str(temp_out), str(apk)]
        proc = _run(cmd, env_extra=env_extra)
        _require_ok(proc, "apksigner 签名")
        if not temp_out.is_file() or temp_out.stat().st_size == 0:
            raise ToolError("apksigner 未生成签名 APK")

        verify_cmd = [apksigner, "verify", "--print-certs", "--verbose"]
        if 'v4' in schemes:
            if not temp_idsig.is_file():
                raise ToolError('apksigner 未生成 v4 签名文件 .idsig')
            verify_cmd += ['--v4-signature-file', str(temp_idsig)]
        if args.min_sdk_version is not None:
            verify_cmd += ["--min-sdk-version", str(args.min_sdk_version)]
        if args.max_sdk_version is not None:
            verify_cmd += ["--max-sdk-version", str(args.max_sdk_version)]
        verify_cmd.append(str(temp_out))
        proc = _run(verify_cmd)
        _require_ok(proc, "apksigner verify 校验签名")
        verify_output = _decode_output(proc.stdout).strip()

        try:
            os.replace(temp_out, out)
        except OSError as exc:
            raise ToolError(f"无法写入输出 APK：{out}（{exc}）") from exc

        idsig_dst = Path(str(out) + ".idsig")
        idsig_moved = False
        if temp_idsig.exists():
            try:
                os.replace(temp_idsig, idsig_dst)
                idsig_moved = True
            except OSError as exc:
                print(f"[警告] 无法移动 v4 签名文件 .idsig：{exc}", file=sys.stderr)

    if args.key_type == "jks" and args.remember_passwords:
        try:
            assert store_pw is not None and key_pw is not None
            cache_path = _save_jks_passwords(key_path, alias, store_pw, key_pw)
        except ToolError as exc:
            print(f"[警告] 签名成功，但未能记住密码：{exc}", file=sys.stderr)
        else:
            print(f"已用 Windows DPAPI 保存 JKS 密码：{cache_path}")

    print("APK 签名成功")
    print(f"  输出 APK  : {out}")
    print(f"  密钥类型  : {args.key_type.upper()}")
    if args.key_type == "jks":
        print(f"  JKS       : {key_path}")
        print(f"  别名      : {alias}")
    else:
        print(f"  PKCS#8    : {key_path}")
        print(f"  X.509     : {cert_path}")
    print(f"  签名方案  : {', '.join(schemes)}")
    if idsig_moved:
        print(f"  v4 签名   : {idsig_dst}")
    if verify_output:
        print("  证书信息  :")
        for line in verify_output.splitlines():
            print(f"    {line}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    return _sign_command(args)


def cmd_forget_passwords(args: argparse.Namespace) -> int:
    if args.all:
        path = _password_cache_file()
        if path.exists():
            try:
                path.unlink()
            except OSError as exc:
                raise ToolError(f"无法删除本机密码缓存：{path}（{exc}）") from exc
            print(f"已删除全部本机保存密码：{path}")
        else:
            print("当前没有本机保存密码。")
        return 0

    if not args.keystore or not args.alias:
        raise ToolError("请提供 --keystore 和 --alias，或使用 --all 删除全部保存密码")
    keystore = _abs_path(args.keystore)
    alias = _clean_existing_alias(args.alias)
    if _forget_saved_jks_passwords(keystore, alias):
        print("已删除该 JKS/别名保存的密码。")
    else:
        print("未找到匹配的本机保存密码。")
    return 0


# ---------------------------------------------------------------------------
# OpenSSL / keytool 核心步骤
# ---------------------------------------------------------------------------

def _extract_pem_block(path: Path, kind: str) -> Optional[str]:
    text = path.read_text(encoding="ascii", errors="replace")
    if kind == "CERTIFICATE":
        pattern = re.compile(r"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.S)
    else:
        pattern = re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s+.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.S,
        )
    match = pattern.search(text)
    if not match:
        return None
    return match.group(0).strip() + "\n"


def _openssl_x509_to_der(openssl: str, cert_pem: Path) -> bytes:
    proc = _run([openssl, "x509", "-in", str(cert_pem), "-outform", "DER"])
    _require_ok(proc, "OpenSSL 解析 X.509 证书")
    if not proc.stdout:
        raise ToolError("OpenSSL 未输出证书 DER 数据")
    return proc.stdout


def _cert_summary(openssl: str, cert_pem: Path) -> str:
    proc = _run(
        [
            openssl, "x509", "-in", str(cert_pem), "-noout",
            "-subject", "-issuer", "-serial", "-dates",
            "-fingerprint", "-sha256", "-nameopt", "oneline,-esc_msb",
        ]
    )
    _require_ok(proc, "OpenSSL 读取证书信息")
    return _decode_output(proc.stdout).strip()


def _convert_core(
    keystore: Path,
    alias: str,
    store_pw: str,
    key_pw: str,
    openssl: str,
    keytool: str,
    out_pk8: Path,
    out_cert: Path,
    workdir: Path,
) -> None:
    """把 JKS 条目转换为未加密 PKCS#8 DER 私钥与 PEM 证书，并校验二者匹配。"""
    workdir.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(workdir)

    bridge_pw = secrets.token_hex(24)
    bridge = workdir / "bridge.p12"

    # 1) keytool：JKS -> 临时 PKCS#12（桥接用，密码为随机一次性密码）。
    proc = _run(
        [
            keytool, "-importkeystore", "-noprompt",
            "-srckeystore", str(keystore),
            "-srcstoretype", "JKS",
            "-srcalias", alias,
            "-srcstorepass:env", ENV_SRC_STORE,
            "-srckeypass:env", ENV_SRC_KEY,
            "-destkeystore", str(bridge),
            "-deststoretype", "PKCS12",
            "-destalias", alias,
            "-deststorepass:env", ENV_TEMP,
            "-destkeypass:env", ENV_TEMP,
        ],
        env_extra={
            ENV_SRC_STORE: store_pw,
            ENV_SRC_KEY: key_pw,
            ENV_TEMP: bridge_pw,
        },
    )
    _require_ok(proc, "keytool 读取 JKS 并生成临时 PKCS#12（请检查别名、密钥库密码、别名密码）")
    if not bridge.is_file() or bridge.stat().st_size == 0:
        raise ToolError("keytool 未生成临时 PKCS#12 文件")

    # 2) OpenSSL：从临时 PKCS#12 解出证书并规范化为纯 PEM 的 .x509.pem。
    cert_bag = workdir / "cert.bag.pem"
    proc = _run(
        [
            openssl, "pkcs12", "-in", str(bridge), "-passin", "stdin",
            "-clcerts", "-nokeys", "-out", str(cert_bag),
        ],
        input_text=bridge_pw + "\n",
    )
    _require_ok(proc, "OpenSSL 从临时 PKCS#12 导出证书")
    cert_block = _extract_pem_block(cert_bag, "CERTIFICATE")
    if not cert_block:
        raise ToolError("未能从临时 PKCS#12 中提取 X.509 证书")
    cert_clean = workdir / "cert.clean.pem"
    _write_text(cert_clean, cert_block, encoding="ascii")
    proc = _run(
        [
            openssl, "x509", "-in", str(cert_clean),
            "-out", str(out_cert), "-outform", "PEM",
        ]
    )
    _require_ok(proc, "OpenSSL 输出 X.509 PEM 证书")
    if not out_cert.is_file() or out_cert.stat().st_size == 0:
        raise ToolError("OpenSSL 未生成证书文件")
    with open(out_cert, "r", encoding="ascii", errors="replace") as fh:
        cert_text = fh.read()
    if not cert_text.startswith("-----BEGIN CERTIFICATE-----"):
        raise ToolError("生成的 .x509.pem 不是标准 PEM 证书")

    # 3) OpenSSL：解出未加密私钥并转为未加密 PKCS#8 DER 的 .pk8。
    key_bag = workdir / "key.bag.pem"
    proc = _run(
        [
            openssl, "pkcs12", "-in", str(bridge), "-passin", "stdin",
            "-nocerts", "-nodes", "-out", str(key_bag),
        ],
        input_text=bridge_pw + "\n",
    )
    _require_ok(proc, "OpenSSL 从临时 PKCS#12 导出私钥")
    key_block = _extract_pem_block(key_bag, "PRIVATE KEY")
    if not key_block:
        raise ToolError("未能从临时 PKCS#12 中提取私钥")
    key_clean = workdir / "key.clean.pem"
    _write_text(key_clean, key_block, encoding="ascii")
    _chmod_private_file(key_clean)
    proc = _run(
        [
            openssl, "pkcs8", "-topk8", "-nocrypt",
            "-in", str(key_clean), "-outform", "DER", "-out", str(out_pk8),
        ]
    )
    _require_ok(proc, "OpenSSL 输出未加密 PKCS#8 DER 私钥")
    if not out_pk8.is_file() or out_pk8.stat().st_size == 0:
        raise ToolError("OpenSSL 未生成 .pk8 文件")
    _chmod_private_file(out_pk8)

    # 4) 校验：两个输出都能被 OpenSSL 读取，且公钥完全一致。
    key_pub_der = workdir / "key.pub.der"
    cert_pub_pem = workdir / "cert.pub.pem"
    cert_pub_der = workdir / "cert.pub.der"
    proc = _run(
        [
            openssl, "pkey", "-inform", "DER", "-in", str(out_pk8),
            "-pubout", "-outform", "DER", "-out", str(key_pub_der),
        ]
    )
    _require_ok(proc, "OpenSSL 校验 .pk8 私钥")
    proc = _run(
        [
            openssl, "x509", "-in", str(out_cert),
            "-pubkey", "-noout", "-out", str(cert_pub_pem),
        ]
    )
    _require_ok(proc, "OpenSSL 读取 .x509.pem 公钥")
    proc = _run(
        [
            openssl, "pkey", "-pubin", "-in", str(cert_pub_pem),
            "-outform", "DER", "-out", str(cert_pub_der),
        ]
    )
    _require_ok(proc, "OpenSSL 规范化证书公钥")
    if key_pub_der.read_bytes() != cert_pub_der.read_bytes():
        raise ToolError("校验失败：导出的私钥与证书不匹配")
    _chmod_private_file(out_pk8)


# ---------------------------------------------------------------------------
# 子命令实现
# ---------------------------------------------------------------------------

def _generate_command(
    args: argparse.Namespace,
    *,
    passwords: Optional[tuple[str, str]] = None,
) -> int:
    alias = _normalize_new_alias(args.alias)
    if args.key_size not in KEY_SIZES:
        raise ToolError(f"RSA 密钥长度仅支持：{', '.join(str(x) for x in KEY_SIZES)}")
    if args.validity_days < 1 or args.validity_days > 36500:
        raise ToolError("有效期天数必须在 1 到 36500 之间")
    subject = _build_subject(args)

    target = _abs_path(args.output)
    if target.exists() and target.is_dir():
        raise ToolError(f"输出路径是目录，无法写入 JKS：{target}")
    if target.exists() and not args.force:
        raise ToolError(f"目标 JKS 已存在：{target}（确认覆盖请加 --force）")

    openssl = _locate_openssl(args.openssl)
    keytool = _locate_keytool(args.keytool)
    if passwords is None:
        store_pw, key_pw = _resolve_passwords_generate(args)
    else:
        store_pw, key_pw = passwords

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ToolError(f"无法创建输出目录 {target.parent}：{exc}") from exc

    temp_root = tempfile.TemporaryDirectory(prefix=".android_jks_gen_", dir=str(target.parent))
    with temp_root as temp_name:
        td = Path(temp_name)
        _chmod_private_dir(td)
        key_pem = td / "key.pem"
        cert_pem = td / "cert.pem"
        openssl_cfg = td / "openssl.cnf"
        bridge = td / "bridge.p12"
        stage_jks = td / "release.jks"

        # 1) OpenSSL：生成 RSA 私钥。
        proc = _run(
            [
                openssl, "genpkey", "-algorithm", "RSA",
                "-pkeyopt", f"rsa_keygen_bits:{args.key_size}",
                "-out", str(key_pem),
            ]
        )
        _require_ok(proc, f"OpenSSL 生成 {args.key_size} 位 RSA 私钥")
        if not key_pem.is_file() or key_pem.stat().st_size == 0:
            raise ToolError("OpenSSL 未生成私钥文件")
        _chmod_private_file(key_pem)

        # 2) OpenSSL：按用户主体信息签发自签名 X.509 证书。
        _write_text(openssl_cfg, OPENSSL_CONFIG, encoding="ascii")
        proc = _run(
            [
                openssl, "req", "-new", "-x509", "-sha256",
                "-days", str(args.validity_days),
                "-key", str(key_pem),
                "-config", str(openssl_cfg),
                "-extensions", "v3_android_signing",
                "-subj", subject,
                "-utf8",
                "-out", str(cert_pem),
            ]
        )
        _require_ok(proc, "OpenSSL 生成自签名 X.509 证书")
        if not cert_pem.is_file() or cert_pem.stat().st_size == 0:
            raise ToolError("OpenSSL 未生成证书文件")

        # 3) OpenSSL：把私钥和证书打成临时 PKCS#12。
        bridge_pw = secrets.token_hex(24)
        proc = _run(
            [
                openssl, "pkcs12", "-export",
                "-in", str(cert_pem), "-inkey", str(key_pem),
                "-name", alias,
                "-out", str(bridge),
                "-passout", "stdin",
            ],
            input_text=bridge_pw + "\n",
        )
        _require_ok(proc, "OpenSSL 生成临时 PKCS#12")
        if not bridge.is_file() or bridge.stat().st_size == 0:
            raise ToolError("OpenSSL 未生成临时 PKCS#12 文件")

        # 4) keytool：把 PKCS#12 导入为 JKS，并设置用户的两个密码。
        proc = _run(
            [
                keytool, "-importkeystore", "-noprompt",
                "-srckeystore", str(bridge),
                "-srcstoretype", "PKCS12",
                "-srcalias", alias,
                "-srcstorepass:env", ENV_TEMP,
                "-srckeypass:env", ENV_TEMP,
                "-destkeystore", str(stage_jks),
                "-deststoretype", "JKS",
                "-destalias", alias,
                "-deststorepass:env", ENV_DEST_STORE,
                "-destkeypass:env", ENV_DEST_KEY,
            ],
            env_extra={
                ENV_TEMP: bridge_pw,
                ENV_DEST_STORE: store_pw,
                ENV_DEST_KEY: key_pw,
            },
        )
        _require_ok(proc, "keytool 将临时 PKCS#12 导入为 JKS")
        if not stage_jks.is_file() or stage_jks.stat().st_size == 0:
            raise ToolError("keytool 未生成 JKS 文件")
        _chmod_private_file(stage_jks)

        # 5) 端到端回读校验：用生成的两个密码和别名把 JKS 再转一次，确保可用。
        verify_dir = td / "verify"
        verify_dir.mkdir()
        verify_pk8 = verify_dir / "verify.pk8"
        verify_cert = verify_dir / "verify.x509.pem"
        _convert_core(
            stage_jks, alias, store_pw, key_pw,
            openssl, keytool, verify_pk8, verify_cert, verify_dir / "work",
        )
        if _openssl_x509_to_der(openssl, cert_pem) != _openssl_x509_to_der(openssl, verify_cert):
            raise ToolError("回读校验失败：JKS 中的证书与 OpenSSL 生成的原始证书不一致")

        # 6) 所有校验通过后，原子替换到最终路径。
        try:
            os.replace(stage_jks, target)
        except OSError as exc:
            raise ToolError(f"无法写入目标 JKS：{target}（{exc}）") from exc

        summary = _cert_summary(openssl, cert_pem)

    print("JKS 签名密钥生成成功")
    print(f"  密钥库路径 : {target}")
    print(f"  别名       : {alias}")
    print(f"  密钥算法   : RSA {args.key_size} 位 / SHA-256")
    print(f"  有效期     : {args.validity_days} 天")
    print("  证书信息   :")
    for line in summary.splitlines():
        print(f"    {line}")
    print("  提示       : .jks 已做端到端回读校验；两个密码不会保存在任何输出文件中，请妥善保管。")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    return _generate_command(args)


def _convert_command(
    args: argparse.Namespace,
    *,
    passwords: Optional[tuple[str, str]] = None,
) -> int:
    alias = _clean_existing_alias(args.alias)
    if args.name is not None:
        prefix = _normalize_prefix(args.name)
    elif NAME_RE.fullmatch(alias):
        prefix = alias.lower()
    else:
        raise ToolError("该别名包含不能直接用作文件名的字符，请用 --name 指定输出文件名前缀（例如 --name release）")

    keystore = _abs_path(args.keystore)
    if not keystore.is_file():
        raise ToolError(f"JKS 文件不存在：{keystore}")

    out_dir = _abs_path(args.out_dir)
    if out_dir.exists() and not out_dir.is_dir():
        raise ToolError(f"输出路径不是目录：{out_dir}")
    out_pk8 = out_dir / f"{prefix}.pk8"
    out_cert = out_dir / f"{prefix}.x509.pem"

    for path in (out_pk8, out_cert):
        if path.exists() and path.is_dir():
            raise ToolError(f"输出路径是目录，无法写入：{path}")
    existing = [str(p) for p in (out_pk8, out_cert) if p.exists()]
    if existing and not args.force:
        raise ToolError(
            "目标文件已存在：\n  " + "\n  ".join(existing) + "\n确认覆盖请加 --force"
        )

    openssl = _locate_openssl(args.openssl)
    keytool = _locate_keytool(args.keytool)
    if passwords is None:
        store_pw, key_pw = _resolve_passwords_convert(args)
    else:
        store_pw, key_pw = passwords

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ToolError(f"无法创建输出目录 {out_dir}：{exc}") from exc

    temp_root = tempfile.TemporaryDirectory(prefix=".android_jks_conv_", dir=str(out_dir))
    with temp_root as temp_name:
        td = Path(temp_name)
        _chmod_private_dir(td)
        stage_pk8 = td / out_pk8.name
        stage_cert = td / out_cert.name

        _convert_core(
            keystore, alias, store_pw, key_pw,
            openssl, keytool, stage_pk8, stage_cert, td / "work",
        )

        try:
            os.replace(stage_pk8, out_pk8)
            os.replace(stage_cert, out_cert)
        except OSError as exc:
            raise ToolError(f"无法写入输出文件：{exc}") from exc

    summary = _cert_summary(openssl, out_cert)

    print("JKS 转换成功")
    print(f"  PKCS#8 私钥（DER，未加密） : {out_pk8}")
    print(f"  X.509 证书（PEM）          : {out_cert}")
    print(f"  别名                       : {alias}")
    print("  证书信息                   :")
    for line in summary.splitlines():
        print(f"    {line}")
    print("  提示                       : .pk8 是未加密私钥，请仅在受控的构建环境中使用并妥善保管。")
    return 0


def cmd_convert(args: argparse.Namespace) -> int:
    return _convert_command(args)


# ---------------------------------------------------------------------------
# 分步交互向导（不带参数启动时进入）
# ---------------------------------------------------------------------------

def _wizard_read(prompt_text: str) -> str:
    try:
        return input(prompt_text).strip()
    except EOFError as exc:
        raise ToolError("输入已结束，交互已取消") from exc


def _wizard_yes_no(question: str, *, default: bool) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        answer = _wizard_read(f"  {question} {hint}: ").lower()
        if not answer:
            return default
        if answer in ("y", "yes", "是"):
            return True
        if answer in ("n", "no", "否"):
            return False
        print("  请输入 y 或 n。")


def _wizard_optional_dn(step: int, total: int, title: str, prompt_text: str, label: str, max_len: int) -> Optional[str]:
    print(f"\n[{step}/{total}] {title}（可选）")
    while True:
        try:
            return _clean_dn_value(_wizard_read(prompt_text), label, max_len)
        except ToolError as exc:
            print(f"  {exc}，请重新输入。")


def _wizard_generate() -> int:
    total = 13

    print("\n[1/13] 输出 JKS 文件")
    while True:
        raw = _wizard_read("  JKS 文件路径 [release.jks]: ")
        target = _abs_path(raw or "release.jks")
        if target.exists() and target.is_dir():
            print(f"  该路径是目录，无法保存 JKS：{target}")
            continue
        if target.exists():
            print(f"  文件已存在：{target}")
            if _wizard_yes_no("是否覆盖？", default=False):
                force = True
                break
            print("  请换一个输出路径。")
            continue
        force = False
        break

    print("\n[2/13] 密钥别名")
    while True:
        raw = _wizard_read(f"  别名（字母、数字、点、下划线、连字符；直接回车使用 {DEFAULT_ALIAS}）: ")
        try:
            alias = _normalize_new_alias(raw or DEFAULT_ALIAS)
            break
        except ToolError as exc:
            print(f"  {exc}，请重新输入。")

    print("\n[3/13] 证书主题 CN（必填）")
    while True:
        raw = _wizard_read("  CN（应用名或开发者名，最长 64 字符）: ")
        try:
            cn = _clean_dn_value(raw, "CN（Common Name）", 64, required=True)
        except ToolError as exc:
            print(f"  {exc}，请重新输入。")
            continue
        if cn is not None:
            break

    org = _wizard_optional_dn(4, total, "组织 O", "  组织/公司名称（直接回车跳过）: ", "O（Organization）", 64)
    ou = _wizard_optional_dn(5, total, "部门 OU", "  部门/团队名称（直接回车跳过）: ", "OU（Organizational Unit）", 64)
    locality = _wizard_optional_dn(6, total, "城市 L", "  城市名称（直接回车跳过）: ", "L（Locality）", 64)
    state = _wizard_optional_dn(7, total, "省/州 ST", "  省/州名称（直接回车跳过）: ", "ST（State/Province）", 64)

    print("\n[8/13] 国家/地区代码 C（可选）")
    while True:
        try:
            country = _normalize_country(_wizard_read("  两位字母代码，如 CN、US（直接回车跳过）: "))
            break
        except ToolError as exc:
            print(f"  {exc}，请重新输入。")

    print("\n[9/13] RSA 密钥长度")
    while True:
        raw = _wizard_read(f"  密钥长度 2048/3072/4096（直接回车使用 {DEFAULT_KEY_SIZE}）: ")
        if not raw:
            key_size = DEFAULT_KEY_SIZE
            break
        if raw in ("2048", "3072", "4096"):
            key_size = int(raw)
            break
        print("  只能输入 2048、3072 或 4096，请重新输入。")

    print("\n[10/13] 证书有效期")
    while True:
        raw = _wizard_read(f"  有效期天数 1-36500（直接回车使用 {DEFAULT_VALIDITY_DAYS}）: ")
        if not raw:
            validity_days = DEFAULT_VALIDITY_DAYS
            break
        try:
            value = int(raw)
        except ValueError:
            print("  请输入整数，请重新输入。")
            continue
        if 1 <= value <= 36500:
            validity_days = value
            break
        print("  有效期必须在 1 到 36500 天之间，请重新输入。")

    print("\n[11/13] 密钥库密码（storepass）")
    store_pw = _prompt_password_interactive("密钥库密码（storepass）", confirm=True)

    print("\n[12/13] 密钥别名密码（keypass）")
    key_pw = _prompt_password_interactive("密钥别名密码（keypass）", confirm=True, reuse_password=store_pw)

    print("\n[13/13] 确认信息")
    print(f"  输出 JKS   : {target}")
    print(f"  别名       : {alias}")
    dn_items = [
        f"{key}={value}"
        for key, value in (
            ("C", country), ("ST", state), ("L", locality),
            ("O", org), ("OU", ou), ("CN", cn),
        )
        if value
    ]
    print("  主题       : " + ", ".join(dn_items))
    print(f"  RSA 长度   : {key_size} 位")
    print(f"  有效期     : {validity_days} 天")
    if force:
        print("  覆盖已有文件: 是")
    if not _wizard_yes_no("确认开始生成？", default=True):
        print("\n已取消，未生成任何文件。")
        return 0

    ns = argparse.Namespace(
        command="generate",
        output=str(target),
        alias=alias,
        cn=cn,
        org=org,
        ou=ou,
        locality=locality,
        state=state,
        country=country,
        validity_days=validity_days,
        key_size=key_size,
        force=force,
        openssl=None,
        keytool=None,
        store_pass_env=None,
        key_pass_env=None,
    )
    return _generate_command(ns, passwords=(store_pw, key_pw))


def _wizard_convert() -> int:
    print("\n[1/7] 输入 JKS 文件")
    while True:
        raw = _wizard_read("  JKS 文件路径（例如 release.jks）: ")
        if not raw:
            print("  JKS 文件路径不能为空，请重新输入。")
            continue
        keystore = _abs_path(raw)
        if not keystore.is_file():
            print(f"  文件不存在或不是普通文件：{keystore}")
            continue
        break

    print("\n[2/7] 密钥别名")
    while True:
        raw = _wizard_read("  密钥别名（不区分大小写，支持中文/空格）: ")
        try:
            alias = _clean_existing_alias(raw)
            break
        except ToolError as exc:
            print(f"  {exc}，请重新输入。")

    print("\n[3/7] 输出目录")
    while True:
        raw = _wizard_read("  输出目录（直接回车使用当前目录）: ")
        out_dir = _abs_path(raw or ".")
        if out_dir.exists() and not out_dir.is_dir():
            print(f"  该路径已存在但不是目录：{out_dir}")
            continue
        break

    print("\n[4/7] 输出文件名前缀")
    default_prefix = alias.lower() if NAME_RE.fullmatch(alias) else None
    if default_prefix is None:
        print("  该别名包含不能直接作为文件名的字符，请手动指定前缀（如 release）。")
    while True:
        if default_prefix is not None:
            raw = _wizard_read(f"  前缀（字母、数字、点、下划线、连字符；直接回车使用 {default_prefix}）: ")
            candidate = raw or default_prefix
        else:
            raw = _wizard_read("  前缀（字母、数字、点、下划线、连字符，如 release）: ")
            candidate = raw
        try:
            prefix = _normalize_prefix(candidate)
        except ToolError as exc:
            print(f"  {exc}，请重新输入。")
            continue

        out_pk8 = out_dir / f"{prefix}.pk8"
        out_cert = out_dir / f"{prefix}.x509.pem"
        directory_targets = [p for p in (out_pk8, out_cert) if p.exists() and p.is_dir()]
        if directory_targets:
            print(f"  输出路径是目录，无法写入：{directory_targets[0]}")
            continue
        existing = [p for p in (out_pk8, out_cert) if p.exists()]
        if existing:
            print("  以下文件已存在：")
            for path in existing:
                print(f"    {path}")
            if _wizard_yes_no("是否覆盖？", default=False):
                force = True
                break
            print("  不覆盖，请换一个文件名前缀（如需更换目录请按 Ctrl+C 退出后重试）。")
            continue
        force = False
        break

    print("\n[5/7] 密钥库密码（storepass）")
    store_pw = _prompt_password_interactive("密钥库密码（storepass）", confirm=False)

    print("\n[6/7] 密钥别名密码（keypass）")
    key_pw = _prompt_password_interactive("密钥别名密码（keypass）", confirm=False, reuse_password=store_pw)

    print("\n[7/7] 确认信息")
    print(f"  输入 JKS   : {keystore}")
    print(f"  密钥别名   : {alias}")
    print(f"  输出目录   : {out_dir}")
    print(f"  输出文件   : {out_pk8.name}")
    print(f"               {out_cert.name}")
    if force:
        print("  覆盖已有文件: 是")
    if not _wizard_yes_no("确认开始转换？", default=True):
        print("\n已取消，未生成任何文件。")
        return 0

    ns = argparse.Namespace(
        command="convert",
        keystore=str(keystore),
        alias=alias,
        out_dir=str(out_dir),
        name=prefix,
        force=force,
        openssl=None,
        keytool=None,
        store_pass_env=None,
        key_pass_env=None,
    )
    return _convert_command(ns, passwords=(store_pw, key_pw))


def _wizard_sign() -> int:
    print("\n[1/9] 签名密钥类型")
    while True:
        raw = _wizard_read("  1=JKS，2=PKCS#8/.X509 证书对（直接回车使用 1）: ")
        if raw in ("", "1"):
            key_type = "jks"
            break
        if raw == "2":
            key_type = "pk8"
            break
        print("  输入无效，请输入 1 或 2。")

    alias: Optional[str] = None
    cert_path: Optional[Path] = None
    store_pw: Optional[str] = None
    key_pw: Optional[str] = None
    use_saved_passwords = False
    remember_passwords = False

    if key_type == "jks":
        print("\n[2/9] JKS 文件")
        while True:
            raw = _wizard_read("  JKS 文件路径: ")
            if not raw:
                print("  JKS 文件路径不能为空，请重新输入。")
                continue
            key_path = _abs_path(raw)
            if not key_path.is_file():
                print(f"  文件不存在或不是普通文件：{key_path}")
                continue
            break

        print("\n[3/9] 密钥别名")
        while True:
            raw = _wizard_read("  密钥别名（不区分大小写，支持中文/空格）: ")
            try:
                alias = _clean_existing_alias(raw)
                break
            except ToolError as exc:
                print(f"  {exc}，请重新输入。")

        try:
            saved = _load_saved_jks_passwords(key_path, alias)
        except ToolError as exc:
            print(f"[提示] 无法读取本机保存密码：{exc}", file=sys.stderr)
            saved = None

        if saved is not None:
            print("\n[4/9] 密码来源")
            if _wizard_yes_no("发现本机已保存的 JKS 密码，是否直接使用？", default=True):
                store_pw, key_pw = saved
                use_saved_passwords = True
            else:
                store_pw = _prompt_password_interactive("密钥库密码（storepass）", confirm=False)
                key_pw = _prompt_password_interactive(
                    "密钥别名密码（keypass）", confirm=False, reuse_password=store_pw
                )
                remember_passwords = _wizard_yes_no(
                    "是否在这台可信设备上记住这两个密码？（Windows DPAPI 加密保存）",
                    default=False,
                )
        else:
            print("\n[4/9] JKS 密码")
            store_pw = _prompt_password_interactive("密钥库密码（storepass）", confirm=False)
            key_pw = _prompt_password_interactive(
                "密钥别名密码（keypass）", confirm=False, reuse_password=store_pw
            )
            remember_passwords = _wizard_yes_no(
                "是否在这台可信设备上记住这两个密码？（Windows DPAPI 加密保存）",
                default=False,
            )
    else:
        print("\n[2/9] PKCS#8 私钥")
        while True:
            raw = _wizard_read("  .pk8 私钥文件路径: ")
            if not raw:
                print("  .pk8 文件路径不能为空，请重新输入。")
                continue
            key_path = _abs_path(raw)
            if not key_path.is_file():
                print(f"  文件不存在或不是普通文件：{key_path}")
                continue
            break

        print("\n[3/9] X.509 证书")
        while True:
            raw = _wizard_read("  .x509.pem / .pem / .cer 证书路径: ")
            if not raw:
                print("  证书路径不能为空，请重新输入。")
                continue
            cert_path = _abs_path(raw)
            if not cert_path.is_file():
                print(f"  文件不存在或不是普通文件：{cert_path}")
                continue
            break

    print("\n[5/9] 待签名 APK")
    while True:
        raw = _wizard_read("  APK 文件路径: ")
        if not raw:
            print("  APK 路径不能为空，请重新输入。")
            continue
        apk_path = _abs_path(raw)
        if not apk_path.is_file():
            print(f"  文件不存在或不是普通文件：{apk_path}")
            continue
        break

    print("\n[6/9] 签名方案")
    while True:
        raw = _wizard_read("  签名方案（v1/v2/v3/v4，逗号分隔；直接回车使用 v1,v2,v3）: ")
        candidate = raw or "v1,v2,v3"
        try:
            schemes = _normalize_schemes(candidate)
            break
        except ToolError as exc:
            print(f"  {exc}，请重新输入。")

    print("\n[7/9] 输出 APK")
    default_out = _default_signed_apk(apk_path)
    force = False
    while True:
        raw = _wizard_read(f"  输出 APK 路径（直接回车使用 {default_out}）: ")
        out_path = _abs_path(raw) if raw else default_out
        if out_path.exists() and out_path.is_dir():
            print(f"  该路径是目录，无法写入 APK：{out_path}")
            continue
        if out_path.exists():
            print(f"  文件已存在：{out_path}")
            if _wizard_yes_no("是否覆盖？", default=False):
                force = True
                break
            print("  请换一个输出路径。")
            continue
        break

    print("\n[8/9] 确认信息")
    print(f"  密钥类型   : {key_type.upper()}")
    print(f"  密钥路径   : {key_path}")
    if key_type == "jks":
        print(f"  别名       : {alias}")
        if use_saved_passwords:
            print("  密码来源   : 本机已保存")
        else:
            print("  密码来源   : 本次输入")
        if remember_passwords:
            print("  记住密码   : 是")
    else:
        print(f"  证书路径   : {cert_path}")
        print("  密码来源   : 无（PKCS#8/X.509 免密）")
    print(f"  APK        : {apk_path}")
    print(f"  签名方案   : {', '.join(schemes)}")
    print(f"  输出 APK   : {out_path}")
    if force:
        print("  覆盖已有文件: 是")
    if not _wizard_yes_no("确认开始签名？", default=True):
        print("\n已取消，未生成任何文件。")
        return 0

    ns = argparse.Namespace(
        command="sign",
        key_type=key_type,
        key_path=str(key_path),
        cert_path=str(cert_path) if key_type == "pk8" else None,
        alias=alias,
        apk=str(apk_path),
        schemes=",".join(schemes),
        out=str(out_path),
        force=force,
        min_sdk_version=None,
        max_sdk_version=None,
        remember_passwords=remember_passwords,
        use_saved_passwords=use_saved_passwords,
        apksigner=None,
        store_pass_env=None,
        key_pass_env=None,
    )
    if key_type == "jks" and not use_saved_passwords:
        return _sign_command(ns, passwords=(store_pw, key_pw))
    return _sign_command(ns)


def _run_wizard() -> int:
    print("=" * 64)
    print(" Android JKS 签名密钥工具 - 分步交互模式")
    print("=" * 64)
    print("请选择要执行的操作：")
    print("  1. 生成 JKS 签名密钥")
    print("  2. 将 JKS 转换为 .pk8 / .x509.pem")
    print("  3. 给 APK 签名")
    print("  q. 退出")
    while True:
        choice = _wizard_read("请选择 [1]: ")
        if choice in ("", "1"):
            return _wizard_generate()
        if choice == "2":
            return _wizard_convert()
        if choice == "3":
            return _wizard_sign()
        if choice.lower() in ("q", "quit", "exit", "0"):
            print("已退出。")
            return 0
        print("输入无效，请输入 1、2、3 或 q。")


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------

def _add_common_tool_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("工具路径（可选）")
    group.add_argument("--openssl", metavar="PATH", help=f"OpenSSL 可执行文件路径（也可设 {OPENSSL_ENV}）")
    group.add_argument("--keytool", metavar="PATH", help=f"keytool 可执行文件路径（也可设 {KEYTOOL_ENV}）")


def _add_common_password_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("密码来源（可选；默认交互隐藏输入）")
    group.add_argument(
        "--store-pass-env", metavar="VAR",
        help=f"从此环境变量读取密钥库密码（默认优先读取 {DEFAULT_STORE_ENV}）",
    )
    group.add_argument(
        "--key-pass-env", metavar="VAR",
        help=f"从此环境变量读取别名密码（默认优先读取 {DEFAULT_KEY_ENV}）",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="android_jks_tool.py",
        description=(
            "生成 Android 签名 JKS、转换 .pk8/.x509.pem，并用 JKS 或 .pk8/.x509.pem 给 APK 签名。\n"
            "不带任何参数启动时进入分步交互向导。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  python android_jks_tool.py                         # 分步交互向导\n"
            "  python android_jks_tool.py generate -o release.jks --alias release --cn \"My App\" --country CN\n"
            "  python android_jks_tool.py convert -k release.jks --alias release --out-dir dist --name release\n"
            "  python android_jks_tool.py sign -t jks --key-path release.jks --alias release --apk app.apk --schemes v1,v2,v3\n"
            "  python android_jks_tool.py sign -t pk8 --key-path release.pk8 --cert-path release.x509.pem --apk app.apk --schemes v2,v3\n"
            "  python android_jks_tool.py forget-passwords --keystore release.jks --alias release\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen = subparsers.add_parser(
        "generate",
        help="生成 JKS 签名密钥（OpenSSL 生成密钥/证书，keytool 封装 JKS）",
        description="按用户信息生成 Android 代码签名用 JKS 密钥库。",
    )
    gen.add_argument("-o", "--output", required=True, metavar="FILE", help="输出的 .jks 文件路径")
    gen.add_argument("-a", "--alias", default=DEFAULT_ALIAS, help=f"密钥别名（默认 {DEFAULT_ALIAS}）")
    gen.add_argument("--cn", required=True, metavar="NAME", help="证书主题 CN（必填，如应用名或开发者名）")
    gen.add_argument("--org", metavar="ORG", help="主题 O：组织/公司名称")
    gen.add_argument("--ou", metavar="UNIT", help="主题 OU：部门/团队")
    gen.add_argument("--locality", metavar="CITY", help="主题 L：城市")
    gen.add_argument("--state", metavar="REGION", help="主题 ST：省/州")
    gen.add_argument("--country", metavar="CC", help="主题 C：两位国家/地区代码，如 CN、US")
    gen.add_argument(
        "--validity-days", type=int, default=DEFAULT_VALIDITY_DAYS, metavar="N",
        help=f"证书有效期天数（默认 {DEFAULT_VALIDITY_DAYS}，约 27 年）",
    )
    gen.add_argument(
        "--key-size", type=int, choices=KEY_SIZES, default=DEFAULT_KEY_SIZE, metavar="BITS",
        help=f"RSA 密钥长度：2048/3072/4096（默认 {DEFAULT_KEY_SIZE}）",
    )
    gen.add_argument("--force", action="store_true", help="目标 JKS 已存在时覆盖")
    _add_common_password_options(gen)
    _add_common_tool_options(gen)
    gen.set_defaults(func=cmd_generate)

    conv = subparsers.add_parser(
        "convert",
        help="将 JKS 转换为 .pk8 私钥和 .x509.pem 证书",
        description="输入密钥库密码与别名密码，把 JKS 中的密钥对转换为 Android 使用的 .pk8 / .x509.pem。",
    )
    conv.add_argument("-k", "--keystore", required=True, metavar="FILE", help="输入的 .jks 文件路径")
    conv.add_argument("-a", "--alias", required=True, help="密钥别名（不区分大小写）")
    conv.add_argument("-d", "--out-dir", default=".", metavar="DIR", help="输出目录（默认当前目录）")
    conv.add_argument("--name", metavar="PREFIX", help="输出文件名前缀（默认与别名相同）")
    conv.add_argument("--force", action="store_true", help="目标文件已存在时覆盖")
    _add_common_password_options(conv)
    _add_common_tool_options(conv)
    conv.set_defaults(func=cmd_convert)

    sign = subparsers.add_parser(
        "sign",
        help="用 JKS 或 .pk8/.x509.pem 给 APK 签名（依赖 apksigner）",
        description="用 JKS 或未加密 PKCS#8/X.509 证书对给 APK 签名，并可选验证签名。",
    )
    sign.add_argument(
        "-t", "--key-type", choices=("jks", "pk8"), required=True,
        help="签名密钥类型：jks 或 pk8（PKCS#8 + X.509 证书对）",
    )
    sign.add_argument(
        "--key-path", required=True, metavar="FILE",
        help="签名密钥路径：JKS 文件（--key-type jks）或 PKCS#8 DER 私钥（--key-type pk8）",
    )
    sign.add_argument(
        "--cert-path", metavar="FILE",
        help="X.509 证书路径（PEM/DER；仅 --key-type pk8 时必填）",
    )
    sign.add_argument(
        "-a", "--alias", metavar="ALIAS",
        help="JKS 中的密钥别名（仅 --key-type jks 时必填）",
    )
    sign.add_argument("--apk", required=True, metavar="FILE", help="待签名 APK 文件路径")
    sign.add_argument(
        "-s", "--schemes", required=True, metavar="v1,v2,v3",
        help="逗号分隔的签名方案，可组合：v1/v2/v3/v4",
    )
    sign.add_argument(
        "-o", "--out", metavar="FILE",
        help="输出 APK（默认生成 <原 APK 名>-signed.apk；v4 会额外生成 .idsig）",
    )
    sign.add_argument("--force", action="store_true", help="输出 APK 已存在时覆盖")
    sign.add_argument(
        "--min-sdk-version", type=int, metavar="API",
        help="最低 Android API Level（默认读取 APK 的 minSdkVersion）",
    )
    sign.add_argument(
        "--max-sdk-version", type=int, metavar="API",
        help="最高 Android API Level（默认使用最高可用值）",
    )
    sign.add_argument(
        "--remember-passwords", action="store_true",
        help="签名成功后用 Windows DPAPI 记住 JKS 的两个密码（仅 JKS）",
    )
    sign.add_argument(
        "--use-saved-passwords", action="store_true",
        help="使用本机已保存的 JKS 密码（不再输入/读取环境变量；仅 JKS）",
    )
    sign.add_argument(
        "--apksigner", metavar="PATH",
        help=f"apksigner 可执行文件路径（也可设 {APKSIGNER_ENV}）",
    )
    _add_common_password_options(sign)
    sign.set_defaults(func=cmd_sign)

    forget = subparsers.add_parser(
        "forget-passwords",
        help="删除本机保存的 JKS 签名密码",
        description="删除 Windows DPAPI 保存的 JKS 签名密码。",
    )
    forget.add_argument("--keystore", metavar="FILE", help="JKS 文件路径")
    forget.add_argument("--alias", metavar="ALIAS", help="密钥别名")
    forget.add_argument("--all", action="store_true", help="删除全部本机保存密码")
    forget.set_defaults(func=cmd_forget_passwords)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if not raw_argv:
            return int(_run_wizard())
        parser = build_parser()
        args = parser.parse_args(raw_argv)
        return int(args.func(args))
    except ToolError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"[错误] 文件或系统操作失败：{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[已取消]", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
