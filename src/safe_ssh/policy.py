"""破壊的コマンドの事前検査ポリシーエンジン。

AI エージェントがプロンプトインジェクションや誤認でリモートサーバーを壊す事故を
防ぐための「最後の防波堤」。完全なシェル解析ではなく、代表的な壊滅パターンを
確実に止めることを目的とする（ヒューリスティック）。
"""

from __future__ import annotations

import re
import shlex

# ';' '|' '&&' '||' '&' 改行で連結された複合コマンドを分解する際の区切り
_SEPARATORS = (";", "|", "&", "\n")

# 先頭に付いても実体が変わらないラッパー
_WRAPPERS = {"sudo", "doas", "nohup", "nice", "ionice", "time", "command", "exec", "env", "builtin"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}

_FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")
_BLOCK_DEV = r"/dev/(?:sd|hd|nvme|vd|xvd)"
_DD_OF = re.compile(rf"\bdd\b.*\bof=\s*{_BLOCK_DEV}")
_REDIRECT_DEV = re.compile(rf">\s*{_BLOCK_DEV}")
_NO_PRESERVE = re.compile(r"--no-preserve-root\b")
_POWER = {"shutdown", "reboot", "poweroff", "halt"}
_DANGEROUS_RM_TARGETS = {
    "/", "/*", "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/", "$HOME/*",
    "..", "../", "../*", "/.", "/..",
}


def _split_commands(command: str) -> list[str]:
    """クォート内を保護しつつ、区切り文字でコマンドを分解する。"""
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(command):
                buf.append(command[i + 1])
                i += 1
            elif ch == quote:
                quote = None
        elif ch == "\\" and i + 1 < len(command):
            buf.append(ch)
            buf.append(command[i + 1])
            i += 1
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch in _SEPARATORS:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _strip_wrappers(tokens: list[str]) -> list[str]:
    while tokens:
        t = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=\S*", t):
            tokens = tokens[1:]
        elif t in _WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0].startswith("-"):
                opt = tokens[0]
                tokens = tokens[1:]
                # 値を取るオプション（sudo -u root、nice -n 10 など）
                if opt in ("-u", "-g", "-n", "-h", "-C", "-p") and tokens:
                    tokens = tokens[1:]
        else:
            break
    return tokens


def _check_segment(segment: str, depth: int = 0) -> str | None:
    if _NO_PRESERVE.search(segment):
        return "--no-preserve-root の使用（ルート削除の保護解除）"
    if _DD_OF.search(segment):
        return "dd によるブロックデバイスへの書き込み"
    if _REDIRECT_DEV.search(segment):
        return "ブロックデバイスへの直接リダイレクト書き込み"

    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    tokens = _strip_wrappers(tokens)
    if not tokens:
        return None
    name = tokens[0].rsplit("/", 1)[-1]
    args = tokens[1:]

    if name == "rm":
        recursive = any(
            a == "--recursive" or (a.startswith("-") and not a.startswith("--") and ("r" in a or "R" in a))
            for a in args
        )
        if recursive:
            for a in args:
                if not a.startswith("-") and a in _DANGEROUS_RM_TARGETS:
                    return f"rm による重要ディレクトリの再帰削除 ({a})"
    elif name.startswith("mkfs"):
        return "mkfs によるファイルシステム初期化（データ破壊）"
    elif name.startswith("fdisk") or name in ("sfdisk", "parted", "wipefs"):
        return f"{name} によるパーティション操作（データ破壊）"
    elif name in _POWER:
        return f"{name} によるシステム停止/再起動"
    elif name == "init" and args[:1] == ["0"]:
        return "init 0 によるシステム停止"
    elif name in _SHELLS and depth < 3 and "-c" in args:
        idx = args.index("-c")
        if idx + 1 < len(args):
            return _check(args[idx + 1], depth + 1)
    return None


def _check(command: str, depth: int = 0) -> str | None:
    if _FORK_BOMB.search(command):
        return "Fork bomb の検出"
    for seg in _split_commands(command):
        reason = _check_segment(seg, depth)
        if reason:
            return reason
    return None


def check_command_safety(command: str) -> tuple[bool, str | None]:
    """コマンドを検査し、(安全か, 危険時の理由) を返す。"""
    reason = _check(command or "")
    if reason:
        return False, reason
    return True, None
