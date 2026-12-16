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

# 先頭に付いても実体が変わらないラッパーと、値を取るオプション
_WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-T", "-U", "-D", "-R", "-r", "-t"},
    "doas": {"-u", "-C"},
    "nice": {"-n"},
    "ionice": {"-c", "-n"},
    "env": {"-u", "-C"},
    "time": {"-f", "-o"},
    "exec": {"-a"},
    "xargs": {"-n", "-I", "-P", "-L", "-s", "-d", "-E", "-a"},
    "timeout": {"-k", "-s"},
    "nohup": set(), "command": set(), "builtin": set(), "setsid": set(),
}
# 後ろにコマンドが続くシェルの予約語
_KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{"}
_MAX_DEPTH = 5
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}

_FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")
_BLOCK_DEV = r"/dev/(?:sd|hd|nvme|vd|xvd)"
_DD_OF = re.compile(rf"\bdd\b.*\bof=\s*{_BLOCK_DEV}")
_REDIRECT_DEV = re.compile(rf">\s*{_BLOCK_DEV}")
_NO_PRESERVE = re.compile(r"--no-preserve-root\b")
_POWER = {"shutdown", "reboot", "poweroff", "halt"}
_SYSTEMCTL_POWER = {"poweroff", "reboot", "halt", "kexec", "soft-reboot"}
_DANGEROUS_RM_TARGETS = {"/", "~", "$HOME", "${HOME}", "..", "/.."}
# 丸ごと消すとシステムやデータが壊れるディレクトリ（その下の個別のパスは対象外）
_SYSTEM_DIRS = {
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root",
    "/sbin", "/srv", "/sys", "/usr", "/var",
    "/usr/bin", "/usr/lib", "/usr/lib64", "/usr/local", "/usr/sbin", "/usr/share", "/var/lib",
}
# find の、対象を絞り込まないオプション
_FIND_NON_FILTERS = {"-delete", "-depth", "-xdev", "-mount", "-mindepth", "-maxdepth",
                     "-exec", "-execdir", "-print", "-ignore_readdir_race"}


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
        name = t.rsplit("/", 1)[-1]
        if t in _KEYWORDS or re.fullmatch(r"[A-Za-z_]\w*=.*", t, re.DOTALL):
            tokens = tokens[1:]
        elif name in _WRAPPERS:
            tokens = tokens[1:]
            if name == "command" and tokens[:1] in (["-v"], ["-V"]):
                return []  # 場所を調べるだけで実行しない
            while tokens and tokens[0].startswith("-"):
                opt = tokens[0]
                tokens = tokens[1:]
                if opt == "--":
                    break
                if opt in _WRAPPERS[name] and tokens:
                    tokens = tokens[1:]
            if name == "timeout":
                tokens = tokens[1:]  # 秒数
        else:
            break
    return tokens


def _substitutions(command: str) -> list[str]:
    """$(...) と `...` の中身を取り出す（単一引用符の中は展開されないので除く）。"""
    found: list[str] = []
    in_double = False
    i = 0
    while i < len(command):
        ch = command[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            in_double = not in_double
        elif ch == "'" and not in_double:
            end = command.find("'", i + 1)
            if end < 0:
                break
            i = end
        elif ch == "`":
            end = command.find("`", i + 1)
            if end < 0:
                end = len(command)
            found.append(command[i + 1:end])
            i = end
        elif command.startswith("$(", i):
            depth, k = 1, i + 2
            while k < len(command) and depth:
                depth += {"(": 1, ")": -1}.get(command[k], 0)
                k += 1
            found.append(command[i + 2:k - 1 if depth == 0 else k])
            i = k - 1
        i += 1
    return found


def _is_dangerous_path(path: str) -> bool:
    p = re.sub(r"/+", "/", path)
    p = re.sub(r"(?:/\.)+(?=/|$)", "", p) or "/"
    if p.endswith("/*"):
        p = p[:-2] or "/"
    if len(p) > 1:
        p = p.rstrip("/")
    return p in _DANGEROUS_RM_TARGETS or p in _SYSTEM_DIRS


def _check_find(args: list[str]) -> str | None:
    """絞り込みなしで重要ディレクトリを消す find を検出する。"""
    deletes = "-delete" in args or any(
        a in ("-exec", "-execdir") and args[i + 1:i + 2] and args[i + 1].rsplit("/", 1)[-1] == "rm"
        for i, a in enumerate(args))
    if not deletes:
        return None
    paths: list[str] = []
    for a in args:
        if a.startswith("-"):
            break
        paths.append(a)
    before_exec = args[:next((i for i, a in enumerate(args) if a in ("-exec", "-execdir")), len(args))]
    if any(a.startswith("-") and a not in _FIND_NON_FILTERS for a in before_exec):
        return None
    for path in paths:
        if _is_dangerous_path(path):
            return f"find による重要ディレクトリの削除 ({path})"
    return None


def _check_segment(segment: str, depth: int = 0) -> str | None:
    if _NO_PRESERVE.search(segment):
        return "--no-preserve-root の使用（ルート削除の保護解除）"
    if _DD_OF.search(segment):
        return "dd によるブロックデバイスへの書き込み"
    if _REDIRECT_DEV.search(segment):
        return "ブロックデバイスへの直接リダイレクト書き込み"

    # サブシェルの括弧を外す
    segment = segment.lstrip("( \t")
    while segment.endswith(")") and segment.count(")") > segment.count("("):
        segment = segment[:-1].rstrip()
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
                if not a.startswith("-") and _is_dangerous_path(a):
                    return f"rm による重要ディレクトリの再帰削除 ({a})"
    elif name == "find":
        return _check_find(args)
    elif name.startswith("mkfs"):
        return "mkfs によるファイルシステム初期化（データ破壊）"
    elif name.startswith("fdisk") or name in ("sfdisk", "parted", "wipefs"):
        return f"{name} によるパーティション操作（データ破壊）"
    elif name in _POWER:
        return f"{name} によるシステム停止/再起動"
    elif name in ("init", "telinit") and args[:1] in (["0"], ["6"]):
        return f"{name} {args[0]} によるシステム停止/再起動"
    elif name == "systemctl":
        verb = next((a for a in args if not a.startswith("-")), None)
        if verb in _SYSTEMCTL_POWER:
            return f"systemctl {verb} によるシステム停止/再起動"
    elif name == "eval" and depth < _MAX_DEPTH:
        return _check(" ".join(args), depth + 1)
    elif name in _SHELLS and depth < _MAX_DEPTH:
        # -c のほか、-lc や -ec のようにまとめた形も見る
        for i, a in enumerate(args):
            if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a):
                if i + 1 < len(args):
                    return _check(args[i + 1], depth + 1)
                break
    return None


def _check(command: str, depth: int = 0) -> str | None:
    if _FORK_BOMB.search(command):
        return "Fork bomb の検出"
    if depth < _MAX_DEPTH:
        for inner in _substitutions(command):
            reason = _check(inner, depth + 1)
            if reason:
                return reason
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


def blocked_message(command: str, force: bool, force_allowed: bool) -> str | None:
    """実行してはいけないときのメッセージを返す。実行してよければ None。

    検査を外せるのは、人がそのホストに許可を出しているときだけ。
    """
    safe, reason = check_command_safety(command)
    if safe or (force and force_allowed):
        return None
    msg = f"[SECURITY BLOCKED] 危険なコマンドが検出されました: {reason}（実行していません）。"
    if force:
        msg += "このホストでは検査を外すことが許可されていません。"
    return msg + "必要な操作かどうかをユーザーに確認してください"
