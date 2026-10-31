"""出力サニタイズ・マスキング。"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)


def mask_secrets(text: str, secrets: list[str]) -> str:
    """text 中の秘密鍵ブロックと指定シークレットを [REDACTED] に置換する。"""
    if not text:
        return text
    text = _PRIVATE_KEY_BLOCK.sub(REDACTED, text)
    # 長いものから置換し、部分一致の取り残しを防ぐ。空文字列は無視。
    for s in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(s, REDACTED)
    return text
