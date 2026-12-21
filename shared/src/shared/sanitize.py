"""Sanitization and structural delimiting for untrusted telemetry."""

from __future__ import annotations

import re
from typing import Any

# Strip ASCII control chars except \n (0x0a) and \t (0x09), plus DEL (0x7f).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Zero-width and Unicode bidirectional override characters used in spoofing attacks.
_BIDI_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")

# Neutralize fake structural delimiter tags that attempt breakout from untrusted blocks.
_FAKE_TAG_RE = re.compile(
    r"</?\s*(untrusted_telemetry|system|assistant|developer|tool_call|tool_result|mrtr_approval)\b[^>]*>",
    re.IGNORECASE,
)

# Neutralize common chat-template special tokens.
_SPECIAL_TOKENS_RE = re.compile(
    r"(<\|(?:im_start|im_end|endoftext|system|user|assistant)\|>)",
    re.IGNORECASE,
)

_ALREADY_WRAPPED_RE = re.compile(r"^\s*<untrusted_telemetry>.*</untrusted_telemetry>\s*$", re.DOTALL)


def sanitize_text(text: str, *, max_length: int = 4096) -> str:
    """Strip control/bidi characters and neutralize embedded delimiter tags."""
    cleaned = _CONTROL_CHARS_RE.sub("", text)
    cleaned = _BIDI_ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = _FAKE_TAG_RE.sub(lambda m: f"[neutralized_tag:{m.group(1).lower()}]", cleaned)
    cleaned = _SPECIAL_TOKENS_RE.sub("[neutralized_token]", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + "...[truncated]"
    return cleaned


def wrap_untrusted(value: str, label: str = "untrusted_telemetry") -> str:
    """Sanitize and wrap untrusted text in explicit XML-style structural delimiters."""
    inner = value
    if _ALREADY_WRAPPED_RE.match(value):
        stripped = value.strip()
        inner = stripped[len("<untrusted_telemetry>") : -len("</untrusted_telemetry>")]
    cleaned = sanitize_text(inner)
    safe_label = re.sub(r"[^a-zA-Z0-9_]", "_", label)
    return f"<{safe_label}>{cleaned}</{safe_label}>"


def sanitize_value(value: Any, *, wrap_strings: bool = False) -> Any:
    """Recursively sanitize nested dicts/lists/strings."""
    if isinstance(value, str):
        return wrap_untrusted(value) if wrap_strings else sanitize_text(value)
    if isinstance(value, list):
        return [sanitize_value(item, wrap_strings=wrap_strings) for item in value]
    if isinstance(value, dict):
        return {str(k): sanitize_value(v, wrap_strings=wrap_strings) for k, v in value.items()}
    return value
