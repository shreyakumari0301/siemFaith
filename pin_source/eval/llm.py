"""Shared LLM helper — every call goes through OpenAI. Retries on transient errors."""

from __future__ import annotations

import json
import os
import random
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

DEFAULT_MODEL = os.environ.get("OPENAI_MODEL", "").strip() or "gpt-4o-mini"
# Fair comparison: every ticket-writing system uses the same sampling settings.
# temperature=0 keeps reruns as stable as the API allows (seed is best-effort).
# Judges / classifiers / scorers still pass temperature=0.0 explicitly.
WRITER_TEMPERATURE = 0.0
DEFAULT_TEMPERATURE = WRITER_TEMPERATURE
MAX_RETRIES = 5


def writer_snapshot() -> dict[str, str]:
    """Identity of the writer call. The gate classifier is not this model.

    Set OPENAI_MODEL_QUANT and OPENAI_SERVER_VERSION when OPENAI_BASE_URL points
    at a local server. Empty strings mean the run did not record them.
    tool_agent must be smoke-tested on that server: schema_agent previously
    answered without calling tools.
    """
    return {
        "writer_model": DEFAULT_MODEL,
        "writer_base_url": os.environ.get("OPENAI_BASE_URL", "").strip(),
        "writer_quantization": os.environ.get("OPENAI_MODEL_QUANT", "").strip(),
        "writer_server_version": os.environ.get("OPENAI_SERVER_VERSION", "").strip(),
        "gate_classifier_model": "gpt-4o-mini",
    }


def require_api_key() -> str:
    # OPENAI_BASE_URL points at a local or other-provider server (ollama, vLLM).
    # Those often have no real key. OPENAI_MODEL overrides the default snapshot.
    if os.environ.get("OPENAI_BASE_URL", "").strip():
        return os.environ.get("OPENAI_API_KEY", "").strip() or "local"
    key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not key:
        raise RuntimeError(
            "OPENAI_API_KEY is required. Put it in .env or the environment. "
            "For an open-weight server set OPENAI_BASE_URL (and OPENAI_MODEL). "
            "Offline / deterministic LLM stubs are disabled."
        )
    return key


def _client():
    from openai import OpenAI

    base = os.environ.get("OPENAI_BASE_URL", "").strip()
    if base:
        return OpenAI(api_key=os.environ.get("OPENAI_API_KEY", "ollama"), base_url=base, timeout=180.0)
    return OpenAI(api_key=require_api_key())


def _with_retries(fn):
    last = None
    for attempt in range(MAX_RETRIES):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 — retry transient API/network errors
            last = exc
            name = type(exc).__name__
            msg = str(exc).lower()
            transient = any(
                x in name.lower() or x in msg
                for x in (
                    "timeout",
                    "connection",
                    "connect",
                    "rate",
                    "429",
                    "500",
                    "502",
                    "503",
                    "504",
                    "getaddrinfo",
                )
            )
            if not transient or attempt == MAX_RETRIES - 1:
                raise
            sleep_s = min(60, 2 ** attempt + random.random())
            print(f"[llm retry {attempt+1}/{MAX_RETRIES}] {name}: sleeping {sleep_s:.1f}s")
            time.sleep(sleep_s)
    raise last  # pragma: no cover


def _loads_json(content: str) -> dict[str, Any] | list[Any]:
    text = (content or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:].strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        i, j = text.find("{"), text.rfind("}")
        if i >= 0 and j > i:
            return json.loads(text[i : j + 1])
        raise


def chat_json(
    system: str,
    user: str,
    *,
    model: str = DEFAULT_MODEL,
    temperature: float = DEFAULT_TEMPERATURE,
    seed: int | None = 0,
) -> dict[str, Any] | list[Any]:
    client = _client()

    def _call():
        kwargs: dict[str, Any] = {
            "model": model,
            "temperature": temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "response_format": {"type": "json_object"},
        }
        if os.environ.get("OPENAI_BASE_URL", "").strip():
            kwargs.pop("response_format", None)
            kwargs["max_tokens"] = 700
            kwargs["messages"][0]["content"] = system + "\nReply with one JSON object only."
        if seed is not None:
            kwargs["seed"] = seed
            random.seed(seed)
        resp = client.chat.completions.create(**kwargs)
        content = resp.choices[0].message.content or "{}"
        return _loads_json(content)

    return _with_retries(_call)


def chat_text(
    system: str,
    user: str,
    *,
    model: str = DEFAULT_MODEL,
    temperature: float = DEFAULT_TEMPERATURE,
    seed: int | None = 0,
) -> str:
    client = _client()

    def _call():
        kwargs: dict[str, Any] = {
            "model": model,
            "temperature": temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if os.environ.get("OPENAI_BASE_URL", "").strip():
            kwargs["max_tokens"] = 700
        if seed is not None:
            kwargs["seed"] = seed
            random.seed(seed)
        resp = client.chat.completions.create(**kwargs)
        return resp.choices[0].message.content or ""

    return _with_retries(_call)
