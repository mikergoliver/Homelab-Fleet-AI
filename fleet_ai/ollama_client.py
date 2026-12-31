"""Shared thread-safe Ollama client with VRAM lock & fallback."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from .config import Config

log = logging.getLogger("fleet_ai.ollama")

# Serialize GPU inference across scheduled jobs and (Phase 2) live alert triage
_GPU_LOCK = threading.Lock()


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        parsed = json.loads(text[start : end + 1])
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("Ollama response did not contain a valid JSON object")


def _single_call(
    cfg: Config,
    model: str,
    system_prompt: str,
    user_prompt: str,
    num_ctx: int,
    num_predict: int,
    temperature: float,
) -> tuple[dict[str, Any], float]:
    body: dict[str, Any] = {
        "model": model,
        "stream": False,
        "format": "json",
        "keep_alive": cfg.ollama_keep_alive,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "options": {
            "temperature": temperature,
            "num_ctx": num_ctx,
            "num_predict": num_predict,
        },
    }
    if any(k in model.lower() for k in ("gemma4", "qwen3", "deepseek-r1")):
        body["think"] = False

    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{cfg.ollama_url}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    t0 = time.monotonic()
    with _GPU_LOCK:
        with urllib.request.urlopen(req, timeout=cfg.ollama_timeout) as resp:
            raw = resp.read().decode("utf-8")
    elapsed = time.monotonic() - t0

    data = json.loads(raw)
    content = (data.get("message") or {}).get("content", "")
    if not content:
        raise ValueError(f"Empty content from model {model}")
    return _extract_json_object(content), elapsed


def chat_json(
    cfg: Config,
    system_prompt: str,
    user_prompt: str,
    num_predict: int = 3072,
    temperature: float = 0.2,
) -> tuple[dict[str, Any], str, float]:
    """Call primary Ollama model with automatic fallback. Returns (parsed_json, model_used, seconds)."""
    models: list[tuple[str, int]] = []
    if cfg.ollama_model:
        ctx = cfg.ollama_num_ctx if any(k in cfg.ollama_model.lower() for k in ("gemma4", "qwen3")) else 4096
        models.append((cfg.ollama_model, ctx))
    if cfg.ollama_fallback_model and cfg.ollama_fallback_model != cfg.ollama_model:
        fb_ctx = 16384 if any(k in cfg.ollama_fallback_model.lower() for k in ("gemma4", "qwen3")) else 4096
        models.append((cfg.ollama_fallback_model, fb_ctx))

    last_err: Exception | None = None
    for model, ctx in models:
        prompt_for_model = user_prompt
        # Keep fallback prompt safely inside 4K context window if falling back to llama3.1
        if ctx <= 4096 and len(prompt_for_model) > 9500:
            prompt_for_model = prompt_for_model[:9500] + "\n...[truncated for 4K fallback context]"
        try:
            log.info("Calling Ollama model=%s num_ctx=%d", model, ctx)
            parsed, elapsed = _single_call(
                cfg=cfg,
                model=model,
                system_prompt=system_prompt,
                user_prompt=prompt_for_model,
                num_ctx=ctx,
                num_predict=num_predict,
                temperature=temperature,
            )
            log.info("Ollama model=%s succeeded in %.1fs", model, elapsed)
            return parsed, model, elapsed
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            log.warning("Ollama model=%s failed: %s", model, exc)
            last_err = exc

    raise RuntimeError(f"All Ollama models failed: {last_err}")
