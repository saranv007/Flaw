from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx

from flaw.config import get_settings
from flaw.core.security import validate_outbound_url


@dataclass
class ProviderCompletion:
    content: str
    structured: dict[str, Any]
    provider_used: str
    model_used: str
    prompt_tokens: int
    completion_tokens: int
    estimated_cost_usd: float


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def call_model_provider(
    *,
    provider_type: str,
    base_url: str,
    model_name: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    api_key: str | None = None,
    deterministic_payload: dict[str, Any] | None = None,
) -> ProviderCompletion:
    """Invoke Ollama, OpenAI-compatible API, or FLAW deterministic domain analyzer."""
    if provider_type == "ollama":
        endpoint = (base_url or get_settings().ollama_base_url).rstrip("/") + "/api/chat"
        validate_outbound_url(endpoint, allow_local=True)
        resp = httpx.post(
            endpoint,
            json={
                "model": model_name or "llama3.1",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "stream": False,
                "options": {"temperature": temperature},
            },
            timeout=30.0,
        )
        resp.raise_for_status()
        data = resp.json()
        text = data.get("message", {}).get("content", "")
        p_tok = int(data.get("prompt_eval_count") or _estimate_tokens(system_prompt + user_prompt))
        c_tok = int(data.get("eval_count") or _estimate_tokens(text))
        return ProviderCompletion(
            content=text,
            structured={"response": text, "mode": "ollama_inference"},
            provider_used="ollama",
            model_used=model_name or "ollama",
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            estimated_cost_usd=0.0,
        )

    if provider_type == "openai_compatible":
        if not base_url or not api_key:
            raise ValueError("OpenAI-compatible provider requires base_url and encrypted API key credential")
        endpoint = base_url.rstrip("/") + "/v1/chat/completions"
        validate_outbound_url(endpoint, allow_local=False)
        resp = httpx.post(
            endpoint,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model_name or "gpt-4o-mini",
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout=30.0,
        )
        resp.raise_for_status()
        data = resp.json()
        text = data["choices"][0]["message"]["content"]
        usage = data.get("usage", {})
        p_tok = int(usage.get("prompt_tokens") or _estimate_tokens(system_prompt + user_prompt))
        c_tok = int(usage.get("completion_tokens") or _estimate_tokens(text))
        est_cost = round((p_tok * 0.0000015) + (c_tok * 0.000006), 6)
        return ProviderCompletion(
            content=text,
            structured={"response": text, "mode": "openai_compatible_inference"},
            provider_used="openai_compatible",
            model_used=model_name or "openai-compatible",
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            estimated_cost_usd=est_cost,
        )

    # Built-in FLAW deterministic security analyzer (never fabricates LLM reasoning)
    structured = deterministic_payload or {"mode": "deterministic_local_analysis", "summary": "Analysis complete."}
    text = json.dumps(structured, indent=2)
    return ProviderCompletion(
        content=text,
        structured=structured,
        provider_used="local_policy_analyzer",
        model_used=model_name or "flaw-rule-reasoner-v1",
        prompt_tokens=_estimate_tokens(system_prompt + user_prompt),
        completion_tokens=_estimate_tokens(text),
        estimated_cost_usd=0.0,
    )
