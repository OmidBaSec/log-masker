"""
AI provider abstraction.

Each supported provider exposes the same interface: given a system prompt and a
(already-masked) user message, return the model's text response. Request and
response shapes differ per provider; this module hides those differences.

No masking happens here -- callers pass already-masked text. Keys are passed in
by the caller (resolved from the OS keychain), never read here.
"""

import ipaddress
import os
import re
import json
from urllib.parse import quote, urlsplit

import requests
from typing import Dict, List, Optional

REQUEST_TIMEOUT = 120
MAX_TOKENS = 4096

# Local inference on modest hardware is much slower than a cloud API — give a
# local model plenty of time before declaring the request dead.
LOCAL_TIMEOUT = 600
OLLAMA_DEFAULT_ENDPOINT = "http://127.0.0.1:11434"


# ---------------------------------------------------------------------------
# Provider registry. `extra_fields` are non-secret settings the setup page must
# collect (e.g. Azure endpoint). `key_label` describes the API key to enter.
# ---------------------------------------------------------------------------
# The "models" list is what the Setup dropdown offers before it has talked to
# the provider -- a current, opinionated subset, not the catalogue. Setup
# replaces it with the live list from list_models() as soon as there is a
# working key, so a model released after this file was last edited is still
# selectable. Keep the newest tier here and let the rest come from the API.
PROVIDERS: Dict[str, dict] = {
    "anthropic": {
        "label": "Claude (Anthropic)",
        "models": ["claude-opus-5-6", "claude-sonnet-5", "claude-fable-5-1",
                   "claude-haiku-4-5-20251001"],
        "default_model": "claude-opus-5-6",
        "key_label": "Anthropic API key",
        "key_url": "https://console.anthropic.com/settings/keys",
        "billing_url": "https://console.anthropic.com/settings/billing",
        "extra_fields": [],
    },
    "openai": {
        "label": "ChatGPT (OpenAI)",
        "models": ["gpt-6-astra", "gpt-5.6-sol", "gpt-5.6-terra",
                   "gpt-5.6-luna", "gpt-5.5", "gpt-5.5-pro",
                   "gpt-5.4-mini", "gpt-5.4-nano"],
        "default_model": "gpt-6-astra",
        "key_label": "OpenAI API key",
        "key_url": "https://platform.openai.com/api-keys",
        "billing_url": "https://platform.openai.com/settings/organization/billing/overview",
        "extra_fields": [],
    },
    "google": {
        "label": "Gemini (Google)",
        "models": ["gemini-3.8-flash", "gemini-3.7-flash",
                   "gemini-3.5-flash-lite", "gemini-3.1-pro-preview",
                   "gemini-2.5-pro"],
        "default_model": "gemini-3.8-flash",
        "key_label": "Google AI Studio API key",
        "key_url": "https://aistudio.google.com/app/apikey",
        "billing_url": "https://aistudio.google.com/app/plan_information",
        "extra_fields": [],
    },
    "m365copilot": {
        "label": "Microsoft 365 Copilot",
        "models": [],          # no model choice; uses your tenant's Copilot
        "default_model": "",
        "auth": "oauth",        # sign-in flow, not an API key
        "key_label": "",
        "key_url": "https://entra.microsoft.com/",
        "billing_url": "https://admin.microsoft.com/Adminportal/Home#/subscriptions",
        "extra_fields": [
            {"key": "m365_tenant_id", "label": "Directory (tenant) ID",
             "placeholder": "00000000-0000-0000-0000-000000000000",
             "required": True},
            {"key": "m365_client_id", "label": "Application (client) ID",
             "placeholder": "00000000-0000-0000-0000-000000000000",
             "required": True},
        ],
        "note": ("Uses the Microsoft 365 Copilot Chat API (Microsoft Graph, "
                 "preview /beta). Requires a Copilot add-on license and an Entra "
                 "ID app registration. You sign in with Microsoft — no API key. "
                 "Answers are grounded in your tenant data."),
    },
    "ollama": {
        "label": "Local model (Ollama)",
        "models": [],           # live from the Ollama instance's /api/tags
        "default_model": "",
        "auth": "none",         # runs locally — no API key, no sign-in
        "key_label": "",
        "key_url": "https://ollama.com/download",
        "extra_fields": [
            {"key": "ollama_endpoint", "label": "Endpoint",
             "placeholder": OLLAMA_DEFAULT_ENDPOINT, "required": False},
        ],
        "note": ("Runs entirely on this machine via Ollama — for restricted "
                 "logs that must not reach any cloud provider, even masked. "
                 "Install Ollama, pull a model (e.g. `ollama pull llama3.1`), "
                 "and it appears in the model list. No API key; the endpoint "
                 "defaults to " + OLLAMA_DEFAULT_ENDPOINT + "."),
    },
    "azure": {
        "label": "Microsoft Copilot (Azure OpenAI)",
        "models": [],  # the deployment name acts as the model; user supplies it
        "default_model": "",
        "key_label": "Azure OpenAI API key",
        "key_url": "https://portal.azure.com/",
        "billing_url": "https://portal.azure.com/#view/Microsoft_Azure_GTM/ModernBillingMenuBlade",
        "extra_fields": [
            {"key": "azure_endpoint", "label": "Endpoint",
             "placeholder": "https://my-resource.openai.azure.com",
             "required": True},
            {"key": "azure_deployment", "label": "Deployment name",
             "placeholder": "my-gpt4o-deployment", "required": True},
            {"key": "azure_api_version", "label": "API version",
             "placeholder": "2024-08-01-preview", "required": True},
        ],
        "note": ("Microsoft has no public consumer-Copilot API. This uses the "
                 "Azure OpenAI Service, which backs Copilot. Create a resource "
                 "and a model deployment in the Azure portal."),
    },
}


class ProviderError(Exception):
    """Raised for configuration or upstream API errors."""

# ---------------------------------------------------------------------------
# Endpoint validation. Two of the providers take a URL from the analyst — the
# Ollama endpoint and the Azure resource — and the server then fetches it. On a
# single-user desktop that is not a boundary worth defending: whoever sets the
# URL already owns the machine. It becomes one the moment the app is exposed
# with LOGMASKER_ALLOW_REMOTE, where "the server will fetch any URL you name"
# is a scanner for the internal network and for cloud metadata.
#
# Loopback stays allowed on purpose: Ollama's whole point is 127.0.0.1:11434.
# ---------------------------------------------------------------------------
BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),   # link-local, incl. cloud metadata
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("100.64.0.0/10"),    # carrier-grade NAT
)

# Refused on top of the above once the app is exposed (LOGMASKER_ALLOW_REMOTE).
# On a desktop these stay allowed: the README documents pointing the Ollama
# endpoint at "a shared inference box on your network", and that box lives here.
PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),         # IPv6 unique-local
)

# Names that resolve to a metadata service without ever looking like one.
BLOCKED_HOSTNAMES = frozenset({
    "metadata.google.internal", "metadata.goog", "instance-data",
    "metadata.azure.com", "metadata",
})


def _exposed() -> bool:
    """Whether the operator has deliberately exposed this app to a network.

    Reads guard.ALLOW_REMOTE_ENV by name rather than importing guard: this
    module is the provider layer and nothing else here knows about the web
    server. Keep the two spellings in step."""
    return os.environ.get("LOGMASKER_ALLOW_REMOTE", "").strip().lower() in (
        "1", "true", "yes")


def _refuse_address(addr, host: str, what: str) -> None:
    """Raise if `addr` is somewhere this app must not be talked into fetching."""
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if any(addr in net for net in BLOCKED_NETWORKS):
        raise ProviderError(
            f"Refusing to use {host} as the {what}: it is (or resolves to) the "
            f"link-local or carrier-grade-NAT address {addr}, which is where "
            "cloud metadata services live.")
    if _exposed() and not addr.is_loopback \
            and any(addr in net for net in PRIVATE_NETWORKS):
        raise ProviderError(
            f"Refusing to use {host} as the {what}: it resolves to the private "
            f"address {addr}, and this instance is exposed "
            "(LOGMASKER_ALLOW_REMOTE), so fetching it would make the app a "
            "probe for the network behind it.")


def _resolved_addresses(host: str):
    """Every address `host` resolves to, or [] when it cannot be resolved.

    An unresolvable name is allowed through unchanged — an internal name this
    machine cannot look up (ollama.internal on a laptop off the VPN) is a
    configuration matter, not an attack. What this closes is the name that
    resolves perfectly well *to* a blocked address: metadata.<wildcard-dns>.io
    and friends never look like 169.254.169.254 until you ask."""
    import socket
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    out = []
    for info in infos:
        try:
            out.append(ipaddress.ip_address(info[4][0]))
        except ValueError:
            continue
    return out


def validate_endpoint(url: str, what: str = "endpoint") -> str:
    """Return `url` unchanged, or raise ProviderError explaining the refusal.

    Note the unavoidable gap: a name is resolved here and again by the HTTP
    client, so a DNS record that changes in between is not caught. Blocking the
    addresses we can see still removes the whole class of "point the endpoint at
    the metadata service" without needing a custom transport."""
    url = (url or "").strip()
    if not url:
        raise ProviderError(f"No {what} configured.")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ProviderError(
            f"The {what} must be an http:// or https:// URL (got "
            f"{parts.scheme or 'no scheme'}).")
    host = (parts.hostname or "").lower()
    if not host:
        raise ProviderError(f"The {what} has no host.")
    if host in BLOCKED_HOSTNAMES:
        raise ProviderError(
            f"Refusing to use {host} as the {what}: that is a cloud metadata "
            "service, not a model endpoint.")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        _refuse_address(literal, host, what)
        return url
    for addr in _resolved_addresses(host):
        _refuse_address(addr, host, what)
    return url



def _post(url: str, headers: dict, payload: dict,
          timeout: int = REQUEST_TIMEOUT) -> dict:
    resp = requests.post(url, headers=headers, data=json.dumps(payload),
                         timeout=timeout)
    if resp.status_code != 200:
        raise ProviderError(f"API error {resp.status_code}: {resp.text[:500]}")
    return resp.json()


def _usage(input_tokens, output_tokens) -> Optional[dict]:
    """Normalise a provider's usage block. None when it reported nothing, so
    callers can tell "no data" apart from a genuine zero."""
    if input_tokens is None and output_tokens is None:
        return None
    try:
        return {"input_tokens": int(input_tokens or 0),
                "output_tokens": int(output_tokens or 0),
                "source": "provider"}
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Per-provider callers. Each returns (response text, usage or None). Usage is
# what the provider itself billed for — the credit dashboard prefers it over
# character-based estimates.
# ---------------------------------------------------------------------------
# Each caller receives `messages`: a list of {"role": "user"|"assistant",
# "content": str} covering the whole (masked) conversation so far, so models
# keep the context of earlier turns.
def _call_anthropic(api_key, model, system, messages, cfg) -> str:
    data = _post(
        "https://api.anthropic.com/v1/messages",
        {"x-api-key": api_key, "anthropic-version": "2023-06-01",
         "content-type": "application/json"},
        {"model": model, "max_tokens": MAX_TOKENS, "system": system,
         "messages": messages},
    )
    if data.get("stop_reason") == "refusal":
        # A 200 with little or no text: say so instead of showing an empty answer.
        raise ProviderError("Claude declined this request (its safety checks "
                            "stopped the answer). Try another model.")
    u = data.get("usage") or {}
    return ("".join(b.get("text", "") for b in data.get("content", [])
                    if b.get("type") == "text").strip(),
            _usage(u.get("input_tokens"), u.get("output_tokens")))


def _call_openai(api_key, model, system, messages, cfg) -> str:
    data = _post(
        "https://api.openai.com/v1/chat/completions",
        {"Authorization": f"Bearer {api_key}",
         "content-type": "application/json"},
        {"model": model,
         "messages": [{"role": "system", "content": system}] + messages},
    )
    return _chat_completion_result(data)


def _chat_completion_result(data: dict):
    """OpenAI-compatible response shape, shared by OpenAI and Azure OpenAI."""
    u = data.get("usage") or {}
    return (data["choices"][0]["message"]["content"].strip(),
            _usage(u.get("prompt_tokens"), u.get("completion_tokens")))


def _call_google(api_key, model, system, messages, cfg) -> str:
    url = (f"https://generativelanguage.googleapis.com/v1beta/models/"
           f"{model}:generateContent?key={api_key}")
    contents = [{"role": "user" if m["role"] == "user" else "model",
                 "parts": [{"text": m["content"]}]} for m in messages]
    data = _post(
        url, {"content-type": "application/json"},
        {"system_instruction": {"parts": [{"text": system}]},
         "contents": contents},
    )
    cand = data.get("candidates", [])
    if not cand:
        raise ProviderError(f"No response from Gemini: {json.dumps(data)[:400]}")
    parts = cand[0].get("content", {}).get("parts", [])
    u = data.get("usageMetadata") or {}
    return ("".join(p.get("text", "") for p in parts).strip(),
            _usage(u.get("promptTokenCount"), u.get("candidatesTokenCount")))


def _call_azure(api_key, model, system, messages, cfg) -> str:
    endpoint = (cfg.get("azure_endpoint") or "").rstrip("/")
    deployment = cfg.get("azure_deployment") or model
    api_version = cfg.get("azure_api_version") or "2024-08-01-preview"
    if not endpoint or not deployment:
        raise ProviderError("Azure endpoint and deployment name are required.")
    endpoint = validate_endpoint(endpoint, "Azure endpoint")
    # Both of these are free text from the setup form and land in a URL, so
    # quote them: an unescaped "?" or "#" in a deployment name silently
    # rewrites the request into something other than what was configured.
    url = (f"{endpoint}/openai/deployments/{quote(deployment, safe='')}"
           f"/chat/completions?api-version={quote(api_version, safe='')}")
    data = _post(
        url, {"api-key": api_key, "content-type": "application/json"},
        {"messages": [{"role": "system", "content": system}] + messages},
    )
    return _chat_completion_result(data)


def _ollama_endpoint(cfg) -> str:
    endpoint = ((cfg or {}).get("ollama_endpoint")
                or OLLAMA_DEFAULT_ENDPOINT).rstrip("/")
    return validate_endpoint(endpoint, "Ollama endpoint")


def _call_ollama(api_key, model, system, messages, cfg) -> str:
    """Local inference via Ollama's native chat API. No key: the model runs on
    this machine, so even the masked text never leaves it."""
    if not model:
        raise ProviderError("Choose a local model first (e.g. llama3.1 — "
                            "pull one with `ollama pull llama3.1`).")
    endpoint = _ollama_endpoint(cfg)
    msgs = ([{"role": "system", "content": system}] if system else []) + messages
    try:
        data = _post(f"{endpoint}/api/chat",
                     {"content-type": "application/json"},
                     {"model": model, "messages": msgs, "stream": False,
                      "options": {"num_predict": MAX_TOKENS}},
                     timeout=LOCAL_TIMEOUT)
    except requests.exceptions.ConnectionError:
        raise ProviderError(f"Could not reach Ollama at {endpoint} — is it "
                            f"running? (`ollama serve`, or open the Ollama app)")
    # Local inference is free, but the counts still drive the usage view.
    return ((data.get("message") or {}).get("content", "").strip(),
            _usage(data.get("prompt_eval_count"), data.get("eval_count")))


_CALLERS = {
    "anthropic": _call_anthropic,
    "openai": _call_openai,
    "google": _call_google,
    "azure": _call_azure,
    "ollama": _call_ollama,
}


def call_with_usage(provider: str, api_key: str, model: str, system: str,
                    messages, cfg: Optional[dict] = None):
    """Send a conversation to `provider`; returns (response text, usage).
    `usage` is {input_tokens, output_tokens, source} as reported by the
    provider, or None when it reported nothing.
    `messages` is a list of {"role": "user"|"assistant", "content": str};
    a plain string is accepted as a single-turn convenience."""
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    if provider not in _CALLERS:
        raise ProviderError(f"Unknown provider: {provider}")
    if not api_key and needs_key(provider):
        raise ProviderError("No API key configured for this provider.")
    return _CALLERS[provider](api_key, model, system, messages, cfg or {})


def call(provider: str, api_key: str, model: str, system: str,
         messages, cfg: Optional[dict] = None,
         usage_out: Optional[dict] = None) -> str:
    """Response text. Pass a dict as `usage_out` to also receive the token
    counts the provider billed for — an out-parameter rather than a second
    return value so this stays the one entry point every caller (and every
    test stub) already talks to."""
    text, usage = call_with_usage(provider, api_key, model, system,
                                  messages, cfg)
    if usage_out is not None and usage:
        usage_out.update(usage)
    return text


def needs_key(provider: str) -> bool:
    """False for providers that authenticate some other way (OAuth) or not at
    all (a local model)."""
    return PROVIDERS.get(provider, {}).get("auth", "apikey") == "apikey"


def reachable(provider: str, cfg: Optional[dict] = None) -> bool:
    """Quick liveness probe for local/keyless providers, used for the setup
    page's status dot. Short timeout: a local endpoint answers instantly."""
    if provider != "ollama":
        return False
    try:
        r = requests.get(f"{_ollama_endpoint(cfg)}/api/version", timeout=2)
        return r.status_code == 200
    except requests.RequestException:
        return False


# ---------------------------------------------------------------------------
# Live model listing — query each provider's catalog so the dropdown never goes
# stale. Best-effort filtering to chat/text models.
# ---------------------------------------------------------------------------
_OPENAI_EXCLUDE = ("audio", "realtime", "transcribe", "tts", "image",
                   "embedding", "search", "moderation", "dall", "whisper")
_GOOGLE_EXCLUDE = ("image", "tts", "embedding", "aqa", "vision", "live",
                   "computer-use", "robotics", "nano-banana", "lyria",
                   "deep-research")


def _get(url: str, headers: dict = None) -> dict:
    r = requests.get(url, headers=headers or {}, timeout=30)
    if r.status_code != 200:
        raise ProviderError(f"List models failed {r.status_code}: {r.text[:300]}")
    return r.json()


def list_models(provider: str, api_key: str, cfg: Optional[dict] = None) -> List[str]:
    """Return chat/text model IDs currently available for `provider`'s key."""
    if provider == "ollama":
        endpoint = _ollama_endpoint(cfg)
        try:
            data = _get(f"{endpoint}/api/tags")
        except requests.exceptions.ConnectionError:
            raise ProviderError(f"Could not reach Ollama at {endpoint} — is it "
                                f"running? (`ollama serve`)")
        return sorted(m.get("name", "") for m in data.get("models", [])
                      if m.get("name"))

    if provider == "anthropic":
        data = _get("https://api.anthropic.com/v1/models",
                    {"x-api-key": api_key, "anthropic-version": "2023-06-01"})
        return [m["id"] for m in data.get("data", [])]

    if provider == "openai":
        data = _get("https://api.openai.com/v1/models",
                    {"Authorization": f"Bearer {api_key}"})
        out = []
        for m in data.get("data", []):
            mid = m.get("id", "")
            low = mid.lower()
            if any(x in low for x in _OPENAI_EXCLUDE):
                continue
            if low.startswith(("gpt", "chatgpt")) or re.match(r"^o\d", low):
                out.append(mid)
        return sorted(set(out))

    if provider == "google":
        data = _get("https://generativelanguage.googleapis.com/v1beta/models"
                    f"?key={api_key}&pageSize=200")
        out = []
        for m in data.get("models", []):
            if "generateContent" not in (m.get("supportedGenerationMethods") or []):
                continue
            name = m.get("name", "").replace("models/", "")
            low = name.lower()
            if any(x in low for x in _GOOGLE_EXCLUDE):
                continue
            if low.startswith(("gemini", "gemma")):
                out.append(name)
        return out

    # azure (deployment-based) and m365copilot have no listable chat catalog here.
    return []


def public_registry() -> dict:
    """Provider metadata safe to expose to the frontend (no secrets)."""
    out = {}
    for pid, meta in PROVIDERS.items():
        out[pid] = {
            "label": meta["label"],
            "models": meta["models"],
            "default_model": meta["default_model"],
            "auth": meta.get("auth", "apikey"),
            "key_label": meta["key_label"],
            "key_url": meta["key_url"],
            "billing_url": meta.get("billing_url", ""),
            "extra_fields": meta["extra_fields"],
            "note": meta.get("note", ""),
        }
    return out
