"""
VENOM SCANNER — Multi-Provider AI Analyzer
Supports: Ollama (local) | OpenAI | Google Gemini | Anthropic | Offline fallback
Settings persist in config.json so you never have to re-enter API keys.
"""

import json
import os
import requests

from vuln_db import generate_offline_report

# ---------- config persistence ----------

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

DEFAULT_CONFIG = {
    "ai_provider": "offline",
    "api_keys": {
        "openai": "",
        "gemini": "",
        "anthropic": "",
    },
    "ollama_model": "llama3",
    "ollama_url": "http://localhost:11434",
    "last_target": "scanme.nmap.org",
    "last_port_range": "top_100",
    "last_custom_ports": "",
    "last_timeout": 1.0,
}


def load_config() -> dict:
    """Load saved config or return defaults."""
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r") as f:
                saved = json.load(f)
            # Merge with defaults so new keys are always present
            merged = {**DEFAULT_CONFIG, **saved}
            merged["api_keys"] = {**DEFAULT_CONFIG["api_keys"], **saved.get("api_keys", {})}
            return merged
        except (json.JSONDecodeError, IOError):
            return DEFAULT_CONFIG.copy()
    return DEFAULT_CONFIG.copy()


def save_config(config: dict):
    """Save config to disk."""
    try:
        with open(CONFIG_PATH, "w") as f:
            json.dump(config, f, indent=2)
    except IOError:
        pass  # silently fail if we can't write


# ---------- security prompt ----------

SYSTEM_PROMPT = """You are VENOM, an expert cybersecurity analyst AI assistant built into an ethical hacking scanner tool.

Your job is to analyze port scan results and provide a professional security assessment.

For each open port found, you must:
1. Identify the service and explain what it does in simple terms
2. Assess the risk level (Critical / High / Medium / Low)
3. List known vulnerabilities and CVEs relevant to that service
4. Describe realistic attack vectors an ethical penetration tester would consider
5. Provide actionable hardening recommendations

Format your response in clean Markdown with headers, bullet points, and risk indicators.
Use these risk icons: 🔴 Critical | 🟠 High | 🟡 Medium | 🟢 Low

Start with a risk summary, then give detailed per-port analysis.
Be thorough but clear — write so that a security student can learn from your analysis.
End with an overall security posture assessment and top 3 priority recommendations."""


def _build_user_prompt(scan_results: list, target: str) -> str:
    """Build the user message with scan results for AI analysis."""
    if not scan_results:
        return f"I scanned {target} and found no open ports. Provide a brief analysis of what this means."

    lines = [f"I scanned the target **{target}** and found the following open ports:\n"]
    for r in scan_results:
        line = f"- Port {r['port']}: {r.get('service', 'unknown')} (state: {r.get('state', 'open')})"
        if r.get("banner"):
            line += f" — Banner: `{r['banner'][:100]}`"
        lines.append(line)

    lines.append(f"\nTotal open ports: {len(scan_results)}")
    lines.append("\nPlease provide a complete security analysis of these findings.")
    return "\n".join(lines)


# ---------- provider implementations ----------

def _analyze_ollama(scan_results: list, target: str, config: dict) -> str:
    """Send scan results to local Ollama for analysis."""
    url = config.get("ollama_url", "http://localhost:11434").rstrip("/")
    model = config.get("ollama_model", "llama3")

    try:
        resp = requests.post(
            f"{url}/api/generate",
            json={
                "model": model,
                "prompt": _build_user_prompt(scan_results, target),
                "system": SYSTEM_PROMPT,
                "stream": False,
            },
            timeout=120,
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("response", "No response from Ollama.")
    except requests.ConnectionError:
        return None  # signals fallback
    except Exception as e:
        return f"⚠️ Ollama error: {str(e)}"


def _analyze_openai(scan_results: list, target: str, api_key: str) -> str:
    """Send scan results to OpenAI API."""
    try:
        resp = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": _build_user_prompt(scan_results, target)},
                ],
                "max_tokens": 2000,
                "temperature": 0.3,
            },
            timeout=60,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]
    except requests.HTTPError as e:
        if e.response and e.response.status_code == 401:
            return "⚠️ Invalid OpenAI API key. Please check your key in Settings."
        return f"⚠️ OpenAI API error: {str(e)}"
    except Exception as e:
        return f"⚠️ OpenAI error: {str(e)}"


def _analyze_gemini(scan_results: list, target: str, api_key: str) -> str:
    """Send scan results to Google Gemini API."""
    try:
        resp = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}",
            headers={"Content-Type": "application/json"},
            json={
                "contents": [
                    {
                        "parts": [
                            {"text": f"{SYSTEM_PROMPT}\n\n{_build_user_prompt(scan_results, target)}"}
                        ]
                    }
                ],
                "generationConfig": {
                    "maxOutputTokens": 2000,
                    "temperature": 0.3,
                },
            },
            timeout=60,
        )
        resp.raise_for_status()
        data = resp.json()
        candidates = data.get("candidates", [])
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            if parts:
                return parts[0].get("text", "No response from Gemini.")
        return "No response from Gemini."
    except requests.HTTPError as e:
        if e.response and e.response.status_code == 400:
            return "⚠️ Invalid Gemini API key. Please check your key in Settings."
        return f"⚠️ Gemini API error: {str(e)}"
    except Exception as e:
        return f"⚠️ Gemini error: {str(e)}"


def _analyze_anthropic(scan_results: list, target: str, api_key: str) -> str:
    """Send scan results to Anthropic Claude API."""
    try:
        resp = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            json={
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 2000,
                "system": SYSTEM_PROMPT,
                "messages": [
                    {"role": "user", "content": _build_user_prompt(scan_results, target)},
                ],
            },
            timeout=60,
        )
        resp.raise_for_status()
        data = resp.json()
        content = data.get("content", [])
        if content:
            return content[0].get("text", "No response from Claude.")
        return "No response from Claude."
    except requests.HTTPError as e:
        if e.response and e.response.status_code == 401:
            return "⚠️ Invalid Anthropic API key. Please check your key in Settings."
        return f"⚠️ Anthropic API error: {str(e)}"
    except Exception as e:
        return f"⚠️ Anthropic error: {str(e)}"


# ---------- public interface ----------

def analyze_scan(scan_results: list, target: str, config: dict | None = None) -> tuple[str, str]:
    """
    Analyze scan results using the configured AI provider.

    Returns:
        (analysis_text, provider_used)
    """
    if config is None:
        config = load_config()

    provider = config.get("ai_provider", "offline")
    results_list = scan_results if isinstance(scan_results, list) else []

    if provider == "ollama":
        result = _analyze_ollama(results_list, target, config)
        if result is None:
            # Ollama not available — fall back to offline
            return generate_offline_report(results_list), "offline (Ollama unavailable)"
        return result, f"Ollama ({config.get('ollama_model', 'llama3')})"

    elif provider == "openai":
        api_key = config.get("api_keys", {}).get("openai", "")
        if not api_key:
            return generate_offline_report(results_list), "offline (no OpenAI key)"
        return _analyze_openai(results_list, target, api_key), "OpenAI (GPT-4o-mini)"

    elif provider == "gemini":
        api_key = config.get("api_keys", {}).get("gemini", "")
        if not api_key:
            return generate_offline_report(results_list), "offline (no Gemini key)"
        return _analyze_gemini(results_list, target, api_key), "Google Gemini"

    elif provider == "anthropic":
        api_key = config.get("api_keys", {}).get("anthropic", "")
        if not api_key:
            return generate_offline_report(results_list), "offline (no Anthropic key)"
        return _analyze_anthropic(results_list, target, api_key), "Anthropic Claude"

    else:
        return generate_offline_report(results_list), "Offline Engine"


def check_ollama_health(url: str = "http://localhost:11434") -> tuple[bool, str]:
    """Check if Ollama is running and responsive."""
    try:
        resp = requests.get(f"{url.rstrip('/')}/api/tags", timeout=5)
        resp.raise_for_status()
        models = resp.json().get("models", [])
        model_names = [m.get("name", "?") for m in models]
        return True, f"Connected. Models: {', '.join(model_names) if model_names else 'none found'}"
    except requests.ConnectionError:
        return False, "Ollama is not running. Start it with: ollama serve"
    except Exception as e:
        return False, f"Error: {str(e)}"
