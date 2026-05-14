"""
VENOM SCANNER — AI-Assisted Ethical Hacking Scan Tool
Gradio web interface with multi-provider AI analysis.

Run:  python app.py
"""

import asyncio
import gradio as gr

from scanner import run_scan, get_port_list
from ai_analyzer import (
    load_config,
    save_config,
    analyze_scan,
    check_ollama_health,
)


# ──────────────────────────────────────────────
# Config helpers
# ──────────────────────────────────────────────

_cfg = load_config()


def _save(**kwargs):
    """Update and persist config keys."""
    for k, v in kwargs.items():
        if k.startswith("api_key_"):
            provider = k.replace("api_key_", "")
            _cfg.setdefault("api_keys", {})[provider] = v
        else:
            _cfg[k] = v
    save_config(_cfg)


# ──────────────────────────────────────────────
# Scan handler
# ──────────────────────────────────────────────

def run_scan_handler(
    target: str,
    port_preset: str,
    custom_ports: str,
    timeout: float,
    ai_provider: str,
    openai_key: str,
    gemini_key: str,
    anthropic_key: str,
    ollama_model: str,
    ollama_url: str,
    progress=gr.Progress(),
):
    """Main scan handler — runs scan then AI analysis."""

    # ── save settings ──
    _cfg["ai_provider"] = ai_provider
    _cfg["api_keys"]["openai"] = openai_key
    _cfg["api_keys"]["gemini"] = gemini_key
    _cfg["api_keys"]["anthropic"] = anthropic_key
    _cfg["ollama_model"] = ollama_model
    _cfg["ollama_url"] = ollama_url
    _cfg["last_target"] = target
    _cfg["last_port_range"] = port_preset
    _cfg["last_custom_ports"] = custom_ports
    _cfg["last_timeout"] = timeout
    save_config(_cfg)

    if not target.strip():
        return (
            "⚠️ Please enter a target.",
            "No scan run.",
            "No analysis available.",
        )

    # ── resolve ports ──
    ports = get_port_list(port_preset, custom_ports)

    # ── run the scan ──
    progress(0, desc="🔍 Starting scan...")

    def progress_cb(fraction):
        progress(fraction, desc=f"Scanning... {int(fraction * 100)}%")

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        scan_data = loop.run_until_complete(
            run_scan(
                target=target.strip(),
                ports=ports,
                timeout=timeout,
                progress_callback=progress_cb,
            )
        )
    finally:
        loop.close()

    results = scan_data["results"]

    # ── build results table ──
    if results:
        risk_icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
        table_lines = ["| Port | State | Service | Banner | Risk |",
                       "|------|-------|---------|--------|------|"]
        for r in results:
            icon = risk_icons.get(r["risk_level"], "⚪")
            banner_short = (r.get("banner", "") or "")[:60].replace("|", "\\|")
            svc = (r.get("service", "") or "").replace("|", "\\|")
            table_lines.append(
                f"| {r['port']} | {r['state']} | {svc} | {banner_short} | {icon} {r['risk_level'].upper()} |"
            )
        table_md = "\n".join(table_lines)
    else:
        table_md = "*No open ports found.*"

    # ── build summary ──
    summary = (
        f"**Target:** `{scan_data['target']}`\n\n"
        f"**Ports scanned:** {scan_data['total_ports_scanned']}\n\n"
        f"**Open ports:** {scan_data['open_ports_count']}\n\n"
        f"**Duration:** {scan_data['duration_seconds']}s\n\n"
        f"**Time:** {scan_data['scan_time']}"
    )

    # ── AI analysis ──
    progress(0.95, desc="🤖 Analyzing results...")
    analysis_text, provider_used = analyze_scan(results, target.strip(), _cfg)
    analysis_header = f"*AI Provider: {provider_used}*\n\n"
    full_analysis = analysis_header + analysis_text

    return table_md, summary, full_analysis


# ──────────────────────────────────────────────
# Ollama health check handler
# ──────────────────────────────────────────────

def check_ollama_handler(ollama_url: str):
    healthy, msg = check_ollama_health(ollama_url)
    icon = "🟢" if healthy else "🔴"
    return f"{icon} {msg}"


# ──────────────────────────────────────────────
# Provider visibility toggles
# ──────────────────────────────────────────────

def update_provider_visibility(provider: str):
    """Show/hide API key fields based on selected provider."""
    return (
        gr.update(visible=(provider == "openai")),     # openai key
        gr.update(visible=(provider == "gemini")),     # gemini key
        gr.update(visible=(provider == "anthropic")),  # anthropic key
        gr.update(visible=(provider == "ollama")),     # ollama model
        gr.update(visible=(provider == "ollama")),     # ollama url
        gr.update(visible=(provider == "ollama")),     # ollama check btn
        gr.update(visible=(provider == "ollama")),     # ollama status
    )


# ──────────────────────────────────────────────
# Custom CSS — dark cybersecurity theme
# ──────────────────────────────────────────────

CUSTOM_CSS = """
/* Global dark overrides */
.gradio-container {
    max-width: 1100px !important;
    font-family: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace !important;
}

/* Neon accent color */
:root {
    --venom-green: #39ff14;
    --venom-dark: #0a0f0d;
    --venom-card: #111916;
    --venom-border: #1a2f22;
}

/* Title styling */
#venom-title {
    text-align: center;
    background: linear-gradient(135deg, #0a0f0d 0%, #111916 100%);
    border: 1px solid #1a2f22;
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 8px;
}
#venom-title h1 {
    background: linear-gradient(90deg, #39ff14, #00ff88, #39ff14);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    font-size: 2.2em;
    font-weight: 800;
    letter-spacing: 3px;
    margin: 0;
}
#venom-title p {
    color: #6faa7f;
    font-size: 0.85em;
    margin: 4px 0 0 0;
}

/* Disclaimer banner */
#disclaimer-banner {
    text-align: center;
    font-size: 0.75em;
    color: #ff6b6b;
    padding: 6px;
    border: 1px solid #3a1f1f;
    border-radius: 6px;
    background: #1a0f0f;
    margin-bottom: 8px;
}

/* Results panel */
.result-panel {
    border: 1px solid #1a2f22 !important;
    border-radius: 8px !important;
    background: #0d1210 !important;
}

/* Scan button */
#scan-btn {
    background: linear-gradient(135deg, #1a3a25, #0d2818) !important;
    border: 1px solid #39ff14 !important;
    color: #39ff14 !important;
    font-weight: 700 !important;
    font-size: 1.1em !important;
    letter-spacing: 2px !important;
    transition: all 0.3s ease !important;
}
#scan-btn:hover {
    background: linear-gradient(135deg, #39ff14, #00ff88) !important;
    color: #0a0f0d !important;
    box-shadow: 0 0 20px rgba(57, 255, 20, 0.4) !important;
}
"""

# ──────────────────────────────────────────────
# Build Gradio UI
# ──────────────────────────────────────────────

VENOM_THEME = gr.themes.Base(
    primary_hue=gr.themes.colors.green,
    secondary_hue=gr.themes.colors.emerald,
    neutral_hue=gr.themes.colors.gray,
).set(
    body_background_fill="#080c0a",
    body_background_fill_dark="#080c0a",
    block_background_fill="#0d1210",
    block_background_fill_dark="#0d1210",
    block_border_color="#1a2f22",
    block_border_color_dark="#1a2f22",
    block_label_text_color="#6faa7f",
    block_label_text_color_dark="#6faa7f",
    block_title_text_color="#39ff14",
    block_title_text_color_dark="#39ff14",
    input_background_fill="#111916",
    input_background_fill_dark="#111916",
    input_border_color="#1a2f22",
    input_border_color_dark="#1a2f22",
    button_primary_background_fill="#1a3a25",
    button_primary_background_fill_dark="#1a3a25",
    button_primary_border_color="#39ff14",
    button_primary_border_color_dark="#39ff14",
    button_primary_text_color="#39ff14",
    button_primary_text_color_dark="#39ff14",
)


def create_app():
    cfg = load_config()

    with gr.Blocks(
        title="VENOM SCANNER",
    ) as app:

        # ── Title ──
        gr.HTML(
            """
            <div id="venom-title">
                <h1>☠ VENOM SCANNER</h1>
                <p>AI-Assisted Ethical Hacking &amp; Port Scanning Tool</p>
            </div>
            <div id="disclaimer-banner">
                ⚠️ FOR AUTHORIZED SECURITY TESTING ONLY — Only scan targets you have explicit permission to test.
            </div>
            """,
        )

        with gr.Tabs():
            # ════════════════════════════════════════
            #  TAB 1: SCANNER
            # ════════════════════════════════════════
            with gr.Tab("🔍 Scanner", id="scanner-tab"):
                with gr.Row():
                    # ── Left column: inputs ──
                    with gr.Column(scale=1):
                        gr.Markdown("### Target Configuration")
                        target_input = gr.Textbox(
                            label="Target Host",
                            value=cfg.get("last_target", "scanme.nmap.org"),
                            placeholder="IP address or hostname",
                            info="Only scan authorized targets!",
                        )
                        port_preset = gr.Dropdown(
                            label="Port Range",
                            choices=["top_20", "top_100", "custom"],
                            value=cfg.get("last_port_range", "top_100"),
                            info="top_20 = fast, top_100 = standard, custom = specify below",
                        )
                        custom_ports = gr.Textbox(
                            label="Custom Ports",
                            value=cfg.get("last_custom_ports", ""),
                            placeholder="e.g. 80,443,8080 or 1-1024",
                            visible=(cfg.get("last_port_range") == "custom"),
                        )
                        timeout_slider = gr.Slider(
                            label="Timeout (seconds)",
                            minimum=0.3,
                            maximum=5.0,
                            step=0.1,
                            value=cfg.get("last_timeout", 1.0),
                        )

                        scan_btn = gr.Button(
                            "⚡ RUN SCAN",
                            variant="primary",
                            elem_id="scan-btn",
                            size="lg",
                        )

                    # ── Right column: results ──
                    with gr.Column(scale=2):
                        gr.Markdown("### Scan Results")
                        results_md = gr.Markdown(
                            value="*Run a scan to see results here.*",
                            elem_classes="result-panel",
                        )
                        summary_md = gr.Markdown(
                            value="",
                            label="Summary",
                        )

                # ── AI Analysis (full width) ──
                gr.Markdown("### 🤖 AI Security Analysis")
                analysis_md = gr.Markdown(
                    value="*AI analysis will appear here after scanning.*",
                    elem_classes="result-panel",
                )

                # ── Show/hide custom ports ──
                port_preset.change(
                    fn=lambda p: gr.update(visible=(p == "custom")),
                    inputs=port_preset,
                    outputs=custom_ports,
                )

            # ════════════════════════════════════════
            #  TAB 2: SETTINGS
            # ════════════════════════════════════════
            with gr.Tab("⚙️ Settings", id="settings-tab"):
                gr.Markdown("### AI Provider Configuration")
                gr.Markdown(
                    "Choose your AI backend. Settings are **saved automatically** — "
                    "you won't need to re-enter them next time."
                )

                ai_provider = gr.Dropdown(
                    label="AI Provider",
                    choices=["ollama", "openai", "gemini", "anthropic", "offline"],
                    value=cfg.get("ai_provider", "offline"),
                    info="Select which AI to use for scan analysis",
                )

                # Provider-specific fields
                openai_key = gr.Textbox(
                    label="OpenAI API Key",
                    value=cfg.get("api_keys", {}).get("openai", ""),
                    placeholder="sk-...",
                    type="password",
                    visible=(cfg.get("ai_provider") == "openai"),
                )
                gemini_key = gr.Textbox(
                    label="Google Gemini API Key",
                    value=cfg.get("api_keys", {}).get("gemini", ""),
                    placeholder="AIza...",
                    type="password",
                    visible=(cfg.get("ai_provider") == "gemini"),
                )
                anthropic_key = gr.Textbox(
                    label="Anthropic API Key",
                    value=cfg.get("api_keys", {}).get("anthropic", ""),
                    placeholder="sk-ant-...",
                    type="password",
                    visible=(cfg.get("ai_provider") == "anthropic"),
                )
                ollama_model = gr.Textbox(
                    label="Ollama Model Name",
                    value=cfg.get("ollama_model", "llama3"),
                    placeholder="llama3, mistral, phi3, gemma...",
                    visible=(cfg.get("ai_provider") == "ollama"),
                )
                ollama_url = gr.Textbox(
                    label="Ollama URL",
                    value=cfg.get("ollama_url", "http://localhost:11434"),
                    visible=(cfg.get("ai_provider") == "ollama"),
                )
                ollama_check_btn = gr.Button(
                    "🔌 Test Ollama Connection",
                    visible=(cfg.get("ai_provider") == "ollama"),
                )
                ollama_status = gr.Markdown(
                    value="",
                    visible=(cfg.get("ai_provider") == "ollama"),
                )

                # Toggle visibility based on provider
                ai_provider.change(
                    fn=update_provider_visibility,
                    inputs=ai_provider,
                    outputs=[
                        openai_key,
                        gemini_key,
                        anthropic_key,
                        ollama_model,
                        ollama_url,
                        ollama_check_btn,
                        ollama_status,
                    ],
                )

                # Ollama health check
                ollama_check_btn.click(
                    fn=check_ollama_handler,
                    inputs=ollama_url,
                    outputs=ollama_status,
                )

            # ════════════════════════════════════════
            #  TAB 3: HOW TO USE
            # ════════════════════════════════════════
            with gr.Tab("📖 How To Use", id="help-tab"):
                gr.Markdown(
                    """
# How To Use VENOM SCANNER 🐍

**A step-by-step guide (easy to follow!)**

---

## What Is This Tool?

VENOM SCANNER is a tool that checks computers on a network to see which
"doors" (called **ports**) are open. Think of it like checking all the
windows and doors on a house to see which ones are unlocked. Security
people use this to find problems before bad guys do!

---

## Step 1: Open the Tool

1. Open your **terminal** (Command Prompt or PowerShell on Windows)
2. Go to the venom-scanner folder
3. Type: `python app.py`
4. A web page will open in your browser — that's the scanner!

---

## Step 2: Pick Your AI Helper (Settings Tab)

The tool has a smart AI helper that explains what it finds. You get to choose which AI to use:

| Option | What It Is | What You Need |
|--------|-----------|---------------|
| **Ollama** | AI that runs on YOUR computer | Install Ollama + download a model |
| **OpenAI** | ChatGPT's brain | An API key from openai.com |
| **Gemini** | Google's AI | An API key from Google |
| **Anthropic** | Claude AI | An API key from Anthropic |
| **Offline** | Built-in smart database | Nothing! Always works |

### To set it up:
1. Click the **⚙️ Settings** tab
2. Pick your AI from the dropdown
3. If you picked a cloud AI, paste your API key in the box
4. If you picked Ollama, type your model name (like `llama3`)
5. Your settings are **saved automatically** — you won't have to do this again!

---

## Step 3: Run a Scan (Scanner Tab)

1. Click the **🔍 Scanner** tab
2. The **Target Host** box already has the practice target filled in
   - ⚠️ Only scan computers you have permission to scan!
3. Pick how many ports to check:
   - **top_20** = Super fast, checks the 20 most common ports
   - **top_100** = Normal speed, checks 100 common ports
   - **custom** = You type in exactly which ports you want
4. Click the big green **⚡ RUN SCAN** button
5. Wait for it to finish (you'll see a progress bar)

---

## Step 4: Read Your Results

After the scan finishes, you'll see:

### The Results Table
Shows every open port it found:
- **Port** = The door number
- **Service** = What's running there (like a web server or email)
- **Banner** = Extra info the service shared about itself
- **Risk** = How dangerous that open port could be:
  - 🟢 Low = Probably fine
  - 🟡 Medium = Worth checking out
  - 🟠 High = Could be a problem
  - 🔴 Critical = Needs attention right away!

### The AI Analysis
Below the table, the AI gives you a full report:
- What each service does (in plain English)
- What problems could exist
- What a security tester should look at
- How to fix any issues found

---

## Step 5: Share Your Results

When you start the tool, it gives you a **public link** you can share
with your teacher or team. Anyone with the link can see and use the scanner!

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| "No open ports found" | The target might be blocking scans. Try a different target. |
| AI analysis says "error" | Check your API key in Settings, or switch to Offline mode. |
| Ollama not connecting | Make sure Ollama is running (`ollama serve` in another terminal). |
| Scan is slow | Use **top_20** for a faster scan, or increase the timeout slider. |

---

## Important Rules ⚠️

1. **ONLY scan computers you have permission to scan**
2. This tool is for **learning and authorized testing only**
3. Scanning without permission is **illegal** — don't do it!
4. The practice target (`scanme.nmap.org`) is safe to scan — they allow it

---

*Happy scanning! 🐍⚡*
                    """
                )

        # ── Wire up scan button ──
        scan_btn.click(
            fn=run_scan_handler,
            inputs=[
                target_input,
                port_preset,
                custom_ports,
                timeout_slider,
                ai_provider,
                openai_key,
                gemini_key,
                anthropic_key,
                ollama_model,
                ollama_url,
            ],
            outputs=[results_md, summary_md, analysis_md],
        )

    return app


# ──────────────────────────────────────────────
# Launch
# ──────────────────────────────────────────────

if __name__ == "__main__":
    app = create_app()
    app.launch(
        share=True,
        server_name="0.0.0.0",
        server_port=7860,
        theme=VENOM_THEME,
        css=CUSTOM_CSS,
    )
