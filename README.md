# ☠ VENOM SCANNER

**AI-Assisted Ethical Hacking & Port Scanning Tool**

A Python-based web tool that scans network targets for open ports and services, then uses AI to analyze the results and provide security insights. Built with [Gradio](https://gradio.app/) for an easy-to-use web interface.

---

## ✨ Features

- **TCP Port Scanning** — Fast, async socket-based scanning (no admin/root required)
- **Service Detection** — Identifies running services via port mapping & banner grabbing
- **AI-Powered Analysis** — Multiple AI options for intelligent vulnerability assessment:
  - 🟢 **Ollama** — Run AI locally on your machine (free, private)
  - 🌐 **OpenAI** — Use GPT-4o-mini with your API key
  - 🌐 **Google Gemini** — Use Gemini with your API key
  - 🌐 **Anthropic** — Use Claude with your API key
  - 🔴 **Offline** — Built-in vulnerability database (always works, no AI needed)
- **Persistent Settings** — API keys and preferences are saved automatically
- **Shareable Link** — Generates a public URL for sharing with teammates
- **Risk Assessment** — Color-coded risk levels for every open port
- **Dark Hacker Theme** — Because aesthetics matter 🐍

---

## 📋 Requirements

- Python 3.10+
- Internet access to the scan target
- (Optional) [Ollama](https://ollama.ai/) for local AI
- (Optional) API key for OpenAI, Google Gemini, or Anthropic

---

## 🚀 Quick Start

### 1. Clone the repo

```bash
git clone https://github.com/YOUR-USERNAME/venom-scanner.git
cd venom-scanner
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the tool

```bash
python app.py
```

The web interface will open in your browser at `http://localhost:7860` and a shareable public link will be generated.

---

## 🤖 Setting Up AI (Optional)

### Option A: Ollama (Local AI — Free & Private)

1. Install Ollama: https://ollama.ai/
2. Download a model: `ollama pull llama3`
3. Start Ollama: `ollama serve`
4. In VENOM SCANNER, go to **Settings** → select **Ollama** → enter model name

### Option B: Cloud AI (API Key)

1. Get an API key from [OpenAI](https://platform.openai.com/), [Google AI](https://aistudio.google.com/), or [Anthropic](https://console.anthropic.com/)
2. In VENOM SCANNER, go to **Settings** → select your provider → paste your key
3. Keys are saved locally in `config.json` (gitignored — never pushed to GitHub)

### Option C: Offline Mode

No setup needed! The built-in vulnerability database provides analysis for all common ports with CVEs, attack vectors, and recommendations.

---

## 📖 How To Use (Simple Version)

1. **Open the tool** — Run `python app.py` and a web page opens
2. **Go to Settings** — Pick your AI helper and enter your API key (if using one)
3. **Go to Scanner** — The target is already filled in
4. **Click "RUN SCAN"** — Wait for the progress bar to finish
5. **Read your results** — See the port table and AI analysis below it
6. **Share if needed** — Copy the public link from the terminal

---

## ⚠️ Legal Disclaimer

**This tool is for authorized security testing and educational purposes only.**

- Only scan targets you have explicit permission to test
- Unauthorized scanning is illegal in most jurisdictions
- The default target (`scanme.nmap.org`) allows scanning for testing purposes
- The author is not responsible for misuse of this tool

---

## 📁 Project Structure

```
venom-scanner/
├── app.py              # Gradio web interface
├── scanner.py          # Async TCP scanning engine
├── ai_analyzer.py      # Multi-provider AI integration
├── vuln_db.py          # Offline vulnerability database
├── requirements.txt    # Python dependencies
├── config.json         # Saved settings (gitignored)
├── .gitignore          # Git ignore rules
└── README.md           # This file
```

---

## 🛡️ Built For

IST4620 — Ethical Hacking & Penetration Testing

---

*Made with 🐍 Python + ⚡ Gradio*
