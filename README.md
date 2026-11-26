# AegisSec Security Workbench

A multi-provider Streamlit security workbench designed for Application Security (AppSec) triage, Governance, Risk, and Compliance (GRC) mapping, threat modeling, and log analysis.

## Operational Modes

- **AppSec & Remediation:** Maps web and API vulnerabilities to OWASP Top 10, WSTG v4.2, and CWE IDs, estimates CVSS v3.1 base scores, and provides secure code fixes.
- **GRC & Compliance:** Aligns technical findings and security controls with ISO/IEC 27001:2022 Annex A, NIST CSF 2.0, and Indonesia's UU No. 27 Tahun 2022 (UU PDP).
- **Log & Payload Triage:** Analyzes raw HTTP requests, Snort/Suricata alerts, and suspicious payloads to identify attack vectors, MITRE ATT&CK techniques, and containment steps.
- **Threat Modeling (STRIDE):** Breaks down system architectures across Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege.

## Key Features

- **Multi-Provider LLM Engine:** Supports Google Gemini, OpenAI (ChatGPT), Anthropic (Claude), and xAI (Grok) via `.env` defaults or Bring Your Own Key (BYOK) in the sidebar.
- **Persistent Session History:** Saves assessment threads locally (`sessions.json`) with multi-turn context across reloads.
- **Assessment Accelerators:** Built-in sample prompts per operational mode for rapid testing.
- **Report Export:** One-click export of active assessment threads into structured Markdown (`.md`) logs.

## Project Structure

```text
aegissec-workbench/
├── .streamlit/
│   └── config.toml      # Dark theme configuration
├── app.py               # Main Streamlit interface and multi-provider API router
├── requirements.txt     # Python dependencies
├── .gitignore           # Excludes .env, sessions.json, and cache files
└── README.md
```

## Local Setup

1. Clone the repository:
   ```bash
   git clone [https://github.com/Timothywm/aegissec-workbench.git](https://github.com/Timothywm/aegissec-workbench.git)
   cd aegissec-workbench
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Create a `.env` file in the project root with at least one provider API key:
   ```env
   GEMINI_API_KEY=your_gemini_api_key
   OPENAI_API_KEY=your_openai_api_key
   ANTHROPIC_API_KEY=your_anthropic_api_key
   XAI_API_KEY=your_xai_api_key
   ```

4. Run the application:
   ```bash
   streamlit run app.py
   ```