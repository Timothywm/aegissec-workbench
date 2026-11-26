import json
import os
import uuid
from datetime import datetime
import streamlit as st
from dotenv import load_dotenv
from google import genai
from google.genai import types
from openai import OpenAI
import anthropic

load_dotenv()

HISTORY_FILE = "sessions.json"

st.set_page_config(
    page_title="AegisSec | AppSec & GRC Workbench",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .block-container {
        padding-top: 3.2rem;
        padding-bottom: 2rem;
        max-width: 960px;
    }
    .header-badge {
        display: inline-block;
        font-family: monospace;
        font-size: 0.75rem;
        letter-spacing: 0.05em;
        color: #60A5FA;
        background: rgba(59, 130, 246, 0.12);
        border: 1px solid rgba(59, 130, 246, 0.3);
        padding: 0.2rem 0.65rem;
        border-radius: 4px;
        margin-bottom: 0.5rem;
    }
    .app-title {
        font-size: 1.85rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        margin-bottom: 0.25rem;
        color: #F9FAFB;
    }
    .app-subtitle {
        font-size: 0.92rem;
        color: #9CA3AF;
        margin-bottom: 1.5rem;
    }
    .stButton > button {
        border-radius: 6px;
        border: 1px solid #374151;
        background-color: #111827;
        color: #E5E7EB;
        font-size: 0.84rem;
        text-align: left;
        transition: border-color 0.15s ease, background-color 0.15s ease;
    }
    .stButton > button:hover {
        border-color: #3B82F6;
        background-color: #1F2937;
        color: #FFFFFF;
    }
    div[data-testid="stChatMessage"] {
        background-color: #111827;
        border: 1px solid #1F2937;
        border-radius: 8px;
        padding: 1rem 1.25rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

PROVIDERS = {
    "Google Gemini": {
        "env_var": "GEMINI_API_KEY",
        "placeholder": "AIzaSy...",
        "models": ["gemini-2.5-flash", "gemini-2.5-pro"],
    },
    "OpenAI (ChatGPT)": {
        "env_var": "OPENAI_API_KEY",
        "placeholder": "sk-proj-...",
        "models": ["gpt-4o", "gpt-4o-mini"],
    },
    "Anthropic (Claude)": {
        "env_var": "ANTHROPIC_API_KEY",
        "placeholder": "sk-ant-...",
        "models": ["claude-sonnet-4-6", "claude-3-5-haiku-latest"],
    },
    "xAI (Grok)": {
        "env_var": "XAI_API_KEY",
        "placeholder": "xai-...",
        "models": ["grok-3", "grok-3-mini"],
    },
}

MODES = {
    "AppSec & Remediation": {
        "desc": "Analisis kerentanan web/API, pemetaan CWE, estimasi CVSS v3.1, dan contoh perbaikan kode aman.",
        "prompt": (
            "You are a Senior Application Security Engineer. Analyze vulnerabilities, map findings to OWASP Top 10 / WSTG v4.2 and CWE IDs, "
            "estimate CVSS v3.1 base scores, and provide concrete, production-ready secure code remediation. "
            "Respond clearly in the user's language (Indonesian or English) using structured technical formatting without filler."
        ),
        "starters": [
            "Buatkan analisis dampak, CWE, dan perbaikan kode PHP PDO untuk celah SQL Injection pada parameter GET.",
            "Jelaskan cara mengamankan implementasi JWT agar kebal terhadap algorithm confusion dan XSS token theft.",
        ],
    },
    "GRC & Compliance": {
        "desc": "Pemetaan kontrol kepatuhan ISO/IEC 27001:2022, NIST CSF 2.0, UU PDP, serta penyusunan kebijakan keamanan.",
        "prompt": (
            "You are a Cybersecurity GRC (Governance, Risk, and Compliance) Lead. Map technical findings and organizational controls "
            "to ISO/IEC 27001:2022 Annex A, NIST CSF 2.0, and Indonesia's UU No. 27 Tahun 2022 (UU PDP). "
            "Provide audit-ready control matrices, risk treatment plans, and concise policy drafts without fluff."
        ),
        "starters": [
            "Petakan kontrol mitigasi kebocoran data database pelanggan ke klausul ISO 27001:2022 dan pasal UU PDP.",
            "Buatkan draf ringkas Incident Response Policy untuk penanganan insiden ransomware skala perusahaan.",
        ],
    },
    "Log & Payload Triage": {
        "desc": "Bedah log HTTP, alert IDS/Snort, atau payload serangan untuk identifikasi vektor dan langkah kontainmen.",
        "prompt": (
            "You are a SOC Tier-3 Incident Responder. Deconstruct raw HTTP requests, Snort/Suricata alerts, web server logs, "
            "or obfuscated payloads. Identify the attack vector, MITRE ATT&CK technique ID, false-positive likelihood, "
            "and immediate containment/detection rules."
        ),
        "starters": [
            "Analisis payload berikut: `1' UNION SELECT null, table_name FROM information_schema.tables-- -` dan cara deteksinya di WAF.",
            "Apa indikator kompromi (IoC) yang harus dicek di log Apache/Nginx jika dicurigai terjadi serangan LFI/Path Traversal?",
        ],
    },
    "Threat Modeling (STRIDE)": {
        "desc": "Identifikasi ancaman arsitektur sistem menggunakan metodologi STRIDE dan kontrol mitigasinya.",
        "prompt": (
            "You are a Security Architect specializing in STRIDE threat modeling. Given an application component or data flow, "
            "systematically break down threats across Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, "
            "and Elevation of Privilege, paired with concrete architectural mitigations."
        ),
        "starters": [
            "Lakukan threat modeling STRIDE untuk fitur upload dokumen KYC (KTP/PDF) pada aplikasi web.",
            "Identifikasi risiko keamanan utama pada arsitektur REST API yang menggunakan API Key statis.",
        ],
    },
}


def load_sessions() -> dict:
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def save_sessions(sessions: dict) -> None:
    try:
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(sessions, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


def create_new_session(mode: str = "AppSec & Remediation") -> str:
    sid = str(uuid.uuid4())[:8]
    st.session_state.sessions[sid] = {
        "title": "New Assessment",
        "mode": mode,
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "messages": [],
    }
    save_sessions(st.session_state.sessions)
    return sid


def generate_reply(provider: str, api_key: str, model: str, system_prompt: str, messages: list) -> str:
    if provider == "Google Gemini":
        client = genai.Client(api_key=api_key, http_options={"api_version": "v1beta"})
        contents = [
            types.Content(
                role="user" if m["role"] == "user" else "model",
                parts=[types.Part.from_text(text=m["content"])],
            )
            for m in messages
        ]
        res = client.models.generate_content(
            model=model,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                temperature=0.25,
            ),
        )
        return res.text

    if provider in ("OpenAI (ChatGPT)", "xAI (Grok)"):
        base_url = "https://api.x.ai/v1" if provider == "xAI (Grok)" else None
        client = OpenAI(api_key=api_key, base_url=base_url)
        formatted = [{"role": "system", "content": system_prompt}] + [
            {"role": m["role"], "content": m["content"]} for m in messages
        ]
        res = client.chat.completions.create(
            model=model,
            messages=formatted,
            temperature=0.25,
        )
        return res.choices[0].message.content

    if provider == "Anthropic (Claude)":
        client = anthropic.Anthropic(api_key=api_key)
        formatted = [{"role": m["role"], "content": m["content"]} for m in messages]
        res = client.messages.create(
            model=model,
            max_tokens=4096,
            system=system_prompt,
            messages=formatted,
            temperature=0.25,
        )
        return res.content[0].text

    raise ValueError(f"Unsupported provider: {provider}")


if "sessions" not in st.session_state:
    st.session_state.sessions = load_sessions()

if not st.session_state.sessions:
    st.session_state.active_sid = create_new_session()
elif "active_sid" not in st.session_state or st.session_state.active_sid not in st.session_state.sessions:
    st.session_state.active_sid = list(st.session_state.sessions.keys())[-1]

current_session = st.session_state.sessions[st.session_state.active_sid]

# Sidebar
with st.sidebar:
    st.markdown("### Assessment Sessions")
    if st.button("+ New Assessment", use_container_width=True):
        st.session_state.active_sid = create_new_session(current_session["mode"])
        st.rerun()

    session_ids = list(st.session_state.sessions.keys())[::-1]
    selected_sid = st.selectbox(
        "Saved History",
        options=session_ids,
        index=session_ids.index(st.session_state.active_sid),
        format_func=lambda sid: f"{st.session_state.sessions[sid]['title']} ({st.session_state.sessions[sid]['updated_at']})",
        label_visibility="collapsed",
    )
    if selected_sid != st.session_state.active_sid:
        st.session_state.active_sid = selected_sid
        st.rerun()

    st.divider()
    st.markdown("### Workspace Configuration")

    selected_mode = st.selectbox(
        "Operational Mode",
        options=list(MODES.keys()),
        index=list(MODES.keys()).index(current_session["mode"]),
    )
    if selected_mode != current_session["mode"]:
        current_session["mode"] = selected_mode
        save_sessions(st.session_state.sessions)

    st.caption(MODES[selected_mode]["desc"])

    selected_provider = st.selectbox("AI Provider", options=list(PROVIDERS.keys()), index=0)
    provider_cfg = PROVIDERS[selected_provider]

    env_key = os.getenv(provider_cfg["env_var"], "")
    user_key = st.text_input(
        f"{selected_provider} API Key",
        type="password",
        placeholder="Loaded from .env" if env_key else provider_cfg["placeholder"],
        help=f"Masukkan API Key {selected_provider} atau atur {provider_cfg['env_var']} di .env.",
    )
    active_api_key = user_key.strip() or env_key

    model_name = st.selectbox("Model", options=provider_cfg["models"], index=0)

    st.divider()
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Delete Session", use_container_width=True):
            del st.session_state.sessions[st.session_state.active_sid]
            if not st.session_state.sessions:
                st.session_state.active_sid = create_new_session(selected_mode)
            else:
                st.session_state.active_sid = list(st.session_state.sessions.keys())[-1]
            save_sessions(st.session_state.sessions)
            st.rerun()

    with col2:
        if current_session["messages"]:
            export_lines = [
                "# AegisSec Assessment Log",
                f"- **Session:** {current_session['title']}",
                f"- **Mode:** {selected_mode}",
                f"- **Provider / Model:** {selected_provider} ({model_name})",
                f"- **Exported:** {datetime.now().strftime('%Y-%m-%d %H:%M')}\n",
                "---\n",
            ]
            for msg in current_session["messages"]:
                role_label = "Analyst" if msg["role"] == "user" else "AegisSec"
                export_lines.append(f"### {role_label}\n{msg['content']}\n")

            st.download_button(
                label="Export .MD",
                data="\n".join(export_lines),
                file_name=f"aegissec-{st.session_state.active_sid}.md",
                mime="text/markdown",
                use_container_width=True,
            )

# Main Area
st.markdown('<div class="header-badge">APPSEC • GRC • THREAT TRIAGE</div>', unsafe_allow_html=True)
st.markdown('<div class="app-title">AegisSec Security Workbench</div>', unsafe_allow_html=True)
st.markdown(
    f'<div class="app-subtitle">Mode: <strong>{selected_mode}</strong> &nbsp;|&nbsp; Engine: <strong>{selected_provider} ({model_name})</strong></div>',
    unsafe_allow_html=True,
)

if not current_session["messages"]:
    st.markdown("##### Sample Assessment Prompts")
    starter_cols = st.columns(2)
    for idx, starter_text in enumerate(MODES[selected_mode]["starters"]):
        with starter_cols[idx]:
            if st.button(starter_text, key=f"starter_{idx}", use_container_width=True):
                st.session_state.pending_prompt = starter_text
                st.rerun()

for message in current_session["messages"]:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])

prompt = st.chat_input(f"Masukkan pertanyaan atau artefak untuk {selected_mode}...")
if "pending_prompt" in st.session_state:
    prompt = st.session_state.pending_prompt
    del st.session_state.pending_prompt

if prompt:
    if not active_api_key:
        st.error(f"API Key untuk {selected_provider} belum diisi. Masukkan di sidebar atau atur {provider_cfg['env_var']} pada file .env.")
        st.stop()

    if not current_session["messages"]:
        current_session["title"] = prompt[:42] + ("..." if len(prompt) > 42 else "")

    current_session["messages"].append({"role": "user", "content": prompt})
    current_session["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M")
    save_sessions(st.session_state.sessions)

    with st.chat_message("user"):
        st.markdown(prompt)

    with st.chat_message("assistant"):
        with st.spinner(f"Analyzing via {selected_provider}..."):
            try:
                reply_text = generate_reply(
                    provider=selected_provider,
                    api_key=active_api_key,
                    model=model_name,
                    system_prompt=MODES[selected_mode]["prompt"],
                    messages=current_session["messages"],
                )
                st.markdown(reply_text)
                current_session["messages"].append({"role": "assistant", "content": reply_text})
                current_session["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M")
                save_sessions(st.session_state.sessions)
                st.rerun()
            except Exception as err:
                st.error(f"Gagal memproses permintaan ({selected_provider}): {err}")