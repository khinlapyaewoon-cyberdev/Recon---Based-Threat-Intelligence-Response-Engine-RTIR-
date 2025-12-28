#!/usr/bin/env python3
"""
RTIR v1.0: Recon-based Threat Intelligence & Response Engine
- Threat intelligence inference from recon TXT
- NLP-based indicator correlation
- MITRE ATT&CK + OWASP + Kill Chain mapping
- LLaMA-powered defensive response generation
- Single consolidated LLaMA request (timeout-safe)
- Structured TXT output
"""

import os
import streamlit as st
import pandas as pd
from huggingface_hub import InferenceClient

# ==================================================
# 🔐 CLEAR PROXIES
# ==================================================
for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]:
    os.environ[k] = ""

# ==================================================
# 🔐 HF CONFIG
# ==================================================
HF_TOKEN = "HF_TOKEN"
MODEL = "meta-llama/Llama-3.1-8B-Instruct"

llama = InferenceClient(model=MODEL, token=HF_TOKEN)

# ==================================================
# 🧠 THREAT INTELLIGENCE KNOWLEDGE BASE
# ==================================================
THREAT_INTEL_DB = {
    "Reconnaissance Exposure": {
        "indicators": [
            "directory listing", "stack trace", "robots.txt",
            "swagger", "openapi", "verbose error"
        ],
        "mitre": ["TA0043"],
        "owasp": ["A06"],
        "kill_chain": ["Reconnaissance"]
    },

    "Credential Access Threat": {
        "indicators": [
            "login", "signin", "jwt", "basic auth",
            "password reset", "token"
        ],
        "mitre": ["TA0006"],
        "owasp": ["A07"],
        "kill_chain": ["Delivery", "Exploitation"]
    },

    "Injection & Execution Threat": {
        "indicators": [
            "sql", "xpath", "template", "file upload",
            "deserialization", "eval"
        ],
        "mitre": ["TA0005", "TA0002"],
        "owasp": ["A03", "A05"],
        "kill_chain": ["Weaponization", "Exploitation"]
    },

    "Data Exposure & Exfiltration Threat": {
        "indicators": [
            "public bucket", "open database", "export",
            "download all", ".env", "config file"
        ],
        "mitre": ["TA0010"],
        "owasp": ["A02"],
        "kill_chain": ["Exfiltration"]
    },

    "Infrastructure Abuse Threat": {
        "indicators": [
            "open port", "ssh", "rdp", "kubernetes",
            "docker", "0.0.0.0/0"
        ],
        "mitre": ["TA0001"],
        "owasp": ["A05"],
        "kill_chain": ["Exploitation", "Installation"]
    },

    "Automation & DoS Threat": {
        "indicators": [
            "no rate limit", "captcha missing",
            "429 missing", "resource exhaustion"
        ],
        "mitre": ["TA0040"],
        "owasp": ["A10"],
        "kill_chain": ["Delivery", "Exploitation"]
    },

    "Supply Chain Threat": {
        "indicators": [
            "npm", "pip", "third-party script",
            "outdated dependency"
        ],
        "mitre": ["TA0005"],
        "owasp": ["A09"],
        "kill_chain": ["Weaponization", "Delivery"]
    }
}

# ==================================================
# 🔎 NLP-STYLE THREAT DETECTION
# ==================================================
def detect_threats(text):
    text = text.lower()
    detected = {}

    for threat, data in THREAT_INTEL_DB.items():
        count = sum(ind in text for ind in data["indicators"])
        if count > 0:
            detected[threat] = {
                "count": count,
                "mitre": data["mitre"],
                "owasp": data["owasp"],
                "kill_chain": data["kill_chain"]
            }

    return detected

# ==================================================
# ⚠️ RISK SCORING
# ==================================================
def compute_risk(count, base=4):
    return min(10, base + count)

# ==================================================
# 🧠 LLaMA DEFENSIVE RESPONSE GENERATION
# ==================================================
def llama_response(threats, temperature):
    summary = "\n".join(
        [f"- {t}: {d['count']} indicators" for t, d in threats.items()]
    )

    prompt = f"""
You are a senior cyber threat intelligence analyst.

Based on the following detected threat intelligence from recon data:

{summary}

Generate a DEFENSIVE response playbook including:
1. Threat overview
2. Likely attacker objectives
3. Risk to organization
4. Immediate response actions
5. Containment steps
6. Long-term mitigation controls
7. Monitoring & detection improvements

Do NOT include exploits, payloads, or bypass techniques.
"""

    response = llama.chat.completions.create(
        messages=[
            {"role": "system", "content": "You are a defensive cyber threat intelligence analyst."},
            {"role": "user", "content": prompt}
        ],
        temperature=temperature,
        max_tokens=2500
    )

    return response.choices[0].message.content.strip()

# ==================================================
# 📄 TXT REPORT
# ==================================================
def generate_txt(filename, threats, risks, analysis):
    out = f"RTIR_Report_{filename}.txt"

    with open(out, "w", encoding="utf-8") as f:
        f.write("="*70 + "\n")
        f.write("RECON-BASED THREAT INTELLIGENCE REPORT\n")
        f.write("="*70 + "\n\n")

        for t, d in threats.items():
            f.write(f"Threat Type: {t}\n")
            f.write(f"Indicators Found: {d['count']}\n")
            f.write(f"Risk Score: {risks[t]}/10\n")
            f.write(f"MITRE ATT&CK: {', '.join(d['mitre'])}\n")
            f.write(f"OWASP Top-10: {', '.join(d['owasp'])}\n")
            f.write(f"Kill Chain Stage: {', '.join(d['kill_chain'])}\n")
            f.write("-"*60 + "\n")

        f.write("\n=== DEFENSIVE RESPONSE PLAYBOOK ===\n\n")
        f.write(analysis + "\n")
        f.write("="*70 + "\n")

    return out

# ==================================================
# 🖥️ STREAMLIT UI
# ==================================================
st.set_page_config(page_title="RTIR v1.0", layout="wide")
st.title("🧠 RTIR v1.0 – Recon Threat Intelligence & Response")

temperature = st.slider("LLaMA Temperature", 0.0, 1.0, 0.3, 0.05)

uploaded = st.file_uploader("Upload Recon TXT File", type=["txt"])

if uploaded:
    text = uploaded.read().decode(errors="ignore")
    threats = detect_threats(text)

    if not threats:
        st.warning("No threat intelligence patterns detected.")
        st.stop()

    st.subheader("🔍 Detected Threat Intelligence")
    risks = {}

    rows = []
    for t, d in threats.items():
        risk = compute_risk(d["count"])
        risks[t] = risk
        rows.append([
            t, d["count"], risk,
            ", ".join(d["mitre"]),
            ", ".join(d["owasp"]),
            ", ".join(d["kill_chain"])
        ])

    df = pd.DataFrame(rows, columns=[
        "Threat Type", "Indicators", "Risk",
        "MITRE", "OWASP", "Kill Chain"
    ])
    st.dataframe(df)

    st.subheader("🛡️ Defensive Response & Mitigation")
    with st.spinner("Generating response playbook (LLaMA)..."):
        analysis = llama_response(threats, temperature)

    st.text_area("Response Playbook", analysis, height=400)

    report = generate_txt(uploaded.name, threats, risks, analysis)
    with open(report, "rb") as f:
        st.download_button("📄 Download Structured TXT Report", f, file_name=report)
