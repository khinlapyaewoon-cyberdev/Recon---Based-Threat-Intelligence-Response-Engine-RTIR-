# 🧠 RTIR v1.0: Recon-based Threat Intelligence & Response Engine  
🗓️ Tool Completion Date: December 2025 

Defensive Threat Intelligence & Response Streamlit App  

RTIR v1.0 is a **strictly defensive cybersecurity tool** designed to analyze reconnaissance TXT files, detect potential threat intelligence patterns, map them to **MITRE ATT&CK, OWASP Top 10, and Kill Chain stages**, and generate **defensive response playbooks** — **without generating exploits, payloads, or offensive techniques**.  

⚠️ WARNING: Use only on systems you own or are explicitly authorized to analyze.

--------------------------------------------------

✨ FEATURES

🔍 Threat Intelligence Detection  
- NLP-style indicator correlation from recon TXT files  
- Detects threats in Reconnaissance, Credential Access, Injection/Execution, Data Exfiltration, Infrastructure, Automation/DoS, and Supply Chain  

📊 Risk Scoring  
- Automatic risk scoring per threat type (0–10 scale)  
- Frequency-based defensive scoring  

🧭 MITRE ATT&CK, OWASP Top-10 & Kill Chain Mapping  
- Dynamic mapping for each detected threat  
- Kill chain alignment for defensive strategy  

🛡️ Defensive Response Playbooks  
- LLaMA 3.1-powered single-shot generation  
- Sections include:
  1. Threat overview  
  2. Likely attacker objectives  
  3. Risk to organization  
  4. Immediate response actions  
  5. Containment steps  
  6. Long-term mitigation controls  
  7. Monitoring & detection improvements  
- ❌ High-level only, no exploits or offensive steps  

📈 Streamlit Dashboard  
- DataFrame of detected threats, indicator counts, risk scores, MITRE, OWASP, and Kill Chain stages  
- Editable LLaMA temperature slider for response detail  
- Downloadable structured TXT report  

📄 Structured TXT Report  
- Human-readable report with detected threats, risk scores, mappings, kill chain stages, and consolidated defensive response playbook  
- Suitable for SOC, Blue Team, or academic review  

--------------------------------------------------

⚙️ INSTALLATION

pip install streamlit pandas huggingface_hub

--------------------------------------------------

▶️ USAGE

streamlit run app.py  

1. Upload a reconnaissance TXT file 📂  
2. Adjust LLaMA temperature 🌡️ (analysis depth)  
3. Review detected threats, risk scores, and mappings 📊  
4. Examine Kill Chain stages 🧭  
5. Explore LLaMA-generated defensive response playbook 🛡️  
6. Download structured TXT report 💾  

--------------------------------------------------

🔍 DETECTED THREAT CATEGORIES

- 🔎 Reconnaissance Exposure (directory listing, stack trace, robots.txt, swagger, openapi, verbose errors)  
- 🔑 Credential Access Threat (login, signin, jwt, password reset, token)  
- 💉 Injection & Execution Threat (SQL, XPath, Template, File Upload, Deserialization)  
- 💾 Data Exposure & Exfiltration Threat (public bucket, open database, export, config files)  
- 🌐 Infrastructure Abuse Threat (open port, ssh, rdp, docker, kubernetes)  
- ⚡ Automation & DoS Threat (no rate limit, captcha missing, resource exhaustion)  
- 🔗 Supply Chain Threat (npm, pip, third-party scripts, outdated dependencies)  

--------------------------------------------------

🧩 HOW IT WORKS

Recon TXT File 📄  
↓  
Indicator Detection & NLP Correlation 🔎  
↓  
Threat Type Classification & Risk Scoring 📊  
↓  
MITRE/OWASP/Kill Chain Mapping 🧭  
↓  
LLaMA Defensive Response Generation 🤖  
↓  
Streamlit Dashboard & Structured TXT Export 📈📄  

--------------------------------------------------

👤 AUTHOR

Khin La Pyae Woon  
AI-Enhanced Ethical Hacking | Cyber Defense | Digital Forensics | Analyze | Developing  

Portfolio: https://khinlapyaewoon-cyberdev.vercel.app  
LinkedIn: www.linkedin.com/in/khin-la-pyae-woon-ba59183a2  
WhatsApp: https://wa.me/qr/MJYX74CQ5VA4D1  

--------------------------------------------------

📜 LICENSE & ETHICS

This tool is strictly for **educational, defensive, and research purposes**.

❌ PROHIBITED USES  
- Exploit development  
- Offensive security testing  
- Unauthorized analysis  

RTIR v1.0 is designed to **raise threat awareness, improve defenses, and support secure incident response planning — never to attack**.

