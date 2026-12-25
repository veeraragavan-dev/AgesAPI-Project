from typing import Any, Dict, List, Optional

import httpx

from app.config import get_settings


def _rule_based_vulnerability_analysis(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic structured analysis when no external LLM API key is configured."""
    title = vuln.get("title", "Security Finding")
    category = vuln.get("category", "general")
    severity = vuln.get("severity", "info").upper()
    owasp = vuln.get("owasp_category", "OWASP API Security Top 10")
    cwe = vuln.get("cwe") or "N/A"
    endpoint = vuln.get("endpoint", "")
    description = vuln.get("description", "")
    remediation = vuln.get("remediation", "")

    impact_map = {
        "critical": "Immediate severe risk: could allow unauthorized access, data exposure, or authentication bypass.",
        "high": "High risk: weakens core authentication, transport confidentiality, or access controls.",
        "medium": "Moderate risk: increases attack surface or assists reconnaissance and abuse.",
        "low": "Low risk: defensive hardening gap that reduces defense-in-depth.",
        "info": "Informational: best-practice recommendation or manual verification note.",
    }
    sev_key = vuln.get("severity", "info").lower()

    root_cause = (
        f"This {category} finding ({cwe}) on `{endpoint}` indicates a missing or misconfigured "
        f"security control: {description}"
    )

    steps = [
        remediation or "Apply the recommended server-side security control.",
        f"Map this control to {owasp} and add automated regression tests in CI/CD.",
        "Re-run an authorized AegisAPI scan after deploying the fix to verify closure.",
    ]

    return {
        "mode": "rule_based_fallback",
        "model": "aegis-builtin-analyzer",
        "summary": f"{title} is rated **{severity}** ({owasp}). {impact_map.get(sev_key, impact_map['info'])}",
        "root_cause": root_cause,
        "business_impact": impact_map.get(sev_key, impact_map["info"]),
        "remediation_steps": steps,
        "note": "Configure AI_API_KEY (OpenAI-compatible) or GEMINI_API_KEY in backend/.env for live LLM-powered deep analysis.",
    }


async def _call_llm(system_prompt: str, messages: List[Dict[str, str]]) -> Optional[Dict[str, str]]:
    settings = get_settings()

    if settings.ai_provider == "gemini" and settings.gemini_api_key:
        contents = []
        for m in messages:
            role = "model" if m["role"] == "assistant" else "user"
            contents.append({"role": role, "parts": [{"text": m["content"]}]})
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{settings.gemini_model}:generateContent"
        )
        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                resp = await client.post(
                    url,
                    params={"key": settings.gemini_api_key},
                    json={
                        "system_instruction": {"parts": [{"text": system_prompt}]},
                        "contents": contents,
                        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900},
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                )
                if text:
                    return {"text": text.strip(), "model": settings.gemini_model, "mode": "llm_gemini"}
        except Exception:
            return None

    if settings.ai_api_key:
        url = f"{settings.ai_base_url.rstrip('/')}/chat/completions"
        payload = {
            "model": settings.ai_model,
            "temperature": 0.2,
            "max_tokens": 900,
            "messages": [{"role": "system", "content": system_prompt}] + messages,
        }
        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                resp = await client.post(
                    url,
                    headers={"Authorization": f"Bearer {settings.ai_api_key}"},
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                text = data.get("choices", [{}])[0].get("message", {}).get("content", "")
                if text:
                    return {"text": text.strip(), "model": settings.ai_model, "mode": "llm_openai_compatible"}
        except Exception:
            return None

    return None


async def analyze_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    system_prompt = (
        "You are AegisAPI AI, a senior defensive application security engineer. "
        "Analyze the given real scan finding strictly for defensive remediation. "
        "Provide: (1) Concise Explanation, (2) Root Cause Analysis, (3) Business/Security Impact, "
        "and (4) Actionable Remediation Steps with safe configuration examples. "
        "Do NOT generate exploit payloads or offensive attack instructions."
    )
    user_prompt = (
        f"Title: {vuln.get('title')}\n"
        f"Severity: {vuln.get('severity')}\n"
        f"Category: {vuln.get('category')} | OWASP: {vuln.get('owasp_category')} | CWE: {vuln.get('cwe')}\n"
        f"Endpoint: {vuln.get('method')} {vuln.get('endpoint')}\n"
        f"Description: {vuln.get('description')}\n"
        f"Evidence: {vuln.get('evidence')}\n"
        f"Baseline Remediation: {vuln.get('remediation')}\n"
    )
    llm_result = await _call_llm(system_prompt, [{"role": "user", "content": user_prompt}])
    if llm_result:
        return {
            "mode": llm_result["mode"],
            "model": llm_result["model"],
            "summary": llm_result["text"],
            "root_cause": "",
            "business_impact": "",
            "remediation_steps": [],
            "note": None,
        }
    return _rule_based_vulnerability_analysis(vuln)


async def analyze_scan_summary(scan: Dict[str, Any], vulns: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not vulns:
        return {
            "mode": "rule_based_fallback",
            "model": "aegis-builtin-analyzer",
            "summary": (
                f"Scan on `{scan.get('target_url')}` completed with zero findings "
                f"(Grade {scan.get('security_grade', 'A')}). Continue running scheduled scans after API changes "
                "and verify business-logic authorization with automated tests."
            ),
            "prioritized_actions": [
                "Maintain strict TLS, CORS allow-lists, and rate limiting.",
                "Upload an OpenAPI/Swagger specification for deeper static BOLA and authentication coverage.",
            ],
            "note": None,
        }

    counts = scan.get("severity_counts", {})
    top_titles = [f"- [{v.get('severity','info').upper()}] {v.get('title')} ({v.get('cwe') or 'No CWE'})" for v in vulns[:12]]
    system_prompt = (
        "You are AegisAPI AI, a senior defensive API security architect. "
        "Provide an executive summary and prioritized remediation roadmap based only on these real scan findings. "
        "No exploit code."
    )
    user_prompt = (
        f"Target: {scan.get('target_url')}\n"
        f"Grade: {scan.get('security_grade')} | Risk Score: {scan.get('risk_score')}/100\n"
        f"Counts: {counts}\n"
        f"Findings:\n" + "\n".join(top_titles)
    )
    llm_result = await _call_llm(system_prompt, [{"role": "user", "content": user_prompt}])
    if llm_result:
        return {
            "mode": llm_result["mode"],
            "model": llm_result["model"],
            "summary": llm_result["text"],
            "prioritized_actions": [],
            "note": None,
        }

    actions = []
    for sev_label in ("critical", "high", "medium", "low"):
        group = [v for v in vulns if v.get("severity") == sev_label]
        if group:
            actions.append(f"Fix {len(group)} {sev_label} finding(s) first, starting with: {group[0].get('title')}.")

    return {
        "mode": "rule_based_fallback",
        "model": "aegis-builtin-analyzer",
        "summary": (
            f"Target `{scan.get('target_url')}` scored **{scan.get('risk_score', 0)}/100** "
            f"(Grade **{scan.get('security_grade', 'A')}**) across {len(vulns)} real finding(s): "
            f"{counts.get('critical', 0)} critical, {counts.get('high', 0)} high, "
            f"{counts.get('medium', 0)} medium, {counts.get('low', 0)} low, {counts.get('info', 0)} info."
        ),
        "prioritized_actions": actions,
        "note": "Configure AI_API_KEY or GEMINI_API_KEY in backend/.env for live LLM executive briefings.",
    }


async def chat_with_assistant(
    message: str,
    history: List[Dict[str, str]],
    context_findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    context_lines = []
    for v in context_findings[:15]:
        context_lines.append(
            f"- [{v.get('severity', 'info').upper()}] {v.get('title')} at {v.get('method', 'GET')} "
            f"{v.get('endpoint', '')} ({v.get('owasp_category', '')}): {v.get('remediation', '')[:200]}"
        )
    context_block = "\n".join(context_lines) if context_lines else "No scan findings exist yet for this account."

    system_prompt = (
        "You are AegisAPI AI, a defensive API cybersecurity assistant. "
        "Ground your answers in the user's actual scan findings below. "
        "Never invent fake vulnerabilities and never output weaponized exploits or attack payloads.\n\n"
        f"CURRENT USER FINDINGS:\n{context_block}"
    )

    chat_msgs = [{"role": h["role"], "content": h["content"]} for h in history[-10:]]
    chat_msgs.append({"role": "user", "content": message})

    llm_result = await _call_llm(system_prompt, chat_msgs)
    if llm_result:
        return {
            "reply": llm_result["text"],
            "mode": llm_result["mode"],
            "model": llm_result["model"],
        }

    # Honest rule-based fallback grounded in actual findings
    msg_low = message.lower()
    if not context_findings:
        reply = (
            "I don't see any scan findings in your account yet. Add an authorized API in **API Management** "
            "and run a scan from **Security Scanner** so I can analyze real findings for you.\n\n"
            "_Note: Built-in assistant mode is active. Set `AI_API_KEY` or `GEMINI_API_KEY` in `backend/.env` to enable live LLM conversations._"
        )
    else:
        matched = [
            v for v in context_findings
            if any(tok in (v.get("title", "") + " " + v.get("category", "") + " " + v.get("severity", "")).lower()
                   for tok in msg_low.split() if len(tok) > 2)
        ]
        chosen = (matched or context_findings)[:4]
        bullets = "\n".join(
            f"- **[{v.get('severity','info').upper()}] {v.get('title')}**: {v.get('remediation', 'Review security control.')}"
            for v in chosen
        )
        reply = (
            f"Based on your actual scan findings ({len(context_findings)} total), here are the most relevant items and fixes:\n\n"
            f"{bullets}\n\n"
            "_Note: Built-in rule-based mode is active. Configure `AI_API_KEY` or `GEMINI_API_KEY` in `backend/.env` for full LLM responses._"
        )

    return {
        "reply": reply,
        "mode": "rule_based_fallback",
        "model": "aegis-builtin-analyzer",
    }
