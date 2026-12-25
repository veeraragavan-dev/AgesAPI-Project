import asyncio
from typing import Any, Dict, List, Optional

import httpx

from app.config import get_settings

RISK_MAP = {
    "3": "critical",
    "2": "high",
    "1": "medium",
    "0": "low",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
}


class ZapClient:
    """Async client for OWASP ZAP REST API (safe passive/authorized usage)."""

    def __init__(self, base_url: Optional[str] = None, api_key: Optional[str] = None):
        settings = get_settings()
        self.base_url = (base_url or settings.zap_base_url).rstrip("/")
        self.api_key = api_key if api_key is not None else settings.zap_api_key

    def _params(self, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if self.api_key:
            params["apikey"] = self.api_key
        if extra:
            params.update(extra)
        return params

    async def check_status(self) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(
                    f"{self.base_url}/JSON/core/view/version/",
                    params=self._params(),
                )
                resp.raise_for_status()
                data = resp.json()
                return {
                    "available": True,
                    "version": data.get("version", "unknown"),
                    "base_url": self.base_url,
                }
        except Exception as exc:
            return {
                "available": False,
                "version": None,
                "base_url": self.base_url,
                "reason": str(exc)[:200],
            }

    async def passive_scan_and_collect_alerts(
        self, target_url: str, max_wait_seconds: int = 15
    ) -> Dict[str, Any]:
        status = await self.check_status()
        if not status["available"]:
            return {
                "used": False,
                "status": "unavailable",
                "message": "OWASP ZAP daemon is not reachable at the configured URL.",
                "findings": [],
            }

        findings: List[Dict[str, Any]] = []
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                # Safely access target via ZAP proxy spider (non-destructive)
                spider_resp = await client.get(
                    f"{self.base_url}/JSON/spider/action/scan/",
                    params=self._params({"url": target_url, "maxChildren": "5", "recurse": "false"}),
                )
                spider_resp.raise_for_status()
                scan_id = spider_resp.json().get("scan")

                # Wait briefly for spider and passive scanner queue
                waited = 0
                while waited < max_wait_seconds and scan_id is not None:
                    prog_resp = await client.get(
                        f"{self.base_url}/JSON/spider/view/status/",
                        params=self._params({"scanId": scan_id}),
                    )
                    prog_resp.raise_for_status()
                    if int(prog_resp.json().get("status", "100")) >= 100:
                        break
                    await asyncio.sleep(1.5)
                    waited += 1.5

                # Wait for passive scan records to drain (bounded)
                for _ in range(5):
                    ps_resp = await client.get(
                        f"{self.base_url}/JSON/pscan/view/recordsToScan/",
                        params=self._params(),
                    )
                    if ps_resp.status_code == 200 and int(ps_resp.json().get("recordsToScan", "0")) == 0:
                        break
                    await asyncio.sleep(1.0)

                alerts_resp = await client.get(
                    f"{self.base_url}/JSON/core/view/alerts/",
                    params=self._params({"baseurl": target_url, "start": "0", "count": "100"}),
                )
                alerts_resp.raise_for_status()
                alerts = alerts_resp.json().get("alerts", [])

                for alert in alerts:
                    risk_raw = str(alert.get("risk", "")).lower()
                    risk_code = str(alert.get("riskcode", ""))
                    severity = RISK_MAP.get(risk_raw) or RISK_MAP.get(risk_code, "info")
                    cwe_id = alert.get("cweid")
                    findings.append(
                        {
                            "title": f"[ZAP] {alert.get('name', 'Security Alert')}",
                            "category": "zap_passive",
                            "severity": severity,
                            "owasp_category": "OWASP ZAP Finding",
                            "cwe": f"CWE-{cwe_id}" if cwe_id and str(cwe_id) != "-1" else None,
                            "endpoint": alert.get("url") or target_url,
                            "method": alert.get("method") or "GET",
                            "description": (alert.get("description") or "").strip()[:1200],
                            "evidence": (alert.get("evidence") or alert.get("param") or "").strip()[:600],
                            "remediation": (alert.get("solution") or "Review OWASP ZAP guidance for this alert.").strip()[:1200],
                            "source": "owasp_zap",
                        }
                    )

            return {
                "used": True,
                "status": "completed",
                "message": f"OWASP ZAP passive scan completed with {len(findings)} alert(s).",
                "findings": findings,
            }
        except Exception as exc:
            return {
                "used": False,
                "status": "error",
                "message": f"OWASP ZAP scan error: {str(exc)[:200]}",
                "findings": [],
            }
