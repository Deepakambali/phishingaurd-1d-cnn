import base64
import re
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from bs4 import BeautifulSoup
from url_scanner import score_urls_via_api

app = FastAPI(title="Phishinguard Unified Engine")

class AnalyzeRequest(BaseModel):
    message_id: str
    access_token: str

def extract_html_body(payload: dict) -> str:
    if payload.get("mimeType") == "text/html" and payload.get("body", {}).get("data"):
        return base64.urlsafe_b64decode(payload["body"]["data"]).decode("utf-8", errors="ignore")
    for part in payload.get("parts", []):
        html = extract_html_body(part)
        if html:
            return html
    return ""

def extract_email_address(header_val: str) -> str:
    match = re.search(r"<([^>]+)>", header_val)
    return match.group(1).lower() if match else header_val.strip().lower()

@app.post("/analyze-email")
async def analyze_email(req: AnalyzeRequest):
    try:
        creds = Credentials(token=req.access_token)
        service = build("gmail", "v1", credentials=creds, cache_discovery=False)
        msg = service.users().messages().get(userId="me", id=req.message_id, format="full").execute()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Gmail API Error: {str(e)}")

    headers = {h["name"].lower(): h["value"] for h in msg.get("payload", {}).get("headers", [])}
    header_score = 0
    reasons = []

    auth_results = headers.get("authentication-results", "").lower()
    if "dmarc=fail" in auth_results or "spf=fail" in auth_results:
        header_score += 55
        reasons.append("🚨 Sender failed DMARC/SPF domain authentication.")
    elif "dkim=none" in auth_results and "spf=none" in auth_results:
        header_score += 25
        reasons.append("⚠️ Unauthenticated sender domain.")

    from_addr = extract_email_address(headers.get("from", ""))
    reply_to = extract_email_address(headers.get("reply-to", ""))
    if reply_to and from_addr and reply_to != from_addr:
        header_score += 25
        reasons.append(f"⚠️ Reply-To ({reply_to}) differs from visible sender ({from_addr}).")

    html_body = extract_html_body(msg.get("payload", {}))
    urls = []
    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        urls = [a["href"].strip() for a in soup.find_all("a", href=True) if a["href"].startswith(("http://", "https://"))]

    url_score, url_reasons = await score_urls_via_api(urls)
    reasons.extend(url_reasons)

    final_score = min(int(round(max(header_score, url_score) + min(header_score, url_score) * 0.3)), 100)

    if final_score >= 65:
        signal = {"level": "RED", "color": "#D93025", "title": "🔴 HIGH PHISHING RISK", "action": "Do not click links or reply."}
    elif final_score >= 26:
        signal = {"level": "YELLOW", "color": "#F9AB00", "title": "🟡 SUSPICIOUS / CAUTION", "action": "Verify sender identity before acting."}
    else:
        signal = {"level": "GREEN", "color": "#1E8E3E", "title": "🟢 VERIFIED SAFE", "action": "Headers and links passed checks."}

    return {"score": final_score, "signal": signal, "reasons": reasons or ["All checks passed."]}