import asyncio
import httpx

EXISTING_URL_APP_ENDPOINT = "http://localhost:5000/predict"

def normalize_spam_rate(raw_value: float) -> int:
    if 0.0 <= raw_value <= 1.0:
        return int(round(raw_value * 100))
    return int(min(max(round(raw_value), 0), 100))

async def check_single_url(client: httpx.AsyncClient, url: str) -> tuple[str, int]:
    try:
        resp = await client.post(EXISTING_URL_APP_ENDPOINT, json={"url": url}, timeout=5.0)
        resp.raise_for_status()
        raw_rate = float(resp.json().get("spam_rate", 0))
        return url, normalize_spam_rate(raw_rate)
    except Exception:
        return url, 0

async def score_urls_via_api(urls: list[str]) -> tuple[int, list[str]]:
    unique_urls = list(set(urls))
    if not unique_urls:
        return 0, []

    async with httpx.AsyncClient() as client:
        results = await asyncio.gather(*(check_single_url(client, u) for u in unique_urls))

    highest_score = 0
    reasons = []

    for url, spam_score in results:
        highest_score = max(highest_score, spam_score)
        if spam_score >= 65:
            reasons.append(f"🚨 High URL spam rate ({spam_score}%): {url[:45]}...")
        elif spam_score >= 30:
            reasons.append(f"⚠️ Elevated URL spam rate ({spam_score}%): {url[:45]}...")

    return highest_score, reasons
