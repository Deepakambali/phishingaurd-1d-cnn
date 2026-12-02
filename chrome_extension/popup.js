const API_BASE = "http://localhost:8000";
const HISTORY_KEY = "pg_scan_history";

const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const scanTabBtn = document.getElementById("scan-tab-btn");
const resultCard = document.getElementById("result-card");
const statusOrb = document.getElementById("status-orb");
const statusLabel = document.getElementById("status-label");
const confidenceText = document.getElementById("confidence-text");
const scannedUrlEl = document.getElementById("scanned-url");
const signalsList = document.getElementById("signals-list");
const errorBox = document.getElementById("error-box");
const historyList = document.getElementById("history-list");
const clearHistoryBtn = document.getElementById("clear-history-btn");

function renderResult(data) {
  errorBox.classList.add("hidden");
  resultCard.classList.remove("hidden");

  statusOrb.className = `status-orb status-orb--${data.status}`;
  statusLabel.textContent = data.status;
  confidenceText.textContent = `${(data.confidence * 100).toFixed(1)}%`;
  scannedUrlEl.textContent = data.normalized_url || data.url;

  const probs = data.probabilities || { safe: 0, suspicious: 0, phishing: 0 };
  ["safe", "suspicious", "phishing"].forEach((key) => {
    const pct = Math.round((probs[key] || 0) * 100);
    document.getElementById(`bar-${key}`).style.width = `${pct}%`;
    document.getElementById(`pct-${key}`).textContent = `${pct}%`;
  });

  signalsList.innerHTML = "";
  (data.signals || []).forEach((sig) => {
    const li = document.createElement("li");
    li.textContent = sig;
    signalsList.appendChild(li);
  });
}

async function saveToHistory(data) {
  if (!chrome?.storage?.local) return;
  const stored = await chrome.storage.local.get([HISTORY_KEY]);
  const current = Array.isArray(stored[HISTORY_KEY]) ? stored[HISTORY_KEY] : [];
  const next = [
    { url: data.url, status: data.status, confidence: data.confidence },
    ...current.filter((item) => item.url !== data.url),
  ].slice(0, 8);
  await chrome.storage.local.set({ [HISTORY_KEY]: next });
  renderHistory(next);
}

function renderHistory(items) {
  historyList.innerHTML = "";
  items.forEach((item) => {
    const li = document.createElement("li");
    li.className = "history-item";
    li.addEventListener("click", () => {
      urlInput.value = item.url;
      scanUrl(item.url);
    });

    const urlSpan = document.createElement("span");
    urlSpan.className = "history-item-url";
    urlSpan.textContent = item.url;

    const statusSpan = document.createElement("span");
    statusSpan.className = "history-item-status";
    statusSpan.textContent = `${item.status} · ${Math.round(item.confidence * 100)}%`;

    li.appendChild(urlSpan);
    li.appendChild(statusSpan);
    historyList.appendChild(li);
  });
}

async function scanUrl(rawUrl) {
  const target = rawUrl.trim();
  if (!target) return;

  scanBtn.disabled = true;
  scanBtn.textContent = "...";
  errorBox.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/scan-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: target }),
    });

    if (!res.ok) {
      throw new Error(`API returned ${res.status}`);
    }

    const data = await res.json();
    renderResult(data);
    await saveToHistory(data);
  } catch (err) {
    resultCard.classList.add("hidden");
    errorBox.textContent = `Could not reach FastAPI server at ${API_BASE}. Make sure uvicorn is running.`;
    errorBox.classList.remove("hidden");
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan";
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  scanUrl(urlInput.value);
});

scanTabBtn.addEventListener("click", async () => {
  if (!chrome?.tabs) return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url) {
    urlInput.value = tab.url;
    scanUrl(tab.url);
  }
});

clearHistoryBtn.addEventListener("click", async () => {
  if (!chrome?.storage?.local) return;
  await chrome.storage.local.remove(HISTORY_KEY);
  renderHistory([]);
});

document.addEventListener("DOMContentLoaded", async () => {
  if (chrome?.storage?.local) {
    const stored = await chrome.storage.local.get([HISTORY_KEY]);
    renderHistory(Array.isArray(stored[HISTORY_KEY]) ? stored[HISTORY_KEY] : []);
  }
});
