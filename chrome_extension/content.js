/**
 * PhishGuard Gmail Content Script (Manifest V3)
 *
 * Watches Gmail's DOM with MutationObserver when emails are opened,
 * extracts external <a href> links and sender metadata, scans them via
 * FastAPI (`POST http://localhost:8000/scan-email`), injects an Alert Light
 * bar into the thread header, and highlights dangerous links inline.
 */

(() => {
  const API_BASE = "http://localhost:8000";
  const SCANNED_ATTR = "data-pg-scanned";
  let debounceTimer = null;

  function isExternalHttpUrl(href) {
    if (!href) return false;
    try {
      const parsed = new URL(href);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
      // Ignore Gmail internal UI navigation anchors
      if (parsed.hostname === "mail.google.com") return false;
      return true;
    } catch {
      return false;
    }
  }

  function extractSenderEmail(threadNode) {
    const senderEl = threadNode.querySelector("span[email]");
    return senderEl ? senderEl.getAttribute("email") || "" : "";
  }

  function extractSubject() {
    const subjectEl = document.querySelector("h2.hP");
    return subjectEl ? subjectEl.textContent.trim() : "";
  }

  function createAlertBar(state, title, summary, results) {
    const bar = document.createElement("div");
    bar.className = `pg-alert-bar pg-alert-bar--${state}`;
    bar.setAttribute("role", "status");

    const left = document.createElement("div");
    left.className = "pg-alert-left";

    const orb = document.createElement("span");
    orb.className = "pg-light-orb";
    orb.setAttribute("aria-hidden", "true");

    const titleEl = document.createElement("span");
    titleEl.className = "pg-alert-title";
    titleEl.textContent = title;

    const summaryEl = document.createElement("span");
    summaryEl.className = "pg-alert-summary";
    summaryEl.textContent = summary;

    left.appendChild(orb);
    left.appendChild(titleEl);
    left.appendChild(summaryEl);
    bar.appendChild(left);

    if (results && results.length > 0) {
      const trigger = document.createElement("button");
      trigger.type = "button";
      trigger.className = "pg-details-trigger";
      trigger.textContent = `Inspect Links (${results.length})`;
      trigger.addEventListener("click", (e) => {
        e.stopPropagation();
        bar.classList.toggle("pg-tooltip-open");
      });

      const tooltip = document.createElement("div");
      tooltip.className = "pg-tooltip";

      const tipHeader = document.createElement("div");
      tipHeader.className = "pg-tooltip-header";
      tipHeader.textContent = "1D-CNN Link Analysis";
      tooltip.appendChild(tipHeader);

      const list = document.createElement("ul");
      list.className = "pg-tooltip-list";

      results.forEach((item) => {
        const li = document.createElement("li");
        li.className = "pg-tooltip-item";

        const badge = document.createElement("span");
        badge.className = `pg-status-tag pg-status-tag--${item.status}`;
        badge.textContent = `${item.status} (${Math.round(item.confidence * 100)}%)`;

        const urlSpan = document.createElement("span");
        urlSpan.className = "pg-tooltip-url";
        urlSpan.textContent = item.url;

        li.appendChild(badge);
        li.appendChild(urlSpan);
        list.appendChild(li);
      });

      tooltip.appendChild(list);
      bar.appendChild(trigger);
      bar.appendChild(tooltip);
    }

    return bar;
  }

  function highlightBodyLinks(bodyEl, results) {
    const statusByUrl = new Map();
    results.forEach((r) => statusByUrl.set(r.url, r));

    const anchors = bodyEl.querySelectorAll("a[href]");
    anchors.forEach((anchor) => {
      const href = anchor.getAttribute("href") || "";
      const match = statusByUrl.get(href);
      if (!match) return;

      if (match.status === "phishing") {
        anchor.classList.add("pg-link-phishing");
        anchor.title = `PhishGuard Alert: Phishing risk (${Math.round(
          match.confidence * 100
        )}% confidence) — ${match.signals.join("; ")}`;
      } else if (match.status === "suspicious") {
        anchor.classList.add("pg-link-suspicious");
        anchor.title = `PhishGuard Warning: Suspicious link (${Math.round(
          match.confidence * 100
        )}% confidence)`;
      }
    });
  }

  async function scanOpenedMessage(messageEl) {
    if (messageEl.getAttribute(SCANNED_ATTR) === "true") return;
    const bodyEl = messageEl.querySelector("div.a3s");
    if (!bodyEl) return;

    messageEl.setAttribute(SCANNED_ATTR, "true");

    const anchors = Array.from(bodyEl.querySelectorAll("a[href]"));
    const urls = Array.from(
      new Set(
        anchors
          .map((a) => a.getAttribute("href") || "")
          .filter((href) => isExternalHttpUrl(href))
      )
    );

    const headerAnchor =
      messageEl.querySelector("div.gE") ||
      messageEl.querySelector("div.adn") ||
      bodyEl.parentElement;

    const existingBar = messageEl.querySelector(".pg-alert-bar");
    if (existingBar) existingBar.remove();

    const loadingBar = createAlertBar(
      "scanning",
      "PhishGuard",
      urls.length > 0
        ? `Scanning ${urls.length} embedded link(s) via 1D CNN...`
        : "No external links in email body.",
      []
    );
    if (headerAnchor && headerAnchor.parentNode) {
      headerAnchor.parentNode.insertBefore(loadingBar, headerAnchor.nextSibling);
    }

    if (urls.length === 0) {
      const greenBar = createAlertBar(
        "green",
        "Green Light: Safe",
        "No external URLs detected in this email.",
        []
      );
      loadingBar.replaceWith(greenBar);
      return;
    }

    try {
      const response = await fetch(`${API_BASE}/scan-email`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          urls,
          sender: extractSenderEmail(messageEl),
          subject: extractSubject(),
        }),
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      const labelMap = {
        green: "Green Light: Safe",
        yellow: "Yellow Light: Suspicious",
        red: "Red Light: Phishing Detected",
      };

      const finalBar = createAlertBar(
        data.alert || "yellow",
        labelMap[data.alert] || "Scan Complete",
        data.summary || "",
        data.results || []
      );
      loadingBar.replaceWith(finalBar);
      highlightBodyLinks(bodyEl, data.results || []);
    } catch (err) {
      const fallbackBar = createAlertBar(
        "yellow",
        "PhishGuard Offline",
        `Start FastAPI at ${API_BASE} to enable real-time CNN link scanning.`,
        []
      );
      loadingBar.replaceWith(fallbackBar);
    }
  }

  function scanVisibleThreads() {
    // Gmail wraps expanded email messages inside div.adn or div.h7 containers
    const messages = document.querySelectorAll("div.adn, div.h7");
    messages.forEach((msg) => {
      if (msg.querySelector("div.a3s") && msg.getAttribute(SCANNED_ATTR) !== "true") {
        scanOpenedMessage(msg);
      }
    });
  }

  const observer = new MutationObserver(() => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(scanVisibleThreads, 350);
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true,
  });

  // Initial pass in case an email is already open on load
  setTimeout(scanVisibleThreads, 800);
})();
