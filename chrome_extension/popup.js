/**
 * SentinelAI Chrome Extension - Popup Controller
 */

document.addEventListener("DOMContentLoaded", () => {
  const domainEl = document.getElementById("site-domain");
  const urlEl = document.getElementById("site-url");
  const scoreEl = document.getElementById("risk-score");
  const badgeEl = document.getElementById("risk-badge");
  const reasonsListEl = document.getElementById("reasons-list");
  const statusDotEl = document.getElementById("backend-status");
  const rescanBtn = document.getElementById("rescan-btn");

  let currentTabUrl = "";
  let currentTabId = null;

  // 1. Get current active browser tab
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs || tabs.length === 0) return;
    const tab = tabs[0];
    currentTabUrl = tab.url || "";
    currentTabId = tab.id;

    if (!currentTabUrl || currentTabUrl.startsWith("chrome://") || currentTabUrl.startsWith("about:")) {
      displayInternalPage();
      return;
    }

    try {
      const parsed = new URL(currentTabUrl);
      domainEl.textContent = parsed.hostname;
      urlEl.textContent = currentTabUrl.length > 45 ? currentTabUrl.substring(0, 42) + "..." : currentTabUrl;
    } catch (e) {
      domainEl.textContent = currentTabUrl;
    }

    // Check for cached result first
    chrome.runtime.sendMessage(
      { action: "GET_CACHED_RESULT", tabId: currentTabId },
      (cached) => {
        if (cached && cached.status === "success" && cached.data) {
          renderResults(cached.data);
          statusDotEl.className = "status-dot connected";
          statusDotEl.title = "SentinelAI Backend Connected";
        } else {
          performScan(currentTabUrl, currentTabId);
        }
      }
    );
  });

  rescanBtn.addEventListener("click", () => {
    if (currentTabUrl) {
      rescanBtn.textContent = "Scanning...";
      rescanBtn.disabled = true;
      performScan(currentTabUrl, currentTabId, true);
    }
  });

  function performScan(url, tabId, isManual = false) {
    chrome.runtime.sendMessage(
      { action: "SCAN_URL", url: url, tabId: tabId },
      (response) => {
        rescanBtn.textContent = "Re-Scan Current Page";
        rescanBtn.disabled = false;

        if (response && response.status === "success" && response.data) {
          statusDotEl.className = "status-dot connected";
          statusDotEl.title = "SentinelAI Backend Connected";
          renderResults(response.data);
        } else {
          statusDotEl.className = "status-dot disconnected";
          statusDotEl.title = "Backend Offline (localhost:8000)";
          displayOfflineState();
        }
      }
    );
  }

  function renderResults(data) {
    const score = Math.round(data.risk_score || 0);
    const level = (data.risk_level || "low").toLowerCase();

    scoreEl.textContent = score;

    badgeEl.className = `badge badge-${level}`;
    badgeEl.textContent = level.toUpperCase() + " RISK";

    reasonsListEl.innerHTML = "";
    const reasons = data.reasons || [];
    if (reasons.length > 0) {
      reasons.forEach((r) => {
        const li = document.createElement("li");
        li.textContent = r;
        reasonsListEl.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.className = "empty-reasons";
      li.textContent = "No phishing or malicious features flagged.";
      reasonsListEl.appendChild(li);
    }
  }

  function displayOfflineState() {
    scoreEl.textContent = "--";
    badgeEl.className = "badge badge-unknown";
    badgeEl.textContent = "OFFLINE";
    reasonsListEl.innerHTML = `
      <li class="empty-reasons" style="color: #f59e0b;">
        Cannot reach SentinelAI at http://localhost:8000. Start backend with 'bash automation/start.sh'.
      </li>
    `;
  }

  function displayInternalPage() {
    domainEl.textContent = "Browser System Page";
    urlEl.textContent = currentTabUrl;
    scoreEl.textContent = "0";
    badgeEl.className = "badge badge-low";
    badgeEl.textContent = "SAFE";
    reasonsListEl.innerHTML = `
      <li class="empty-reasons">Internal browser pages are exempted from threat scanning.</li>
    `;
    rescanBtn.disabled = true;
  }
});
