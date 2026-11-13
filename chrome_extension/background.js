/**
 * SentinelAI Chrome Extension - Background Service Worker (Manifest V3)
 * Orchestrates communication between content scripts, extension popup, and SentinelAI REST API.
 */

const BACKEND_URL = "http://localhost:8000/api/urls/scan";
const tabScanCache = new Map();

// Listen for tab navigation or activation to clear stale caches
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading") {
    tabScanCache.delete(tabId);
    chrome.action.setBadgeText({ tabId, text: "" });
  }
});

// Message listener from popup and content scripts
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "SCAN_URL") {
    const url = message.url;
    const tabId = sender.tab ? sender.tab.id : message.tabId;

    if (!url || url.startsWith("chrome://") || url.startsWith("about:")) {
      sendResponse({ status: "skipped", reason: "Internal browser page" });
      return true;
    }

    // Check memory cache
    if (tabId && tabScanCache.has(tabId)) {
      sendResponse({ status: "success", data: tabScanCache.get(tabId) });
      return true;
    }

    // Query SentinelAI backend
    fetch(BACKEND_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url })
    })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        if (tabId) {
          tabScanCache.set(tabId, data);
          updateBadge(tabId, data);
        }
        sendResponse({ status: "success", data: data });
      })
      .catch((err) => {
        console.warn("[SentinelAI] Backend communication error:", err.message);
        sendResponse({
          status: "backend_offline",
          error: "Could not connect to SentinelAI backend at http://localhost:8000"
        });
      });

    return true; // Keep message channel open for async response
  }

  if (message.action === "GET_CACHED_RESULT") {
    const tabId = message.tabId;
    if (tabScanCache.has(tabId)) {
      sendResponse({ status: "success", data: tabScanCache.get(tabId) });
    } else {
      sendResponse({ status: "not_cached" });
    }
    return true;
  }
});

function updateBadge(tabId, scanResult) {
  const level = (scanResult.risk_level || "low").toLowerCase();
  let badgeText = "OK";
  let badgeColor = "#22c55e"; // Green

  if (level === "high") {
    badgeText = "!!";
    badgeColor = "#ef4444"; // Red
  } else if (level === "suspicious" || level === "medium") {
    badgeText = "!";
    badgeColor = "#f59e0b"; // Yellow
  }

  chrome.action.setBadgeText({ tabId, text: badgeText });
  chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColor });
}
