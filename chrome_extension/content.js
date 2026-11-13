/**
 * SentinelAI Chrome Extension - Content Script
 * Passive DOM security scanner that audits forms and links for deceptive phishing patterns.
 *
 * PRIVACY GUARANTEE:
 * - Never reads, accesses, or logs typed password values or input values.
 * - Never collects session cookies, authentication tokens, or personal identifiers.
 */

(function () {
  const currentUrl = window.location.href;
  const currentDomain = window.location.hostname.toLowerCase();

  // Run DOM inspection
  const domFindings = inspectDOMSecurity();

  // Request backend risk evaluation via background service worker
  chrome.runtime.sendMessage(
    { action: "SCAN_URL", url: currentUrl, domFindings: domFindings },
    (response) => {
      if (response && response.status === "success" && response.data) {
        const risk = response.data;
        if (risk.risk_level === "high") {
          injectWarningBanner(risk);
        }
      }
    }
  );

  function inspectDOMSecurity() {
    let hasLoginForm = false;
    let hasExternalFormAction = false;
    let deceptiveLinksCount = 0;

    // 1. Password input and form action analysis
    const passwordInputs = document.querySelectorAll('input[type="password"]');
    if (passwordInputs.length > 0) {
      hasLoginForm = true;

      // Check parent form action destination
      passwordInputs.forEach((input) => {
        const form = input.closest("form");
        if (form && form.action) {
          try {
            const formUrl = new URL(form.action, window.location.href);
            const formDomain = formUrl.hostname.toLowerCase();
            // Flag if submitting to a completely different second-level domain
            if (formDomain && !formDomain.endsWith(currentDomain) && !currentDomain.endsWith(formDomain)) {
              hasExternalFormAction = true;
            }
          } catch (e) {
            // Relative or javascript action
          }
        }
      });
    }

    // 2. Deceptive anchor link inspection (e.g. text says "https://paypal.com" but href is evil.com)
    const links = document.querySelectorAll("a[href]");
    const urlPattern = /^(https?:\/\/)?([\w.-]+\.[a-z]{2,})/i;

    links.forEach((a) => {
      const text = a.innerText.trim();
      const href = a.getAttribute("href") || "";

      const textMatch = text.match(urlPattern);
      if (textMatch) {
        try {
          const targetUrl = new URL(href, window.location.href);
          const targetDomain = targetUrl.hostname.toLowerCase();
          const displayedDomain = textMatch[2].toLowerCase();

          if (targetDomain && displayedDomain && !targetDomain.includes(displayedDomain) && !displayedDomain.includes(targetDomain)) {
            deceptiveLinksCount++;
          }
        } catch (e) {}
      }
    });

    return {
      hasLoginForm,
      hasExternalFormAction,
      deceptiveLinksCount,
    };
  }

  function injectWarningBanner(riskData) {
    if (document.getElementById("sentinel-warning-banner")) return;

    const banner = document.createElement("div");
    banner.id = "sentinel-warning-banner";
    banner.className = "sentinel-threat-banner";

    const reasonsList = (riskData.reasons || [])
      .slice(0, 3)
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    banner.innerHTML = `
      <div class="sentinel-banner-content">
        <div class="sentinel-banner-icon">&#9888;</div>
        <div class="sentinel-banner-text">
          <div class="sentinel-banner-title">SentinelAI Security Warning: High Risk Website Detected</div>
          <div class="sentinel-banner-desc">
            This page has been flagged for phishing or impersonation indicators (Risk Score: ${riskData.risk_score || "60+"}/100).
          </div>
          <ul class="sentinel-banner-reasons">${reasonsList}</ul>
        </div>
        <button id="sentinel-banner-dismiss" class="sentinel-banner-btn" aria-label="Dismiss">Dismiss</button>
      </div>
    `;

    document.body.prepend(banner);

    document.getElementById("sentinel-banner-dismiss").addEventListener("click", () => {
      banner.remove();
    });
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }
})();
