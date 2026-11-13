# SentinelAI Chrome Extension (Manifest V3)

Real-time browser security extension for detecting phishing domains, deceptive links, and spoofed login pages.

## Installation in Google Chrome

1. Open Google Chrome.
2. Navigate to `chrome://extensions/` in the address bar.
3. In the top-right corner, enable **Developer mode**.
4. Click the **Load unpacked** button.
5. In the file dialog, select this `chrome_extension/` directory.
6. The **SentinelAI - Web Threat Detector** icon will appear in your Chrome toolbar.
7. Pin the extension to your toolbar for quick access.

## How It Works

1. **Automatic Navigation Auditing**:
   - When you visit any website, the background service worker submits the active URL to the local SentinelAI backend API at `http://localhost:8000/api/urls/scan`.
2. **Passive Page DOM Inspection**:
   - The content script checks for login forms (`<input type="password">`) and verifies if the `<form action="...">` target points to an external or untrusted destination.
   - Deceptive hyperlinks (where visible anchor text displays one reputable domain but the hyperlink `href` points elsewhere) are identified.
3. **Dynamic Threat Badges**:
   - **Green [OK]**: Low Risk domain
   - **Yellow [!]**: Suspicious indicators detected
   - **Red [!!]**: High-risk phishing or typosquatted brand impersonation
4. **Active Warning Injections**:
   - If a website score exceeds high-risk thresholds, a dismissible security warning banner slides down at the top of the webpage.

## Privacy & Security Guarantees
- Strictly passive analysis: **NEVER** accesses, logs, or transmits entered passwords, form inputs, or cookies.
- Restricted to minimal required permissions (`activeTab`, `storage`).
- Operates locally against your self-hosted SentinelAI backend instance.
