import React, { useState } from 'react';
import { Routes, Route } from 'react-router-dom';
import Sidebar from './components/Sidebar';
import Dashboard from './pages/Dashboard';
import EmailScanner from './pages/EmailScanner';
import URLScanner from './pages/URLScanner';
import HeaderAnalyzer from './pages/HeaderAnalyzer';
import GmailIntegration from './pages/GmailIntegration';
import NetworkMonitor from './pages/NetworkMonitor';
import WebsiteAnalyzer from './pages/WebsiteAnalyzer';
import VulnScanner from './pages/VulnScanner';
import ScanHistory from './pages/ScanHistory';
import Settings from './pages/Settings';

function App() {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  return (
    <div className="app-layout">
      <Sidebar isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <main className="main-content">
        <button
          className="mobile-menu-btn"
          onClick={() => setSidebarOpen(true)}
          aria-label="Open menu"
        >
          ☰
        </button>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/gmail" element={<GmailIntegration />} />
          <Route path="/email-scanner" element={<EmailScanner />} />
          <Route path="/url-scanner" element={<URLScanner />} />
          <Route path="/header-analyzer" element={<HeaderAnalyzer />} />
          <Route path="/network" element={<NetworkMonitor />} />
          <Route path="/website-analyzer" element={<WebsiteAnalyzer />} />
          <Route path="/vuln-scanner" element={<VulnScanner />} />
          <Route path="/history" element={<ScanHistory />} />
          <Route path="/settings" element={<Settings />} />
        </Routes>
      </main>
    </div>
  );
}

export default App;
