import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  Mail,
  ScanSearch,
  Link2,
  FileText,
  Wifi,
  Globe,
  ShieldAlert,
  History,
  Settings,
  Shield,
  X,
} from 'lucide-react';

const navItems = [
  { path: '/', label: 'Dashboard', icon: LayoutDashboard },
  { path: '/gmail', label: 'Gmail', icon: Mail },
  { path: '/email-scanner', label: 'Email Scanner', icon: ScanSearch },
  { path: '/url-scanner', label: 'URL Scanner', icon: Link2 },
  { path: '/header-analyzer', label: 'Header Analyzer', icon: FileText },
  { path: '/network', label: 'Network Monitor', icon: Wifi },
  { path: '/website-analyzer', label: 'Website Analyzer', icon: Globe },
  { path: '/vuln-scanner', label: 'Vuln Scanner', icon: ShieldAlert },
  { path: '/history', label: 'Scan History', icon: History },
  { path: '/settings', label: 'Settings', icon: Settings },
];

function Sidebar({ isOpen, onClose }) {
  const location = useLocation();

  return (
    <>
      {isOpen && <div className="sidebar-overlay" onClick={onClose} />}
      <aside className={`sidebar ${isOpen ? 'sidebar-open' : ''}`}>
        <div className="sidebar-header">
          <div className="sidebar-logo">
            <Shield size={28} strokeWidth={2} />
            <span>SentinelAI</span>
          </div>
          <button className="sidebar-close" onClick={onClose}>
            <X size={20} />
          </button>
        </div>

        <nav className="sidebar-nav">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive =
              item.path === '/'
                ? location.pathname === '/'
                : location.pathname.startsWith(item.path);
            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={`nav-link ${isActive ? 'nav-link-active' : ''}`}
                onClick={onClose}
              >
                <Icon size={18} />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-version">v1.0.0</div>
        </div>
      </aside>

      <style>{`
        .sidebar {
          width: var(--sidebar-width);
          height: 100vh;
          position: fixed;
          top: 0;
          left: 0;
          background: var(--bg-sidebar);
          border-right: 1px solid var(--border-color);
          display: flex;
          flex-direction: column;
          z-index: 1000;
          overflow-y: auto;
        }

        .sidebar-overlay {
          display: none;
          position: fixed;
          inset: 0;
          background: rgba(0,0,0,0.6);
          z-index: 999;
        }

        .sidebar-header {
          padding: 20px 20px 16px;
          border-bottom: 1px solid var(--border-color);
          display: flex;
          align-items: center;
          justify-content: space-between;
        }

        .sidebar-logo {
          display: flex;
          align-items: center;
          gap: 10px;
          color: var(--accent);
          font-size: 18px;
          font-weight: 700;
          letter-spacing: -0.02em;
        }

        .sidebar-close {
          display: none;
          background: none;
          border: none;
          color: var(--text-muted);
          cursor: pointer;
          padding: 4px;
        }

        .sidebar-nav {
          flex: 1;
          padding: 12px 10px;
          display: flex;
          flex-direction: column;
          gap: 2px;
        }

        .nav-link {
          display: flex;
          align-items: center;
          gap: 12px;
          padding: 10px 14px;
          border-radius: var(--radius);
          color: var(--text-secondary);
          text-decoration: none;
          font-size: 14px;
          font-weight: 450;
          transition: all var(--transition);
        }

        .nav-link:hover {
          background: rgba(255,255,255,0.04);
          color: var(--text-primary);
        }

        .nav-link-active {
          background: var(--accent-dim);
          color: var(--accent);
        }

        .nav-link-active:hover {
          background: var(--accent-dim);
          color: var(--accent);
        }

        .sidebar-footer {
          padding: 16px 20px;
          border-top: 1px solid var(--border-color);
        }

        .sidebar-version {
          font-size: 12px;
          color: var(--text-muted);
        }

        @media (max-width: 768px) {
          .sidebar {
            transform: translateX(-100%);
            transition: transform 0.3s ease;
          }

          .sidebar-open {
            transform: translateX(0);
          }

          .sidebar-overlay {
            display: block;
          }

          .sidebar-close {
            display: block;
          }
        }
      `}</style>
    </>
  );
}

export default Sidebar;
