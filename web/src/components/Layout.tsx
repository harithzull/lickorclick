import { ReactNode, useEffect, useState } from 'react';
import { Link, NavLink } from 'react-router-dom';

function getInitialTheme(): 'light' | 'dark' {
  const saved = localStorage.getItem('lickorclick-theme');
  if (saved === 'light' || saved === 'dark') return saved;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function Layout({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<'light' | 'dark'>(getInitialTheme);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('lickorclick-theme', theme);
  }, [theme]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && menuOpen) {
        setMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);

  const toggleTheme = () => setTheme((prev) => (prev === 'light' ? 'dark' : 'light'));

  return (
    <div className="app-shell">
      <header className="site-header">
        <div className="header-inner">
          <Link to="/" className="brand-wordmark" onClick={() => setMenuOpen(false)}>
            <span>
              lickor<span className="brand-wordmark-accent">Click</span>
            </span>
            <span className="brand-host-tag">MY Link Sandbox</span>
          </Link>

          <nav className="nav-links" aria-label="Primary navigation">
            <NavLink to="/" end className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
              Link Scanner
            </NavLink>
            <NavLink to="/simulator" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
              WhatsApp Simulator
            </NavLink>
            <NavLink to="/whatsapp-setup" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
              WhatsApp Setup
            </NavLink>
            <NavLink to="/threat-feed" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
              Threat Feed
            </NavLink>
          </nav>

          <div className="header-actions">
            <button
              type="button"
              className="icon-btn"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
            >
              {theme === 'light' ? 'Dark' : 'Light'}
            </button>
            <button
              type="button"
              className="icon-btn mobile-menu-toggle"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-expanded={menuOpen}
              aria-controls="mobile-nav-drawer"
              aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            >
              {menuOpen ? 'Close' : 'Menu'}
            </button>
          </div>
        </div>

        <nav
          id="mobile-nav-drawer"
          aria-label="Mobile navigation"
          className={`mobile-drawer ${menuOpen ? 'open' : ''}`}
        >
          <NavLink to="/" end className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`} onClick={() => setMenuOpen(false)}>
            Link Scanner
          </NavLink>
          <NavLink to="/simulator" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`} onClick={() => setMenuOpen(false)}>
            WhatsApp Simulator
          </NavLink>
          <NavLink to="/whatsapp-setup" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`} onClick={() => setMenuOpen(false)}>
            WhatsApp Setup
          </NavLink>
          <NavLink to="/threat-feed" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`} onClick={() => setMenuOpen(false)}>
            Threat Feed
          </NavLink>
        </nav>
      </header>

      <main className="page-main">{children}</main>

      <footer className="site-footer">
        <div className="footer-inner">
          <span>lickorClick: SSRF-guarded phishing &amp; fake-link inspection sandbox for Malaysia.</span>
          <span className="mono">lickorClick.harithzull.my</span>
        </div>
      </footer>
    </div>
  );
}
