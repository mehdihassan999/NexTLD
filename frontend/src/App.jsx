import React, { useEffect, useState } from 'react';
import { BrowserRouter, Route, Routes, useLocation } from 'react-router-dom';
import { apiFetch } from './api';
import Layout from './components/Layout';
import OverviewPage from './pages/OverviewPage';
import DomainsPage from './pages/DomainsPage';
import ExpiringPage from './pages/ExpiringPage';
import DomainDetailsPage from './pages/DomainDetailsPage';
import TldsPage from './pages/TldsPage';
import SourcesPage from './pages/SourcesPage';
import ScansPage from './pages/ScansPage';
import SettingsPage from './pages/SettingsPage';

function getPageTitle(pathname) {
  if (pathname === '/') return 'Overview';
  if (pathname.startsWith('/domains/')) return 'Domain Details';
  if (pathname.startsWith('/domains')) return 'All Discovered Domains';
  if (pathname.startsWith('/expiring')) return 'Expiration Monitoring';
  if (pathname.startsWith('/tlds')) return 'TLD Statistics';
  if (pathname.startsWith('/sources')) return 'Discovery Sources';
  if (pathname.startsWith('/scans')) return 'Scan History & Logs';
  if (pathname.startsWith('/settings')) return 'System Settings';
  return 'NexTLD';
}

function AppShell() {
  const location = useLocation();
  const [dbConnected, setDbConnected] = useState(null);

  useEffect(() => {
    apiFetch('/health')
      .then((res) => setDbConnected(Boolean(res.dbConnected)))
      .catch(() => setDbConnected(false));
  }, [location.pathname]);

  return (
    <Layout title={getPageTitle(location.pathname)} dbConnected={dbConnected}>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/domains" element={<DomainsPage />} />
        <Route path="/domains/:id" element={<DomainDetailsPage />} />
        <Route path="/expiring/:window" element={<ExpiringPage />} />
        <Route path="/tlds" element={<TldsPage />} />
        <Route path="/sources" element={<SourcesPage />} />
        <Route path="/scans" element={<ScansPage />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Routes>
    </Layout>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AppShell />
    </BrowserRouter>
  );
}
