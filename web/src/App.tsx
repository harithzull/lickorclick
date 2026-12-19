import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { ReportPage } from './pages/ReportPage';
import { ScannerPage } from './pages/ScannerPage';
import { SimulatorPage } from './pages/SimulatorPage';
import { ThreatFeedPage } from './pages/ThreatFeedPage';
import { WhatsAppSetupPage } from './pages/WhatsAppSetupPage';

export function App() {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<ScannerPage />} />
          <Route path="/report/:publicId" element={<ReportPage />} />
          <Route path="/simulator" element={<SimulatorPage />} />
          <Route path="/whatsapp-setup" element={<WhatsAppSetupPage />} />
          <Route path="/threat-feed" element={<ThreatFeedPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
}

export default App;
