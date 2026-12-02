import { useCallback, useEffect, useState } from 'react';
import { UrlScannerView } from './components/UrlScannerView';
import { GmailSimulatorView } from './components/GmailSimulatorView';
import { CnnArchitectureView } from './components/CnnArchitectureView';
import { ProjectFilesView } from './components/ProjectFilesView';
import type { ScanUrlResult } from './types';

type ActiveTab = 'scanner' | 'gmail' | 'architecture' | 'files';

const NAV_ITEMS: Array<{ id: ActiveTab; label: string }> = [
  { id: 'scanner', label: 'URL Scanner' },
  { id: 'gmail', label: 'Gmail Alert Light' },
  { id: 'architecture', label: '1D-CNN Pipeline' },
  { id: 'files', label: 'Code & Setup' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('scanner');
  const [history, setHistory] = useState<ScanUrlResult[]>([]);
  const [activeResult, setActiveResult] = useState<ScanUrlResult | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const handleScanUrl = useCallback(async (url: string) => {
    setIsScanning(true);
    setScanError(null);
    try {
      const response = await fetch('/api/scan-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });

      if (!response.ok) {
        const errBody = await response.json().catch(() => ({}));
        throw new Error(errBody.error || `Request failed (${response.status})`);
      }

      const data: ScanUrlResult = await response.json();
      setActiveResult(data);
      setHistory((prev) => {
        const filtered = prev.filter((item) => item.normalized_url !== data.normalized_url);
        return [data, ...filtered].slice(0, 25);
      });
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to scan URL');
    } finally {
      setIsScanning(false);
    }
  }, []);

  useEffect(() => {
    handleScanUrl('http://paypal-security-verify.account-update.tk/signin?session=9918274');
  }, [handleScanUrl]);

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Three-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-3.5">
          {/* Zone 1: Single text element wordmark */}
          <button
            type="button"
            onClick={() => setActiveTab('scanner')}
            className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            PhishGuard CNN
          </button>

          {/* Zone 2: 4 single-line navigation links */}
          <nav className="flex items-center gap-6 overflow-x-auto" aria-label="Primary navigation">
            {NAV_ITEMS.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`border-b-2 py-1 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'border-slate-900 text-slate-900'
                      : 'border-transparent text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-8">
        {activeTab === 'scanner' && (
          <UrlScannerView
            history={history}
            activeResult={activeResult}
            isScanning={isScanning}
            error={scanError}
            onScanUrl={handleScanUrl}
            onSelectHistory={(item) => setActiveResult(item)}
            onClearHistory={() => setHistory([])}
          />
        )}

        {activeTab === 'gmail' && <GmailSimulatorView />}
        {activeTab === 'architecture' && <CnnArchitectureView />}
        {activeTab === 'files' && <ProjectFilesView />}
      </main>
    </div>
  );
}
