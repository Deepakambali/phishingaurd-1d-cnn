import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Search,
  Copy,
  Check,
  RotateCcw,
} from 'lucide-react';
import type { ScanUrlResult, UrlStatus } from '../types';

interface UrlScannerViewProps {
  history: ScanUrlResult[];
  activeResult: ScanUrlResult | null;
  isScanning: boolean;
  error: string | null;
  onScanUrl: (url: string) => Promise<void>;
  onSelectHistory: (item: ScanUrlResult) => void;
  onClearHistory: () => void;
}

const SAMPLE_URLS: Array<{ label: string; url: string; hint: string }> = [
  {
    label: 'Google Auth',
    url: 'https://accounts.google.com/ServiceLogin?continue=https://mail.google.com',
    hint: 'Legitimate',
  },
  {
    label: 'GitHub Repo',
    url: 'https://github.com/fastapi/fastapi/releases',
    hint: 'Legitimate',
  },
  {
    label: 'Redirect Promo',
    url: 'http://promo-gift-claim.click/redirect?to=portal&ref=83920',
    hint: 'Suspicious',
  },
  {
    label: 'PayPal Spoof',
    url: 'http://paypal-security-verify.account-update.tk/signin?session=9918274',
    hint: 'Phishing',
  },
  {
    label: 'Homoglyph Login',
    url: 'https://g00gle-support-alert.xyz/unlock-account/credential',
    hint: 'Phishing',
  },
];

const STATUS_META: Record<
  UrlStatus,
  {
    label: string;
    textClass: string;
    orbClass: string;
    barClass: string;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  safe: {
    label: 'Safe',
    textClass: 'text-emerald-700',
    orbClass: 'bg-emerald-600',
    barClass: 'bg-emerald-600',
    Icon: CheckCircle2,
  },
  suspicious: {
    label: 'Suspicious',
    textClass: 'text-amber-700',
    orbClass: 'bg-amber-600',
    barClass: 'bg-amber-500',
    Icon: AlertTriangle,
  },
  phishing: {
    label: 'Phishing',
    textClass: 'text-red-700',
    orbClass: 'bg-red-600',
    barClass: 'bg-red-600',
    Icon: ShieldAlert,
  },
};

export const UrlScannerView: React.FC<UrlScannerViewProps> = ({
  history,
  activeResult,
  isScanning,
  error,
  onScanUrl,
  onSelectHistory,
  onClearHistory,
}) => {
  const [inputUrl, setInputUrl] = useState(
    activeResult?.url || 'http://paypal-security-verify.account-update.tk/signin?session=9918274',
  );
  const [filterText, setFilterText] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | UrlStatus>('all');
  const [copiedUrl, setCopiedUrl] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputUrl.trim()) return;
    onScanUrl(inputUrl.trim());
  };

  const handleSampleClick = (url: string) => {
    setInputUrl(url);
    onScanUrl(url);
  };

  const handleCopyNormalized = () => {
    if (!activeResult) return;
    navigator.clipboard.writeText(activeResult.normalized_url);
    setCopiedUrl(true);
    setTimeout(() => setCopiedUrl(false), 1600);
  };

  const filteredHistory = useMemo(() => {
    return history.filter((item) => {
      const matchesStatus = statusFilter === 'all' || item.status === statusFilter;
      const matchesText =
        !filterText.trim() ||
        item.url.toLowerCase().includes(filterText.toLowerCase()) ||
        item.normalized_url.toLowerCase().includes(filterText.toLowerCase());
      return matchesStatus && matchesText;
    });
  }, [history, statusFilter, filterText]);

  const statusMeta = activeResult ? STATUS_META[activeResult.status] : null;
  const StatusIcon = statusMeta?.Icon;

  return (
    <div className="space-y-8">
      {/* Input & Quick Sample Bar */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">
              URL Threat Scanner
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Inspect any URL with the character-level 1D CNN pipeline. Normalizes hostnames,
              maps up to 200 characters to vocabulary IDs, and scores multi-scale n-gram patterns.
            </p>
          </div>
          <div className="text-xs text-slate-500 tabular-nums">
            <span>Max Sequence: 200 chars</span>
            <span aria-hidden="true" className="mx-2">·</span>
            <span>Classes: Safe, Suspicious, Phishing</span>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="text"
              value={inputUrl}
              onChange={(e) => setInputUrl(e.target.value)}
              placeholder="Paste any URL to classify (e.g. https://accounts.google.com/ServiceLogin)"
              aria-label="URL to scan"
              className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-10 pr-4 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
            />
          </div>
          <button
            type="submit"
            disabled={isScanning || !inputUrl.trim()}
            className="inline-flex shrink-0 items-center justify-center rounded-lg bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap"
          >
            {isScanning ? 'Scanning...' : 'Scan URL'}
          </button>
        </form>

        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
          <span className="font-medium text-slate-500">Test samples:</span>
          {SAMPLE_URLS.map((sample) => (
            <button
              key={sample.url}
              type="button"
              onClick={() => handleSampleClick(sample.url)}
              className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-100 whitespace-nowrap shrink-0"
            >
              {sample.label} ({sample.hint})
            </button>
          ))}
        </div>

        {error && (
          <p className="mt-4 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-sm text-red-700">
            {error}
          </p>
        )}
      </section>

      {/* Main Split: Detailed CNN Inspection (Left) + Chrome Extension Popup Preview (Right) */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <section className="rounded-xl border border-slate-200 bg-white p-6 lg:col-span-8">
          {activeResult && statusMeta && StatusIcon ? (
            <div className="space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-5">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2.5">
                    <StatusIcon className={`h-5 w-5 shrink-0 ${statusMeta.textClass}`} />
                    <h2 className={`text-xl font-bold ${statusMeta.textClass}`}>
                      {statusMeta.label}
                    </h2>
                    <span className="text-xs text-slate-500 tabular-nums">
                      · {activeResult.cached ? 'Cache Hit' : 'Live Evaluation'} ·{' '}
                      {activeResult.char_count} / 200 chars
                    </span>
                  </div>

                  <div className="mt-2 flex items-center gap-2">
                    <p className="truncate font-mono text-xs text-slate-600" title={activeResult.normalized_url}>
                      {activeResult.normalized_url}
                    </p>
                    <button
                      type="button"
                      onClick={handleCopyNormalized}
                      className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-xs text-slate-500 hover:bg-slate-100 hover:text-slate-900"
                      title="Copy normalized URL"
                    >
                      {copiedUrl ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                </div>

                <div className="text-right">
                  <div className="text-xs font-medium text-slate-500">Model Confidence</div>
                  <div className="font-mono text-3xl font-bold text-slate-900 tabular-nums">
                    {(activeResult.confidence * 100).toFixed(1)}%
                  </div>
                </div>
              </div>

              {/* Class Probability Bars */}
              <div>
                <h3 className="text-xs font-semibold tracking-wide text-slate-500">
                  Softmax Output Distribution
                </h3>
                <div className="mt-3 space-y-2.5">
                  {(['safe', 'suspicious', 'phishing'] as UrlStatus[]).map((cls) => {
                    const pct = activeResult.probabilities[cls] * 100;
                    const meta = STATUS_META[cls];
                    return (
                      <div key={cls} className="grid grid-cols-[88px_1fr_56px] items-center gap-3 text-sm">
                        <span className="font-medium text-slate-700 capitalize">{cls}</span>
                        <div className="h-2.5 overflow-hidden rounded-full bg-slate-100">
                          <div
                            className={`h-full transition-all duration-200 ${meta.barClass}`}
                            style={{ width: `${Math.max(1, pct)}%` }}
                          />
                        </div>
                        <span className="text-right font-mono text-xs font-semibold text-slate-700 tabular-nums">
                          {pct.toFixed(1)}%
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Lexical & Structural Signals */}
              <div className="border-t border-slate-100 pt-5">
                <h3 className="text-xs font-semibold tracking-wide text-slate-500">
                  Lexical & Structural Feature Signals
                </h3>
                <ul className="mt-2.5 space-y-1.5 text-sm text-slate-700">
                  {activeResult.signals.map((sig, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-400" aria-hidden="true" />
                      <span>{sig}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* Character Sequence & Conv1D Window Activation Strip */}
              <div className="border-t border-slate-100 pt-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold tracking-wide text-slate-500">
                    Character Token Sequence &amp; Conv1D Window Activations
                  </h3>
                  <span className="text-xs text-slate-500">
                    Highlighted tokens indicate elevated n-gram filter activation (k=3, 5, 7)
                  </span>
                </div>

                <div className="mt-3 overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="flex flex-wrap gap-1 font-mono text-xs">
                    {activeResult.normalized_url
                      .slice(0, 96)
                      .split('')
                      .map((ch, idx) => {
                        const act = activeResult.char_activations[idx] ?? 0;
                        const tokenId = activeResult.token_ids[idx] ?? 0;
                        let cellColor = 'bg-white text-slate-700 border-slate-200';
                        if (act >= 0.6) {
                          cellColor = 'bg-red-100 text-red-900 border-red-300 font-semibold';
                        } else if (act >= 0.35) {
                          cellColor = 'bg-amber-100 text-amber-900 border-amber-300';
                        }
                        return (
                          <div
                            key={`${idx}-${ch}`}
                            title={`Index ${idx} · Char '${ch}' · Vocab ID ${tokenId} · Activation ${act.toFixed(2)}`}
                            className={`flex flex-col items-center rounded border px-1.5 py-1 ${cellColor}`}
                          >
                            <span>{ch}</span>
                            <span className="text-[10px] opacity-65 tabular-nums">{tokenId}</span>
                          </div>
                        );
                      })}
                    {activeResult.normalized_url.length > 96 && (
                      <span className="self-center px-2 text-xs text-slate-500">
                        +{activeResult.normalized_url.length - 96} chars (padded to 200)
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-sm text-slate-500">
              Enter a URL above or select a test sample to inspect 1D-CNN predictions.
            </div>
          )}
        </section>

        {/* Live Chrome Extension Popup Mirror */}
        <aside className="rounded-xl border border-slate-200 bg-white p-5 lg:col-span-4">
          <div className="mb-3 flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Extension Popup Preview
              </h2>
              <p className="text-xs text-slate-500">Mirrors chrome_extension/popup.html</p>
            </div>
          </div>

          <div className="mx-auto max-w-[340px] rounded-xl border border-slate-300 bg-slate-50 p-4 shadow-sm">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-sm font-bold text-slate-900">PhishGuard</div>
                <div className="text-[11px] text-slate-500">1D-CNN URL Threat Scanner</div>
              </div>
              <button
                type="button"
                onClick={() => handleSampleClick('https://developer.chrome.com/docs/extensions/mv3')}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0"
              >
                Current Tab
              </button>
            </div>

            <div className="mt-3 flex gap-1.5">
              <input
                type="text"
                readOnly
                value={inputUrl}
                aria-label="Extension popup URL preview"
                className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-800"
              />
              <button
                type="button"
                onClick={() => onScanUrl(inputUrl.trim())}
                className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                Scan
              </button>
            </div>

            {activeResult && statusMeta && (
              <div className="mt-3 rounded-lg border border-slate-200 bg-white p-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className={`h-2.5 w-2.5 rounded-full ${statusMeta.orbClass}`} />
                    <span className="text-xs font-bold capitalize text-slate-900">
                      {activeResult.status}
                    </span>
                  </div>
                  <span className="font-mono text-xs font-semibold text-slate-900 tabular-nums">
                    {(activeResult.confidence * 100).toFixed(1)}%
                  </span>
                </div>

                <p className="mt-1.5 truncate font-mono text-[11px] text-slate-500">
                  {activeResult.normalized_url}
                </p>

                <div className="mt-2.5 space-y-1.5">
                  {(['safe', 'suspicious', 'phishing'] as UrlStatus[]).map((cls) => {
                    const pct = Math.round(activeResult.probabilities[cls] * 100);
                    return (
                      <div
                        key={cls}
                        className="grid grid-cols-[62px_1fr_34px] items-center gap-2 text-[11px] text-slate-600"
                      >
                        <span className="capitalize">{cls}</span>
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-200">
                          <div
                            className={`h-full ${STATUS_META[cls].barClass}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        <span className="text-right font-mono tabular-nums">{pct}%</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </aside>
      </div>

      {/* Scan History Data Grid */}
      <section className="rounded-xl border border-slate-200 bg-white">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Recent Scan Log</h2>
            <p className="text-xs text-slate-500 tabular-nums">
              {history.length} URL(s) evaluated in this session · Click any row to inspect
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder="Filter URLs..."
              aria-label="Filter scan history"
              className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:bg-white focus:outline-none"
            />
            <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1">
              {(['all', 'safe', 'suspicious', 'phishing'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setStatusFilter(tab)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize transition-colors whitespace-nowrap shrink-0 ${
                    statusFilter === tab
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
            {history.length > 0 && (
              <button
                type="button"
                onClick={onClearHistory}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Clear
              </button>
            )}
          </div>
        </div>

        {filteredHistory.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-500">
            No matching scans found. Scan a URL above to populate the history table.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-500">
                <tr>
                  <th className="px-6 py-3">Normalized URL</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3 text-right">Confidence</th>
                  <th className="px-4 py-3 text-right">Cache</th>
                  <th className="px-6 py-3">Primary Signal</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredHistory.map((item, idx) => {
                  const meta = STATUS_META[item.status];
                  return (
                    <tr
                      key={`${item.normalized_url}-${idx}`}
                      onClick={() => {
                        setInputUrl(item.url);
                        onSelectHistory(item);
                      }}
                      className="cursor-pointer transition-colors hover:bg-slate-50"
                    >
                      <td className="max-w-md truncate px-6 py-3 font-mono text-xs text-slate-800">
                        {item.normalized_url}
                      </td>
                      <td className={`px-4 py-3 text-xs font-semibold ${meta.textClass}`}>
                        {meta.label}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs font-semibold text-slate-900 tabular-nums">
                        {(item.confidence * 100).toFixed(1)}%
                      </td>
                      <td className="px-4 py-3 text-right text-xs text-slate-500">
                        {item.cached ? 'Cached' : 'Fresh'}
                      </td>
                      <td className="max-w-xs truncate px-6 py-3 text-xs text-slate-600">
                        {item.signals[0]}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
