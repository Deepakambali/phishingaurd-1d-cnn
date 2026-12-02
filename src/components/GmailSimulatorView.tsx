import React, { useEffect, useState } from 'react';
import { Mail, ChevronDown, ExternalLink, Plus } from 'lucide-react';
import type { ScanEmailResult, ScanUrlResult } from '../types';

interface SimulatedEmail {
  id: string;
  senderName: string;
  senderEmail: string;
  subject: string;
  timestamp: string;
  paragraphs: string[];
  links: Array<{ label: string; href: string }>;
}

const SAMPLE_EMAILS: SimulatedEmail[] = [
  {
    id: 'email-phish-paypal',
    senderName: 'PayPal Resolution Center',
    senderEmail: 'security-notice@account-verify-support.tk',
    subject: 'Urgent: Unusual sign-in detected — confirm your account within 24 hours',
    timestamp: '10:42 AM',
    paragraphs: [
      'We noticed an unrecognized login attempt on your merchant billing profile. Temporary payout restrictions have been placed until ownership is verified.',
      'Please review the activity log and confirm your billing credentials using the secure verification link below:',
    ],
    links: [
      {
        label: 'Verify PayPal Account Now',
        href: 'http://paypal-security-verify.account-update.tk/signin?session=9918274',
      },
      {
        label: 'View Dispute Case #PP-90412',
        href: 'https://paypal.com@promo-gift-claim.click/webscr/login.php',
      },
    ],
  },
  {
    id: 'email-suspicious-promo',
    senderName: 'CloudDrive Partner Rewards',
    senderEmail: 'newsletter@partner-offers.xyz',
    subject: 'Your annual workspace storage voucher is waiting',
    timestamp: '9:18 AM',
    paragraphs: [
      'Thank you for being a workspace subscriber. An unclaimed promotional storage voucher has been queued for your team.',
      'Follow the redirect portal below to inspect eligibility details:',
    ],
    links: [
      {
        label: 'Claim Storage Voucher',
        href: 'http://promo-gift-claim.click/redirect?to=portal&ref=83920',
      },
      {
        label: 'Unsubscribe Preferences',
        href: 'https://cdn-assets-mirror.xyz/mail/optout?token=a8f92b10',
      },
    ],
  },
  {
    id: 'email-safe-github',
    senderName: 'GitHub Security',
    senderEmail: 'noreply@github.com',
    subject: '[GitHub] Dependabot alert resolved in fastapi-ml-pipeline',
    timestamp: 'Yesterday',
    paragraphs: [
      'Pull request #148 merged cleanly into main, updating starlette to patch CVE-2026-0411.',
      'You can inspect the automated dependency graph and release notes directly on GitHub:',
    ],
    links: [
      {
        label: 'View Pull Request #148',
        href: 'https://github.com/fastapi/fastapi/releases',
      },
      {
        label: 'FastAPI Security Documentation',
        href: 'https://fastapi.tiangolo.com/tutorial/security/',
      },
    ],
  },
  {
    id: 'email-phish-m365',
    senderName: 'Microsoft 365 IT Admin',
    senderEmail: 'admin-alerts@m365-sso-portal.xyz',
    subject: 'Password expiration notice for corporate SSO',
    timestamp: 'Nov 28',
    paragraphs: [
      'Your corporate directory password expires today at 17:00 UTC. Failure to re-authenticate will revoke mailbox sync.',
      'Sign in via the SSO gateway to keep your current credentials:',
    ],
    links: [
      {
        label: 'Keep Current Password (SSO)',
        href: 'https://login.microsoftonline.com.verify-user-id.xyz/oauth2/confirm',
      },
    ],
  },
];

const ALERT_COPY: Record<
  'green' | 'yellow' | 'red',
  {
    title: string;
    containerClass: string;
    orbClass: string;
  }
> = {
  green: {
    title: 'Green Light: Safe',
    containerClass: 'bg-emerald-50 border-emerald-200 text-emerald-900',
    orbClass: 'bg-emerald-600 shadow-[0_0_8px_rgba(22,163,74,0.65)]',
  },
  yellow: {
    title: 'Yellow Light: Suspicious',
    containerClass: 'bg-amber-50 border-amber-200 text-amber-900',
    orbClass: 'bg-amber-600 alert-orb-yellow shadow-[0_0_10px_rgba(217,119,6,0.75)]',
  },
  red: {
    title: 'Red Light: Phishing Detected',
    containerClass: 'bg-red-50 border-red-200 text-red-950',
    orbClass: 'bg-red-600 alert-orb-red shadow-[0_0_12px_rgba(220,38,38,0.9)]',
  },
};

export const GmailSimulatorView: React.FC = () => {
  const [selectedId, setSelectedId] = useState<string>(SAMPLE_EMAILS[0].id);
  const [scanResult, setScanResult] = useState<ScanEmailResult | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [tooltipOpen, setTooltipOpen] = useState(false);
  const [gmailStatus, setGmailStatus] = useState({
    configured: false,
    connected: false,
    email: '',
  });
  const [gmailEmails, setGmailEmails] = useState<SimulatedEmail[]>([]);
  const [gmailLoading, setGmailLoading] = useState(false);
  const [gmailError, setGmailError] = useState<string | null>(null);
  const [useRealInbox, setUseRealInbox] = useState(false);

  // Custom email tester state
  const [showComposer, setShowComposer] = useState(false);
  const [customSender, setCustomSender] = useState('billing@secure-notice.xyz');
  const [customSubject, setCustomSubject] = useState('Invoice overdue — verify payment link');
  const [customLinksRaw, setCustomLinksRaw] = useState(
    'http://192.168.1.44/paypal-update/signin.php\nhttps://stripe.com/docs',
  );
  const [customEmail, setCustomEmail] = useState<SimulatedEmail | null>(null);

  useEffect(() => {
    async function loadStatus() {
      try {
        const res = await fetch('/api/gmail/status');
        if (res.ok) setGmailStatus(await res.json());
      } catch {
        setGmailError('Unable to check Gmail connection.');
      }
    }
    loadStatus();
  }, []);

  useEffect(() => {
    if (!gmailStatus.connected) return;
    async function loadInbox() {
      setGmailLoading(true);
      setGmailError(null);
      try {
        const res = await fetch('/api/gmail/inbox?maxResults=10');
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Unable to load Gmail inbox.');
        if (Array.isArray(data.emails)) {
          setGmailEmails(data.emails);
          setUseRealInbox(true);
        }
      } catch (error) {
        setGmailError(error instanceof Error ? error.message : 'Unable to load Gmail inbox.');
      } finally {
        setGmailLoading(false);
      }
    }
    loadInbox();
  }, [gmailStatus.connected]);

  const baseEmails = useRealInbox ? gmailEmails : SAMPLE_EMAILS;
  const allEmails = customEmail ? [customEmail, ...baseEmails] : baseEmails;
  const activeEmail = allEmails.find((e) => e.id === selectedId) || allEmails[0];

  useEffect(() => {
    let cancelled = false;
    async function runEmailScan() {
      setIsScanning(true);
      setTooltipOpen(false);
      try {
        const res = await fetch('/api/scan-email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            urls: activeEmail.links.map((l) => l.href),
            sender: activeEmail.senderEmail,
            subject: activeEmail.subject,
          }),
        });
        if (!res.ok) throw new Error('Scan request failed');
        const data: ScanEmailResult = await res.json();
        if (!cancelled) {
          setScanResult(data);
        }
      } catch {
        if (!cancelled) setScanResult(null);
      } finally {
        if (!cancelled) setIsScanning(false);
      }
    }
    runEmailScan();
    return () => {
      cancelled = true;
    };
  }, [activeEmail]);

  const handleTestCustomEmail = (e: React.FormEvent) => {
    e.preventDefault();
    const parsedLinks = customLinksRaw
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((href, idx) => ({ label: `Embedded Link ${idx + 1}`, href }));

    const nextCustom: SimulatedEmail = {
      id: 'email-custom-test',
      senderName: 'Custom Test Sender',
      senderEmail: customSender.trim() || 'unknown@example.com',
      subject: customSubject.trim() || 'Custom PhishGuard Test Thread',
      timestamp: 'Just now',
      paragraphs: [
        'Simulated Gmail thread body generated from custom test links. The content script extracts every <a href> element and sends the batch to /scan-email.',
      ],
      links: parsedLinks,
    };
    setCustomEmail(nextCustom);
    setSelectedId(nextCustom.id);
    setShowComposer(false);
  };

  const resultMap = new Map<string, ScanUrlResult>();
  scanResult?.results.forEach((r) => resultMap.set(r.url, r));
  const alertStyle = scanResult ? ALERT_COPY[scanResult.alert] : null;

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 rounded-xl border border-slate-200 bg-white p-6 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Gmail Alert Light
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Connect Gmail for read-only inbox access, then open threads to scan their embedded links.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
          {gmailStatus.connected ? (
            <span className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm font-medium text-emerald-800">
              Connected{gmailStatus.email ? `: ${gmailStatus.email}` : ''}
            </span>
          ) : (
            <a
              href={gmailStatus.configured ? '/api/gmail/authorize' : undefined}
              onClick={(event) => {
                if (!gmailStatus.configured) event.preventDefault();
              }}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold ${
                gmailStatus.configured
                  ? 'bg-slate-900 text-white hover:bg-slate-800'
                  : 'cursor-not-allowed border border-slate-300 bg-slate-100 text-slate-500'
              }`}
              title={
                gmailStatus.configured
                  ? 'Authorize read-only Gmail inbox access'
                  : 'Add Google OAuth credentials to the server environment first'
              }
            >
              Connect Gmail
            </a>
          )}
          <button
            type="button"
            onClick={() => setShowComposer((prev) => !prev)}
            className="inline-flex shrink-0 items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap"
          >
            <Plus className="h-4 w-4" />
            {showComposer ? 'Close Custom Email' : 'Test Custom Email'}
          </button>
        </div>
      </section>

      {gmailLoading && (
        <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-600">
          Loading recent Gmail inbox messages...
        </div>
      )}
      {gmailError && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {gmailError}
        </div>
      )}

      {showComposer && (
        <form
          onSubmit={handleTestCustomEmail}
          className="rounded-xl border border-slate-200 bg-white p-6 space-y-4"
        >
          <h2 className="text-base font-semibold text-slate-900">Compose Test Gmail Thread</h2>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-600">Sender Email</label>
              <input
                type="text"
                value={customSender}
                onChange={(e) => setCustomSender(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600">Email Subject</label>
              <input
                type="text"
                value={customSubject}
                onChange={(e) => setCustomSubject(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600">
              Embedded Links (one URL per line)
            </label>
            <textarea
              rows={3}
              value={customLinksRaw}
              onChange={(e) => setCustomLinksRaw(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
            />
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 whitespace-nowrap"
            >
              Simulate Opening Email
            </button>
          </div>
        </form>
      )}

      {/* Simulated Gmail Workspace */}
      <div className="grid grid-cols-1 overflow-hidden rounded-xl border border-slate-200 bg-white lg:grid-cols-12">
        {/* Inbox Sidebar */}
        <aside className="border-b border-slate-200 bg-slate-50/70 lg:col-span-4 lg:border-b-0 lg:border-r">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-800">
              <Mail className="h-4 w-4 text-slate-600" />
              <span>Inbox Threads</span>
            </div>
            <span className="text-xs text-slate-500 tabular-nums">{allEmails.length} messages</span>
          </div>
          <ul className="divide-y divide-slate-200">
            {allEmails.map((email) => {
              const isSelected = email.id === activeEmail.id;
              return (
                <li key={email.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(email.id)}
                    className={`w-full px-4 py-3.5 text-left transition-colors ${
                      isSelected ? 'bg-white' : 'hover:bg-slate-100/70'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`truncate text-sm ${
                          isSelected ? 'font-bold text-slate-900' : 'font-semibold text-slate-800'
                        }`}
                      >
                        {email.senderName}
                      </span>
                      <span className="shrink-0 text-xs text-slate-500 tabular-nums">
                        {email.timestamp}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-xs font-medium text-slate-700">
                      {email.subject}
                    </p>
                    <p className="mt-1 truncate font-mono text-[11px] text-slate-500">
                      {email.senderEmail} · {email.links.length} link(s)
                    </p>
                  </button>
                </li>
              );
            })}
          </ul>
        </aside>

        {/* Opened Thread Viewport */}
        <section className="p-6 lg:col-span-8">
          <div className="border-b border-slate-100 pb-4">
            <h2 className="text-xl font-bold text-slate-900">{activeEmail.subject}</h2>
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
              <div>
                <span className="font-semibold text-slate-900">{activeEmail.senderName}</span>{' '}
                <span className="font-mono text-slate-500">&lt;{activeEmail.senderEmail}&gt;</span>
              </div>
              <span className="tabular-nums text-slate-500">{activeEmail.timestamp}</span>
            </div>
          </div>

          {/* Injected PhishGuard Gmail Alert Light Bar */}
          <div className="relative my-4">
            {isScanning ? (
              <div className="flex items-center gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-sm text-slate-700">
                <span className="h-3 w-3 rounded-full bg-slate-400" />
                <span className="font-semibold">PhishGuard</span>
                <span className="text-slate-600">
                  Scanning {activeEmail.links.length} embedded link(s) via 1D CNN...
                </span>
              </div>
            ) : scanResult && alertStyle ? (
              <div
                className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-sm ${alertStyle.containerClass}`}
                role="status"
              >
                <div className="flex min-w-0 items-center gap-3">
                  <span className={`h-3.5 w-3.5 shrink-0 rounded-full ${alertStyle.orbClass}`} />
                  <span className="font-semibold whitespace-nowrap">{alertStyle.title}</span>
                  <span className="truncate text-xs opacity-90">{scanResult.summary}</span>
                </div>

                {scanResult.results.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setTooltipOpen((o) => !o)}
                    className="inline-flex shrink-0 items-center gap-1 rounded-md border border-current/30 bg-white/60 px-2.5 py-1 text-xs font-semibold transition-colors hover:bg-white whitespace-nowrap"
                  >
                    <span>Inspect Links ({scanResult.results.length})</span>
                    <ChevronDown className="h-3.5 w-3.5" />
                  </button>
                )}

                {tooltipOpen && scanResult.results.length > 0 && (
                  <div className="absolute right-0 top-full z-20 mt-2 w-full max-w-md rounded-xl bg-slate-900 p-4 text-slate-100 shadow-xl">
                    <div className="mb-2 border-b border-slate-700 pb-2 text-xs font-semibold text-slate-300">
                      1D-CNN Link Analysis Breakdown
                    </div>
                    <ul className="max-h-60 space-y-2 overflow-y-auto">
                      {scanResult.results.map((item) => (
                        <li
                          key={item.url}
                          className="rounded-lg bg-slate-800/90 p-2.5 text-xs"
                        >
                          <div className="flex items-center justify-between">
                            <span
                              className={`font-bold uppercase ${
                                item.status === 'phishing'
                                  ? 'text-red-400'
                                  : item.status === 'suspicious'
                                    ? 'text-amber-400'
                                    : 'text-emerald-400'
                              }`}
                            >
                              {item.status}
                            </span>
                            <span className="font-mono text-slate-300 tabular-nums">
                              {(item.confidence * 100).toFixed(1)}%
                            </span>
                          </div>
                          <p className="mt-1 break-all font-mono text-[11px] text-slate-200">
                            {item.url}
                          </p>
                          <p className="mt-1 text-[11px] text-slate-400">{item.signals[0]}</p>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            ) : null}
          </div>

          {/* Email Body with Inline Dangerous Link Highlighting */}
          <div className="space-y-4 pt-2 text-sm leading-relaxed text-slate-800">
            {activeEmail.paragraphs.map((p, idx) => (
              <p key={idx}>{p}</p>
            ))}

            <div className="space-y-3 pt-2">
              {activeEmail.links.map((link) => {
                const match = resultMap.get(link.href);
                const isPhish = match?.status === 'phishing';
                const isSuspicious = match?.status === 'suspicious';

                let linkClasses =
                  'inline-flex items-center gap-1.5 text-sm font-medium text-blue-700 underline';
                if (isPhish) {
                  linkClasses =
                    'inline-flex items-center gap-1.5 rounded border border-red-600 bg-red-50 px-2 py-1 text-sm font-semibold text-red-900 underline decoration-wavy decoration-red-600';
                } else if (isSuspicious) {
                  linkClasses =
                    'inline-flex items-center gap-1.5 rounded border border-dashed border-amber-600 bg-amber-50 px-2 py-1 text-sm font-medium text-amber-900 underline';
                }

                return (
                  <div key={link.href} className="space-y-1">
                    <a
                      href={link.href}
                      onClick={(e) => e.preventDefault()}
                      title={
                        match
                          ? `${match.status.toUpperCase()} (${Math.round(
                              match.confidence * 100,
                            )}%) — ${match.signals[0]}`
                          : link.href
                      }
                      className={linkClasses}
                    >
                      <span>{link.label}</span>
                      <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                    </a>
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500">
                      <span className="break-all">{link.href}</span>
                      {match && (
                        <span
                          className={`font-sans font-semibold ${
                            isPhish
                              ? 'text-red-700'
                              : isSuspicious
                                ? 'text-amber-700'
                                : 'text-emerald-700'
                          }`}
                        >
                          · {match.status.toUpperCase()} ({(match.confidence * 100).toFixed(1)}%)
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
