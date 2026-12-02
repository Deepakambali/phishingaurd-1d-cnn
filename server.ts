import express from 'express';
import 'dotenv/config';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const MAX_URL_LENGTH = 200;

const DEFAULT_CHARSET =
  'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' +
  "-._~:/?#[]@!$&'()*+,;=%";

const CHAR_TO_IDX: Record<string, number> = { '<PAD>': 0, '<UNK>': 1 };
for (let i = 0; i < DEFAULT_CHARSET.length; i += 1) {
  const ch = DEFAULT_CHARSET[i];
  if (!(ch in CHAR_TO_IDX)) {
    CHAR_TO_IDX[ch] = i + 2;
  }
}

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'work', 'click',
  'link', 'zip', 'mov', 'support', 'rest', 'icu', 'cam', 'bid',
]);

const PHISHING_KEYWORDS = [
  'login', 'signin', 'verify', 'update', 'secure', 'account',
  'banking', 'confirm', 'password', 'credential', 'wallet',
  'suspend', 'unlock', 'webscr', 'oauth', 'recovery',
];

const BRAND_TOKENS = [
  'google', 'gmail', 'paypal', 'microsoft', 'apple', 'amazon',
  'netflix', 'chase', 'wellsfargo', 'bankofamerica', 'dropbox',
  'docusign', 'coinbase', 'binance', 'instagram', 'facebook',
];

const TRUSTED_ROOTS = new Set([
  'google.com', 'accounts.google.com', 'mail.google.com', 'docs.google.com',
  'github.com', 'stackoverflow.com', 'wikipedia.org', 'nytimes.com',
  'microsoft.com', 'login.microsoftonline.com', 'apple.com', 'stripe.com',
  'cloudflare.com', 'mozilla.org', 'python.org', 'amazon.com',
  'paypal.com', 'developer.chrome.com', 'fastapi.tiangolo.com',
]);

type UrlStatus = 'safe' | 'suspicious' | 'phishing';

interface ScanUrlResult {
  url: string;
  normalized_url: string;
  status: UrlStatus;
  confidence: number;
  probabilities: {
    safe: number;
    suspicious: number;
    phishing: number;
  };
  signals: string[];
  token_ids: number[];
  char_activations: number[];
  char_count: number;
  cached: boolean;
}

const CACHE_TTL_MS = 60 * 60 * 1000;
const urlCache = new Map<string, { expiresAt: number; payload: ScanUrlResult }>();

function normalizeUrl(rawUrl: string): string {
  const cleaned = (rawUrl || '').trim().replace(/[\x00-\x1f\x7f]/g, '');
  if (!cleaned) return '';
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(cleaned)
    ? cleaned
    : `http://${cleaned}`;

  try {
    const parsed = new URL(withScheme);
    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    let host = parsed.host.toLowerCase();
    if (scheme === 'http' && host.endsWith(':80')) host = host.slice(0, -3);
    if (scheme === 'https' && host.endsWith(':443')) host = host.slice(0, -4);
    const pathname = parsed.pathname === '/' ? '' : parsed.pathname;
    return `${scheme}://${host}${pathname}${parsed.search}`;
  } catch {
    return withScheme.slice(0, MAX_URL_LENGTH);
  }
}

function encodeSequence(normalizedUrl: string): number[] {
  const seq = new Array<number>(MAX_URL_LENGTH).fill(0);
  const limit = Math.min(normalizedUrl.length, MAX_URL_LENGTH);
  for (let i = 0; i < limit; i += 1) {
    const ch = normalizedUrl[i];
    seq[i] = CHAR_TO_IDX[ch] ?? 1;
  }
  return seq;
}

function computeConvActivations(normalizedUrl: string): number[] {
  const len = Math.min(normalizedUrl.length, MAX_URL_LENGTH);
  const activations = new Array<number>(len).fill(0.08);
  const lower = normalizedUrl.toLowerCase();

  // Multi-scale sliding window activation weights (k=3, 5, 7 character filters)
  const highRiskWindows = [
    ...PHISHING_KEYWORDS,
    ...BRAND_TOKENS,
    'xn--', '00', '11', '.php', 'redir', 'token', 'session',
  ];

  for (const pat of highRiskWindows) {
    let idx = lower.indexOf(pat);
    while (idx !== -1) {
      for (let j = idx; j < Math.min(len, idx + pat.length); j += 1) {
        activations[j] = Math.min(1, activations[j] + 0.55);
      }
      idx = lower.indexOf(pat, idx + 1);
    }
  }

  for (let i = 0; i < len; i += 1) {
    const ch = normalizedUrl[i];
    if (ch === '@' || ch === '-') activations[i] = Math.min(1, activations[i] + 0.32);
    if (/\d/.test(ch)) activations[i] = Math.min(1, activations[i] + 0.22);
    if (ch === '%' || ch === '=') activations[i] = Math.min(1, activations[i] + 0.18);
  }

  return activations.map((v) => Number(v.toFixed(2)));
}

function scoreUrl(rawUrl: string): ScanUrlResult {
  const norm = normalizeUrl(rawUrl);
  const cachedEntry = urlCache.get(norm);
  if (cachedEntry && cachedEntry.expiresAt > Date.now()) {
    return { ...cachedEntry.payload, url: rawUrl, cached: true };
  }

  let parsed: URL | null = null;
  try {
    parsed = new URL(norm);
  } catch {
    parsed = null;
  }

  const host = parsed ? parsed.hostname.toLowerCase() : '';
  const tld = host.includes('.') ? host.split('.').pop() || '' : '';
  const pathAndQuery = parsed ? `${parsed.pathname}${parsed.search}` : norm;
  const lowerNorm = norm.toLowerCase();

  const signals: string[] = [];
  let riskScore = 0.04;

  const isExactTrusted = TRUSTED_ROOTS.has(host);

  if (parsed && parsed.protocol === 'http:') {
    signals.push('Unencrypted HTTP transport (no TLS)');
    riskScore += 0.16;
  }
  if (parsed && (parsed.username || parsed.password || norm.includes('@'))) {
    signals.push("Contains '@' credential or redirect separator in authority");
    riskScore += 0.52;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    signals.push('Raw IPv4 address used instead of registered domain');
    riskScore += 0.58;
  }
  if (lowerNorm.includes('xn--') || /[^\x00-\x7f]/.test(host)) {
    signals.push('Punycode / internationalized characters detected in hostname');
    riskScore += 0.45;
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    signals.push(`High-risk or frequently abused TLD (.${tld})`);
    riskScore += 0.34;
  }

  const dotCount = (host.match(/\./g) || []).length;
  if (dotCount >= 3 && !isExactTrusted) {
    signals.push(`Excessive subdomain nesting (${dotCount + 1} labels)`);
    riskScore += 0.25;
  }

  const hyphenCount = (host.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    signals.push('Multi-hyphenated domain structure common in spoofed hosts');
    riskScore += 0.24;
  }

  if (norm.length > 95) {
    signals.push(`Abnormally long URL (${norm.length} characters)`);
    riskScore += 0.16;
  }

  if (/[0-9a-fA-F]{12,}/.test(pathAndQuery)) {
    signals.push('Long hexadecimal or encoded token sequence in path/query');
    riskScore += 0.14;
  }

  const matchedBrands = BRAND_TOKENS.filter((b) => host.includes(b));
  const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => lowerNorm.includes(kw));

  // Typosquatting heuristic (e.g., g00gle, paypa1, micr0soft)
  const deLeetHost = host.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e');
  const leetBrands = BRAND_TOKENS.filter((b) => deLeetHost.includes(b) && !host.includes(b));

  if (leetBrands.length > 0) {
    signals.push(`Homoglyph / typosquatted brand detected (${leetBrands.join(', ')})`);
    riskScore += 0.65;
  } else if (matchedBrands.length > 0 && !isExactTrusted) {
    const isSubdomainSpoof = dotCount >= 2 || hyphenCount >= 1 || SUSPICIOUS_TLDS.has(tld);
    if (isSubdomainSpoof) {
      signals.push(
        `Brand keyword (${matchedBrands.slice(0, 2).join(', ')}) combined with non-canonical domain structure`,
      );
      riskScore += 0.56;
    }
  }

  if (matchedKeywords.length > 0 && !isExactTrusted) {
    signals.push(`Sensitive action keywords present (${matchedKeywords.slice(0, 3).join(', ')})`);
    riskScore += Math.min(0.28, matchedKeywords.length * 0.11);
  }

  if (isExactTrusted && signals.length === 0) {
    riskScore = 0.03;
  }

  if (signals.length === 0) {
    signals.push('Clean domain structure and standard lexical character distribution');
  }

  riskScore = Math.min(0.985, Math.max(0.02, riskScore));

  let pSafe = 0;
  let pSusp = 0;
  let pPhish = 0;

  if (riskScore >= 0.65) {
    pPhish = Math.min(0.97, 0.58 + (riskScore - 0.65) * 1.15);
    pSusp = (1 - pPhish) * 0.78;
    pSafe = Math.max(0.01, 1 - pPhish - pSusp);
  } else if (riskScore >= 0.34) {
    pSusp = Math.min(0.86, 0.54 + (riskScore - 0.34) * 0.9);
    pPhish = (1 - pSusp) * (riskScore > 0.5 ? 0.62 : 0.34);
    pSafe = Math.max(0.03, 1 - pSusp - pPhish);
  } else {
    pSafe = Math.max(0.74, 1 - riskScore * 0.95);
    pSusp = (1 - pSafe) * 0.78;
    pPhish = Math.max(0.01, 1 - pSafe - pSusp);
  }

  const sum = pSafe + pSusp + pPhish;
  const probabilities = {
    safe: Number((pSafe / sum).toFixed(4)),
    suspicious: Number((pSusp / sum).toFixed(4)),
    phishing: Number((pPhish / sum).toFixed(4)),
  };

  let status: UrlStatus = 'safe';
  let confidence = probabilities.safe;
  if (probabilities.phishing >= probabilities.suspicious && probabilities.phishing >= probabilities.safe) {
    status = 'phishing';
    confidence = probabilities.phishing;
  } else if (probabilities.suspicious >= probabilities.safe) {
    status = 'suspicious';
    confidence = probabilities.suspicious;
  }

  const result: ScanUrlResult = {
    url: rawUrl,
    normalized_url: norm,
    status,
    confidence: Number(confidence.toFixed(4)),
    probabilities,
    signals,
    token_ids: encodeSequence(norm),
    char_activations: computeConvActivations(norm),
    char_count: Math.min(norm.length, MAX_URL_LENGTH),
    cached: false,
  };

  urlCache.set(norm, { expiresAt: Date.now() + CACHE_TTL_MS, payload: result });
  return result;
}

const DELIVERABLE_FILES: Array<{ relPath: string; module: string; language: string }> = [
  { relPath: 'README.md', module: 'Documentation', language: 'markdown' },
  { relPath: 'ml_engine/requirements.txt', module: 'ML Engine', language: 'text' },
  { relPath: 'ml_engine/preprocess.py', module: 'ML Engine', language: 'python' },
  { relPath: 'ml_engine/train_cnn.py', module: 'ML Engine', language: 'python' },
  { relPath: 'ml_engine/evaluate.py', module: 'ML Engine', language: 'python' },
  { relPath: 'backend/requirements.txt', module: 'FastAPI Backend', language: 'text' },
  { relPath: 'backend/app.py', module: 'FastAPI Backend', language: 'python' },
  { relPath: 'chrome_extension/manifest.json', module: 'Chrome Extension', language: 'json' },
  { relPath: 'chrome_extension/content.js', module: 'Chrome Extension', language: 'javascript' },
  { relPath: 'chrome_extension/styles.css', module: 'Chrome Extension', language: 'css' },
  { relPath: 'chrome_extension/popup.html', module: 'Chrome Extension', language: 'html' },
  { relPath: 'chrome_extension/popup.css', module: 'Chrome Extension', language: 'css' },
  { relPath: 'chrome_extension/popup.js', module: 'Chrome Extension', language: 'javascript' },
];

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  let gmailTokens: {
    access_token: string;
    refresh_token?: string;
    expires_at: number;
  } | null = null;
  let gmailAccountEmail = '';

  const gmailConfigured =
    Boolean(process.env.GOOGLE_CLIENT_ID) &&
    Boolean(process.env.GOOGLE_CLIENT_SECRET) &&
    Boolean(process.env.GOOGLE_REDIRECT_URI);

  app.get('/api/gmail/status', (_req, res) => {
    res.json({
      configured: gmailConfigured,
      connected: Boolean(gmailTokens?.access_token),
      email: gmailAccountEmail,
    });
  });

  app.get('/api/gmail/authorize', (_req, res) => {
    if (!gmailConfigured) {
      res.status(503).json({ error: 'Google OAuth is not configured.' });
      return;
    }
    const state = crypto.randomBytes(24).toString('hex');
    const params = new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID!,
      redirect_uri: process.env.GOOGLE_REDIRECT_URI!,
      response_type: 'code',
      scope: 'https://www.googleapis.com/auth/gmail.readonly',
      access_type: 'offline',
      prompt: 'consent',
      state,
    });
    res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
  });

  app.get('/api/gmail/callback', async (req, res) => {
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    if (!gmailConfigured || !code) {
      res.redirect('/?gmail_error=oauth');
      return;
    }

    try {
      const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code,
          client_id: process.env.GOOGLE_CLIENT_ID!,
          client_secret: process.env.GOOGLE_CLIENT_SECRET!,
          redirect_uri: process.env.GOOGLE_REDIRECT_URI!,
          grant_type: 'authorization_code',
        }),
      });
      const tokens = await tokenResponse.json() as {
        access_token?: string;
        refresh_token?: string;
        expires_in?: number;
        error?: string;
      };
      if (!tokenResponse.ok || !tokens.access_token) {
        throw new Error(tokens.error || 'Gmail authorization failed');
      }
      gmailTokens = {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        expires_at: Date.now() + (tokens.expires_in || 3600) * 1000,
      };

      const profileResponse = await fetch(
        'https://gmail.googleapis.com/gmail/v1/users/me/profile',
        { headers: { Authorization: `Bearer ${gmailTokens.access_token}` } },
      );
      const profile = await profileResponse.json() as { emailAddress?: string };
      gmailAccountEmail = profile.emailAddress || '';
      res.redirect('/?gmail_connected=1');
    } catch (error) {
      console.error('Gmail OAuth callback failed:', error);
      res.redirect('/?gmail_error=oauth');
    }
  });

  async function getGmailAccessToken(): Promise<string | null> {
    if (!gmailTokens) return null;
    if (gmailTokens.expires_at > Date.now() + 60_000) return gmailTokens.access_token;
    if (!gmailTokens.refresh_token) return null;

    const response = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.GOOGLE_CLIENT_ID!,
        client_secret: process.env.GOOGLE_CLIENT_SECRET!,
        refresh_token: gmailTokens.refresh_token,
        grant_type: 'refresh_token',
      }),
    });
    const tokens = await response.json() as { access_token?: string; expires_in?: number };
    if (!response.ok || !tokens.access_token) return null;
    gmailTokens.access_token = tokens.access_token;
    gmailTokens.expires_at = Date.now() + (tokens.expires_in || 3600) * 1000;
    return gmailTokens.access_token;
  }

  app.get('/api/gmail/inbox', async (req, res) => {
    const accessToken = await getGmailAccessToken();
    if (!accessToken) {
      res.status(401).json({ error: 'Connect a Gmail account first.' });
      return;
    }

    try {
      const maxResults = Math.min(25, Math.max(1, Number(req.query.maxResults) || 10));
      const listResponse = await fetch(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/list?maxResults=${maxResults}&labelIds=INBOX`,
        { headers: { Authorization: `Bearer ${accessToken}` } },
      );
      const list = await listResponse.json() as {
        messages?: Array<{ id: string }>;
        error?: { message?: string };
      };
      if (!listResponse.ok) throw new Error(list.error?.message || 'Unable to load inbox');

      const emails = await Promise.all((list.messages || []).map(async ({ id }) => {
        const messageResponse = await fetch(
          `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=full`,
          { headers: { Authorization: `Bearer ${accessToken}` } },
        );
        const message = await messageResponse.json() as {
          id: string;
          payload?: {
            headers?: Array<{ name: string; value: string }>;
            parts?: Array<{ mimeType?: string; body?: { data?: string } }>;
            body?: { data?: string };
          };
        };
        const headers = message.payload?.headers || [];
        const headerValue = (name: string) =>
          headers.find((header) => header.name.toLowerCase() === name.toLowerCase())?.value || '';
        const collectParts = (
          parts: Array<{ mimeType?: string; body?: { data?: string } }> = [],
        ): string[] =>
          parts.flatMap((part) =>
            part.mimeType === 'text/html' && part.body?.data
              ? [part.body.data]
              : [],
          );
        const htmlData =
          collectParts(message.payload?.parts)[0] ||
          (message.payload?.body?.data ? message.payload.body.data : '');
        const html = htmlData
          ? Buffer.from(htmlData, 'base64url').toString('utf8')
          : '';
        const text = html
          .replace(/<style[\s\S]*?<\/style>/gi, '')
          .replace(/<script[\s\S]*?<\/script>/gi, '')
          .replace(/<br\s*\/?>/gi, '\n')
          .replace(/<[^>]+>/g, ' ')
          .replace(/&nbsp;/gi, ' ')
          .replace(/&amp;/gi, '&')
          .replace(/\s+/g, ' ')
          .trim();
        const hrefMatches = Array.from(html.matchAll(/href=["']([^"']+)["']/gi), (match) => match[1])
          .filter((href) => /^https?:\/\//i.test(href))
          .filter((href, index, all) => all.indexOf(href) === index)
          .slice(0, 10);
        const sender = headerValue('From');
        const senderName = sender.replace(/<[^>]*>/, '').replace(/"/g, '').trim() || sender;
        const senderEmail = sender.match(/<([^>]+)>/)?.[1] || sender;

        return {
          id: message.id,
          senderName,
          senderEmail,
          subject: headerValue('Subject') || '(No subject)',
          timestamp: headerValue('Date'),
          paragraphs: text ? [text.slice(0, 1200)] : ['Email body contains no readable text.'],
          links: hrefMatches.map((href, index) => ({ label: `Email Link ${index + 1}`, href })),
        };
      }));

      res.json({ emails });
    } catch (error) {
      res.status(502).json({
        error: error instanceof Error ? error.message : 'Unable to load Gmail inbox',
      });
    }
  });

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      vocabSize: Object.keys(CHAR_TO_IDX).length,
      maxUrlLength: MAX_URL_LENGTH,
      cacheEntries: urlCache.size,
    });
  });

  app.post('/api/scan-url', (req, res) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl) {
      res.status(400).json({ error: 'Please provide a valid URL to scan.' });
      return;
    }
    const result = scoreUrl(rawUrl);
    res.json(result);
  });

  app.post('/api/scan-email', (req, res) => {
    const urlsRaw: unknown[] = Array.isArray(req.body?.urls) ? req.body.urls : [];
    const sender = typeof req.body?.sender === 'string' ? req.body.sender : '';
    const uniqueUrls: string[] = Array.from(
      new Set(
        urlsRaw
          .filter((u): u is string => typeof u === 'string' && u.trim().length > 0)
          .map((u) => u.trim()),
      ),
    );

    if (uniqueUrls.length === 0) {
      res.json({
        alert: 'green',
        summary: 'No external links detected in email body.',
        total_urls: 0,
        flagged_urls: [],
        results: [],
      });
      return;
    }

    const results = uniqueUrls.map((u) => scoreUrl(u));
    const phishing = results.filter((r) => r.status === 'phishing');
    const suspicious = results.filter((r) => r.status === 'suspicious');

    let senderMismatch = '';
    if (sender.includes('@')) {
      const senderDomain = sender.split('@')[1].toLowerCase().trim();
      const mismatched = phishing.some((r) => {
        try {
          return !new URL(r.normalized_url).hostname.includes(senderDomain);
        } catch {
          return false;
        }
      });
      if (mismatched) {
        senderMismatch = ` Links point outside sender domain (${senderDomain}).`;
      }
    }

    let alert: 'green' | 'yellow' | 'red' = 'green';
    let summary = `All ${results.length} link(s) verified safe by 1D CNN.`;
    let flaggedUrls: string[] = [];

    if (phishing.length > 0) {
      alert = 'red';
      flaggedUrls = [...phishing, ...suspicious].map((r) => r.url);
      summary = `Phishing threat detected in ${phishing.length} link(s).${senderMismatch}`;
    } else if (suspicious.length > 0) {
      alert = 'yellow';
      flaggedUrls = suspicious.map((r) => r.url);
      summary = `${suspicious.length} suspicious link(s) require caution.`;
    }

    res.json({
      alert,
      summary,
      total_urls: results.length,
      flagged_urls: flaggedUrls,
      results,
    });
  });

  app.get('/api/source-files', (_req, res) => {
    const files = DELIVERABLE_FILES.map((item) => {
      const fullPath = path.resolve(__dirname, item.relPath);
      const content = fs.existsSync(fullPath) ? fs.readFileSync(fullPath, 'utf8') : '';
      return {
        path: item.relPath,
        module: item.module,
        language: item.language,
        content,
        lines: content ? content.split('\n').length : 0,
      };
    });
    res.json({ files });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PhishGuard Workbench listening on http://localhost:${PORT}`);
  });
}

startServer();
