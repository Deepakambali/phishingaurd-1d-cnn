export type UrlStatus = 'safe' | 'suspicious' | 'phishing';
export type GmailAlertLevel = 'green' | 'yellow' | 'red';

export interface ScanUrlResult {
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

export interface ScanEmailResult {
  alert: GmailAlertLevel;
  summary: string;
  total_urls: number;
  flagged_urls: string[];
  results: ScanUrlResult[];
}

export interface SourceFileEntry {
  path: string;
  module: string;
  language: string;
  content: string;
  lines: number;
}
