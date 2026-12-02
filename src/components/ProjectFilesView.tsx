import React, { useEffect, useMemo, useState } from 'react';
import { Copy, Check, FileCode2 } from 'lucide-react';
import type { SourceFileEntry } from '../types';

export const ProjectFilesView: React.FC = () => {
  const [files, setFiles] = useState<SourceFileEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedPath, setSelectedPath] = useState<string>('ml_engine/train_cnn.py');
  const [moduleFilter, setModuleFilter] = useState<string>('All');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const res = await fetch('/api/source-files');
        if (!res.ok) throw new Error('Failed to load source files');
        const data = await res.json();
        if (!cancelled && Array.isArray(data.files)) {
          setFiles(data.files);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  const modules = useMemo(
    () => ['All', 'ML Engine', 'FastAPI Backend', 'Chrome Extension', 'Documentation'],
    [],
  );

  const visibleFiles = useMemo(() => {
    if (moduleFilter === 'All') return files;
    return files.filter((f) => f.module === moduleFilter);
  }, [files, moduleFilter]);

  const activeFile =
    files.find((f) => f.path === selectedPath) || visibleFiles[0] || files[0] || null;

  const handleCopy = () => {
    if (!activeFile) return;
    navigator.clipboard.writeText(activeFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div className="space-y-8">
      {/* Step-by-Step Setup Guide */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">
              Complete Codebase &amp; Local Setup
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Every file across the ML Engine, FastAPI Backend, and Chrome Extension (Manifest V3)
              is included below for local setup.
            </p>
          </div>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-4 md:grid-cols-3">
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <div className="text-xs font-semibold text-slate-500">01. Train 1D CNN Model</div>
            <pre className="mt-2 overflow-x-auto font-mono text-xs leading-relaxed text-slate-800">
{`cd ml_engine
pip install -r requirements.txt
python train_cnn.py \\
  --generate-sample-data \\
  --epochs 10`}
            </pre>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <div className="text-xs font-semibold text-slate-500">02. Start FastAPI Backend</div>
            <pre className="mt-2 overflow-x-auto font-mono text-xs leading-relaxed text-slate-800">
{`cd backend
pip install -r requirements.txt
uvicorn app:app \\
  --host 0.0.0.0 \\
  --port 8000`}
            </pre>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <div className="text-xs font-semibold text-slate-500">03. Load Chrome Extension</div>
            <ol className="mt-2 list-decimal space-y-1 pl-4 text-xs text-slate-700">
              <li>Open <code className="font-mono">chrome://extensions</code></li>
              <li>Enable <strong>Developer mode</strong></li>
              <li>Click <strong>Load unpacked</strong> &amp; select <code className="font-mono">chrome_extension/</code></li>
              <li>Open Gmail to see the Alert Light</li>
            </ol>
          </div>
        </div>
      </section>

      {/* File Tree + Code Viewer */}
      <div className="grid grid-cols-1 overflow-hidden rounded-xl border border-slate-200 bg-white lg:grid-cols-12">
        <aside className="border-b border-slate-200 bg-slate-50/60 p-4 lg:col-span-4 lg:border-b-0 lg:border-r">
          <div className="mb-3 flex flex-wrap gap-1">
            {modules.map((mod) => (
              <button
                key={mod}
                type="button"
                onClick={() => setModuleFilter(mod)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  moduleFilter === mod
                    ? 'bg-slate-900 text-white'
                    : 'bg-white text-slate-600 hover:bg-slate-100'
                }`}
              >
                {mod}
              </button>
            ))}
          </div>

          {loading ? (
            <div className="py-8 text-center text-xs text-slate-500">Loading files...</div>
          ) : (
            <ul className="space-y-1">
              {visibleFiles.map((file) => {
                const isSelected = activeFile?.path === file.path;
                return (
                  <li key={file.path}>
                    <button
                      type="button"
                      onClick={() => setSelectedPath(file.path)}
                      className={`flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-xs transition-colors ${
                        isSelected
                          ? 'bg-white font-semibold text-slate-900 shadow-sm ring-1 ring-slate-200'
                          : 'text-slate-700 hover:bg-slate-100'
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                        <span className="truncate font-mono">{file.path}</span>
                      </span>
                      <span className="shrink-0 font-mono text-[11px] text-slate-400 tabular-nums">
                        {file.lines}L
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </aside>

        <section className="flex flex-col lg:col-span-8">
          {activeFile ? (
            <>
              <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3">
                <div className="min-w-0">
                  <div className="truncate font-mono text-sm font-semibold text-slate-900">
                    {activeFile.path}
                  </div>
                  <div className="text-xs text-slate-500 tabular-nums">
                    {activeFile.module} · {activeFile.lines} lines
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  {copied ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-600" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy File
                    </>
                  )}
                </button>
              </div>
              <pre className="max-h-[620px] overflow-auto bg-slate-950 p-5 font-mono text-xs leading-relaxed text-slate-100">
                <code>{activeFile.content}</code>
              </pre>
            </>
          ) : (
            <div className="p-8 text-center text-sm text-slate-500">
              Select a file on the left to inspect its implementation.
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
