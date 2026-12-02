import React, { useState } from 'react';
import { Layers, Terminal } from 'lucide-react';

interface LayerSpec {
  id: string;
  name: string;
  kerasOp: string;
  outputShape: string;
  params: string;
  purpose: string;
}

const CNN_LAYERS: LayerSpec[] = [
  {
    id: 'input',
    name: 'Input Sequence',
    kerasOp: 'layers.Input(shape=(200,), dtype="int32")',
    outputShape: '(None, 200)',
    params: '0',
    purpose:
      'Receives normalized URLs encoded into fixed-length character token indices (PAD=0, UNK=1, printable URL characters 2..91).',
  },
  {
    id: 'embedding',
    name: 'Character Embedding',
    kerasOp: 'layers.Embedding(input_dim=92, output_dim=64, input_length=200)',
    outputShape: '(None, 200, 64)',
    params: '5,888',
    purpose:
      'Learns dense 64-dimensional vector representations for each character so digits, hyphens, delimiters, and homoglyphs cluster meaningfully.',
  },
  {
    id: 'spatial_drop',
    name: 'Spatial Dropout 1D',
    kerasOp: 'layers.SpatialDropout1D(0.15)',
    outputShape: '(None, 200, 64)',
    params: '0',
    purpose:
      'Drops entire embedding channels across the sequence to prevent overfitting to single memorized domains.',
  },
  {
    id: 'conv_branches',
    name: 'Parallel Multi-Scale Conv1D (k=3, 5, 7)',
    kerasOp: '3x Conv1D(96, k, padding="same", activation="relu") -> MaxPooling1D(2) -> Conv1D(64, k)',
    outputShape: '3x (None, 100, 64)',
    params: '149,568',
    purpose:
      'Captures character trigrams (k=3: TLDs & typosquats), 5-grams (k=5: login/oauth tokens), and 7-grams (k=7: brand spoofing & redirect structures).',
  },
  {
    id: 'global_pool',
    name: 'GlobalMaxPooling1D + Concatenate',
    kerasOp: 'GlobalMaxPooling1D() across each branch -> Concatenate()',
    outputShape: '(None, 192)',
    params: '0',
    purpose:
      'Extracts the strongest positional activation for each of the 192 learned convolutional filters regardless of where the malicious pattern appears in the URL.',
  },
  {
    id: 'dense_head',
    name: 'Classification Head',
    kerasOp: 'Dropout(0.35) -> Dense(96, relu) -> Dropout(0.25) -> Dense(3, softmax)',
    outputShape: '(None, 3)',
    params: '18,819',
    purpose:
      'Combines multi-scale filter activations and outputs calibrated Softmax probabilities for Safe (0), Suspicious (1), and Phishing (2).',
  },
];

export const CnnArchitectureView: React.FC = () => {
  const [selectedLayer, setSelectedLayer] = useState<LayerSpec>(CNN_LAYERS[3]);

  return (
    <div className="space-y-8">
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">
              1D Convolutional Neural Network Architecture
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Defined in <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">ml_engine/train_cnn.py</code> and{' '}
              <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">ml_engine/preprocess.py</code>. Designed for sub-millisecond
              character-level inference without relying on external WHOIS lookups.
            </p>
          </div>
          <div className="text-xs text-slate-500 tabular-nums">
            <span>Total Parameters: 174,275</span>
            <span aria-hidden="true" className="mx-2">·</span>
            <span>Artifact: phishguard_cnn.h5</span>
          </div>
        </div>
      </section>

      {/* Interactive Layer Pipeline */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <section className="rounded-xl border border-slate-200 bg-white p-6 lg:col-span-7">
          <div className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Layers className="h-4 w-4 text-slate-600" />
            <span>Model Layer Topology (click a stage to inspect)</span>
          </div>

          <div className="space-y-2.5">
            {CNN_LAYERS.map((layer, index) => {
              const active = layer.id === selectedLayer.id;
              return (
                <button
                  key={layer.id}
                  type="button"
                  onClick={() => setSelectedLayer(layer)}
                  className={`flex w-full items-center justify-between gap-4 rounded-lg border px-4 py-3 text-left transition-colors ${
                    active
                      ? 'border-slate-900 bg-slate-900 text-white'
                      : 'border-slate-200 bg-slate-50/70 text-slate-900 hover:bg-slate-100'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-sm font-semibold">
                      {String(index + 1).padStart(2, '0')}. {layer.name}
                    </div>
                    <div
                      className={`mt-0.5 truncate font-mono text-xs ${
                        active ? 'text-slate-300' : 'text-slate-500'
                      }`}
                    >
                      {layer.kerasOp}
                    </div>
                  </div>
                  <div className="shrink-0 text-right font-mono text-xs tabular-nums">
                    <div>{layer.outputShape}</div>
                    <div className={active ? 'text-slate-300' : 'text-slate-500'}>
                      {layer.params} params
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        <aside className="space-y-6 lg:col-span-5">
          <div className="rounded-xl border border-slate-200 bg-white p-6">
            <div className="text-xs font-medium text-slate-500">Selected Stage</div>
            <h2 className="mt-1 text-lg font-bold text-slate-900">{selectedLayer.name}</h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-600">{selectedLayer.purpose}</p>

            <dl className="mt-5 grid grid-cols-2 gap-4 border-t border-slate-100 pt-4 text-xs">
              <div>
                <dt className="text-slate-500">Output Tensor</dt>
                <dd className="mt-1 font-mono font-semibold text-slate-900 tabular-nums">
                  {selectedLayer.outputShape}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Trainable Params</dt>
                <dd className="mt-1 font-mono font-semibold text-slate-900 tabular-nums">
                  {selectedLayer.params}
                </dd>
              </div>
            </dl>

            <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-800">
              {selectedLayer.kerasOp}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-6">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Terminal className="h-4 w-4 text-slate-600" />
              <span>Benchmarking on Public Datasets</span>
            </div>
            <p className="mt-2 text-sm text-slate-600">
              Train and evaluate with Kaggle Phishing Site URLs or PhishTank verified CSV feeds
              using <code className="rounded bg-slate-100 px-1 py-0.5 text-xs">evaluate.py</code>:
            </p>
            <pre className="mt-3 overflow-x-auto rounded-lg bg-slate-900 p-3.5 font-mono text-xs leading-relaxed text-slate-100">
{`# 1. Train on Kaggle CSV (URL, Label)
python train_cnn.py \\
  --dataset kaggle_phishing_urls.csv \\
  --url-col URL --label-col Label \\
  --epochs 12

# 2. Evaluate against PhishTank feed
python evaluate.py \\
  --model artifacts/phishguard_cnn.h5 \\
  --vocab artifacts/char_vocab.json \\
  --dataset phishtank_online.csv \\
  --dataset-type phishtank`}
            </pre>
          </div>
        </aside>
      </div>
    </div>
  );
};
