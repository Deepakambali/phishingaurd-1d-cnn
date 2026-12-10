# PhishGuard - 1D-CNN Phishing Detection System

A real-time phishing detection project that analyzes URLs and email content using a character-level 1D-CNN model. The project includes a React web interface, an Express/TypeScript server, a FastAPI ML backend, and a Manifest V3 Chrome extension for Gmail protection.

## Features

- URL phishing detection using a character-level 1D-CNN
- Gmail email and link scanning
- Real-time Gmail link highlighting
- Chrome extension popup with manual URL scanning
- Scan history stored using `chrome.storage`
- FastAPI API with `/scan-url`, `/scan-email`, and `/health` endpoints
- React and TypeScript web dashboard
- Optional Redis caching
- Model training and evaluation scripts

## Technology Stack

- **Frontend:** React 19, TypeScript, Vite
- **Web Server:** Node.js, Express, TSX
- **ML/API Backend:** Python, FastAPI
- **Machine Learning:** TensorFlow/Keras, NumPy, Pandas
- **Browser Extension:** Chrome Manifest V3, JavaScript
- **Caching:** In-memory LRU cache or Redis

## Project Structure

```text
phishingaurd-1d-cnn/
├── backend/
│   ├── app.py              # FastAPI application and scan endpoints
│   ├── main.py
│   ├── url_scanner.py
│   └── requirements.txt
├── chrome_extension/
│   ├── manifest.json       # Chrome Manifest V3 configuration
│   ├── content.js          # Gmail link extraction and page indicators
│   ├── popup.html
│   ├── popup.js
│   ├── popup.css
│   └── styles.css
├── ml_engine/
│   ├── train_cnn.py        # 1D-CNN model training
│   ├── evaluate.py         # Model evaluation
│   ├── preprocess.py       # URL preprocessing and character vocabulary
│   ├── artifacts/          # Saved model and vocabulary
│   └── requirements.txt
├── src/
│   ├── App.tsx
│   ├── components/
│   ├── main.tsx
│   ├── index.css
│   └── types.ts
├── server.ts               # Express and application server
├── package.json
├── vite.config.ts
├── start_phishguard.bat
└── README.md# PhishGuard 1D-CNN URL Scanner & Gmail Protection

A three-module phishing detection system powered by a character-level 1D Convolutional Neural Network (CNN), a FastAPI inference server with caching, and a Manifest V3 Chrome Extension for Gmail.

## Project Structure
phishguard/
├── ml_engine/
│   ├── requirements.txt
│   ├── preprocess.py        # URL normalization, char vocab (max len 200), lexical signals
│   ├── train_cnn.py         # Multi-scale Conv1D (k=3,5,7) + MaxPool + GlobalMaxPool + Dense
│   └── evaluate.py          # Kaggle Phishing URLs / PhishTank evaluation script
├── backend/
│   ├── requirements.txt
│   └── app.py               # FastAPI server (/scan-url, /scan-email, /health) + CORS + LRU/Redis cache
└── chrome_extension/
    ├── manifest.json        # Manifest V3 configuration for mail.google.com
    ├── content.js           # MutationObserver Gmail link extractor & Alert Light injector
    ├── styles.css           # Pulsing Alert Light animations, tooltip, and inline link highlights
    ├── popup.html           # Manual URL Scanner UI
    ├── popup.css
    └── popup.js             # Real-time popup scanner & chrome.storage history

## Step-by-Step Setup

### 1. Train the 1D CNN Model
```bash
cd ml_engine
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Option A: Train immediately with the built-in balanced synthetic URL generator
python train_cnn.py --generate-sample-data --epochs 10

# Option B: Train on a public Kaggle / PhishTank CSV dataset
python train_cnn.py --dataset path/to/phishing_urls.csv --url-col URL --label-col Label --epochs 12

# Evaluate the saved model (ml_engine/artifacts/phishguard_cnn.h5)
python evaluate.py --model artifacts/phishguard_cnn.h5 --vocab artifacts/char_vocab.json
```

### 2. Start the FastAPI Backend
```bash
cd ../backend
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000 --reload
```
Optional Redis caching: set `REDIS_URL=redis://localhost:6379/0` before starting `uvicorn`.

### 3. Load the Chrome Extension (Developer Mode)
1. Open Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `chrome_extension/` directory.
4. Open [Gmail](https://mail.google.com) and click any email thread to see the injected **Alert Light** (`Green`, `Yellow`, or pulsing `Red`) and inline dangerous link highlighting.
5. Click the **PhishGuard** extension icon in your toolbar to scan any URL manually.
