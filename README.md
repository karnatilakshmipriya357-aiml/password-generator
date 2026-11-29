# VaultKey — Secure Password Generator

A full-stack cryptographically secure Password Generator web application built with **HTML, CSS, Vanilla JavaScript, Node.js, and Express**.

## Features

- **Cryptographically Secure Randomness**: Uses the browser's `window.crypto.getRandomValues()` with unbiased rejection sampling and Fisher-Yates shuffling (never `Math.random()`).
- **Guaranteed Character Inclusion**: Guarantees at least one character from every selected character set (`Uppercase`, `Lowercase`, `Numbers`, `Symbols`).
- **Look-Alike Character Exclusion**: Optional toggle to exclude ambiguous characters (`i`, `l`, `1`, `L`, `o`, `0`, `O`).
- **Interactive Controls & Auto-Regeneration**: Length slider from `4` to `64` (default `16`) and instant password regeneration whenever the slider or checkboxes change.
- **Strength Meter & Crack-Time Estimator**:
  - Calculates exact Shannon/pool entropy using `Entropy = Length × log2(Pool Size)`.
  - Estimates brute-force crack time assuming **10 billion guesses/second** (`10^10/s`).
- **Quick Actions**: Large password display box with **Copy to Clipboard** feedback and **Show/Hide (Eye)** toggle.
- **Password History**: Stores and displays the last **5 generated passwords** with one-click copy and clear controls.
- **Modern Dark Blue UI & Light Mode Toggle**: Responsive layout designed for both desktop and mobile viewports with persistent theme preference.

## Project Structure

```text
├── public/
│   ├── index.html     # Semantic HTML5 layout
│   ├── style.css      # Modern dark blue & light mode theme styles
│   └── script.js      # CSPRNG generator, entropy math, history, and UI logic
├── server.js          # Express server serving static assets on port 3000
├── package.json       # Project metadata and npm start script
└── README.md          # Project documentation
```

## Getting Started

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Start the Express server**:
   ```bash
   npm start
   ```

3. **Open in browser**:
   Visit [http://localhost:3000](http://localhost:3000)

## Security Note

All primary password generation runs locally in your browser using `window.crypto.getRandomValues()`, ensuring generated secrets never need to leave your device. An optional `/api/generate` endpoint using Node.js `crypto.randomInt()` is also included on the Express server.
