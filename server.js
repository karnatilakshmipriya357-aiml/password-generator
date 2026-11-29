/**
 * server.js
 * Express server for the Password Generator full-stack application.
 * Serves the static frontend files from /public and provides utility API routes.
 */

import express from 'express';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

// Resolve __dirname in ES Module scope
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Initialize Express application
const app = express();
const PORT = process.env.PORT || 3000;

// Middleware to parse incoming JSON payloads
app.use(express.json());

// Basic security headers for serving the web application
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Serve static files (HTML, CSS, Vanilla JS) from the public directory
app.use(express.static(path.join(__dirname, 'public')));

/**
 * GET /api/health
 * Simple health-check endpoint to verify the Express server is running.
 */
app.get('/api/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

/**
 * POST /api/generate
 * Optional server-side cryptographically secure password generation endpoint
 * using Node's native crypto.randomInt() CSPRNG.
 */
app.post('/api/generate', (req, res) => {
  const {
    length = 16,
    uppercase = true,
    lowercase = true,
    numbers = true,
    symbols = true,
    excludeLookAlikes = false,
  } = req.body || {};

  // Validate password length bounds (4 to 64)
  const parsedLength = Math.min(64, Math.max(4, Number(length) || 16));

  const LOOK_ALIKES = new Set(['i', 'l', '1', 'L', 'o', '0', 'O']);
  const CHAR_SETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{}|;:,.<>?',
  };

  // Build active character pools, removing look-alikes if requested
  const activeSets = [];
  const options = { uppercase, lowercase, numbers, symbols };

  for (const [key, enabled] of Object.entries(options)) {
    if (enabled) {
      let chars = CHAR_SETS[key];
      if (excludeLookAlikes) {
        chars = [...chars].filter((ch) => !LOOK_ALIKES.has(ch)).join('');
      }
      if (chars.length > 0) {
        activeSets.push(chars);
      }
    }
  }

  if (activeSets.length === 0) {
    return res.status(400).json({
      error: 'At least one character type must be selected.',
    });
  }

  // Guarantee at least 1 character from each selected character type
  const passwordChars = [];
  for (const set of activeSets) {
    const idx = crypto.randomInt(0, set.length);
    passwordChars.push(set[idx]);
  }

  // Fill remaining length from the combined pool
  const combinedPool = activeSets.join('');
  while (passwordChars.length < parsedLength) {
    const idx = crypto.randomInt(0, combinedPool.length);
    passwordChars.push(combinedPool[idx]);
  }

  // Fisher-Yates shuffle using crypto.randomInt() so guaranteed chars are randomized
  for (let i = passwordChars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [passwordChars[i], passwordChars[j]] = [passwordChars[j], passwordChars[i]];
  }

  const password = passwordChars.join('');
  const poolSize = combinedPool.length;
  const entropy = parsedLength * Math.log2(poolSize);

  return res.status(200).json({
    password,
    length: parsedLength,
    poolSize,
    entropy: Number(entropy.toFixed(2)),
  });
});

// Fallback route: serve public/index.html for any unmatched GET request
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start listening on port 3000 (bound to 0.0.0.0 for container/local access)
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Password Generator server running at http://localhost:${PORT}`);
});
