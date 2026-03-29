const express = require('express');
const cors = require('cors');
const QRCode = require('qrcode');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use(express.static('public'));

// Rate limiting (in-memory, simple)
const rateLimit = new Map();
const RATE_LIMIT_FREE = 100; // per day
const RATE_WINDOW = 24 * 60 * 60 * 1000;

function checkRate(ip) {
  const now = Date.now();
  const entry = rateLimit.get(ip);
  if (!entry || now - entry.start > RATE_WINDOW) {
    rateLimit.set(ip, { start: now, count: 1 });
    return true;
  }
  if (entry.count >= RATE_LIMIT_FREE) return false;
  entry.count++;
  return true;
}

function rateMiddleware(req, res, next) {
  const ip = req.headers['x-forwarded-for'] || req.ip;
  if (!checkRate(ip)) {
    return res.status(429).json({
      error: 'Rate limit exceeded',
      message: `Free tier: ${RATE_LIMIT_FREE} requests/day. Upgrade for unlimited access.`,
      upgrade: 'https://lucasmdevdev.github.io/devapi'
    });
  }
  next();
}

app.use('/api', rateMiddleware);

// === API ENDPOINTS ===

// QR Code Generation
app.get('/api/qr', async (req, res) => {
  const { text, size = 300, format = 'png' } = req.query;
  if (!text) return res.status(400).json({ error: 'Missing "text" parameter' });

  try {
    if (format === 'svg') {
      const svg = await QRCode.toString(text, { type: 'svg', width: parseInt(size) });
      res.type('image/svg+xml').send(svg);
    } else {
      const buffer = await QRCode.toBuffer(text, { width: parseInt(size), margin: 2 });
      res.type('image/png').send(buffer);
    }
  } catch (e) {
    res.status(500).json({ error: 'QR generation failed' });
  }
});

// UUID Generation
app.get('/api/uuid', (req, res) => {
  const { count = 1 } = req.query;
  const n = Math.min(parseInt(count) || 1, 100);
  const uuids = Array.from({ length: n }, () => uuidv4());
  res.json({ uuids, count: n });
});

// Hash Generation
app.get('/api/hash', (req, res) => {
  const { text, algorithm = 'sha256' } = req.query;
  if (!text) return res.status(400).json({ error: 'Missing "text" parameter' });

  const algos = ['md5', 'sha1', 'sha256', 'sha512'];
  if (!algos.includes(algorithm)) {
    return res.status(400).json({ error: `Supported: ${algos.join(', ')}` });
  }

  const hash = crypto.createHash(algorithm).update(text).digest('hex');
  res.json({ hash, algorithm, input: text });
});

// JSON Formatter / Validator
app.post('/api/json/validate', (req, res) => {
  const { json } = req.body;
  if (!json) return res.status(400).json({ error: 'Missing "json" field in body' });

  try {
    const parsed = JSON.parse(typeof json === 'string' ? json : JSON.stringify(json));
    res.json({ valid: true, formatted: JSON.stringify(parsed, null, 2), keys: Object.keys(parsed).length });
  } catch (e) {
    res.json({ valid: false, error: e.message });
  }
});

// Password Generator
app.get('/api/password', (req, res) => {
  const { length = 16, numbers = true, symbols = true, uppercase = true } = req.query;
  const len = Math.min(Math.max(parseInt(length) || 16, 4), 128);

  let chars = 'abcdefghijklmnopqrstuvwxyz';
  if (uppercase !== 'false') chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (numbers !== 'false') chars += '0123456789';
  if (symbols !== 'false') chars += '!@#$%^&*()_+-=[]{}|;:,.<>?';

  const bytes = crypto.randomBytes(len);
  let password = '';
  for (let i = 0; i < len; i++) {
    password += chars[bytes[i] % chars.length];
  }
  res.json({ password, length: len });
});

// Placeholder Image (SVG-based, no sharp needed)
app.get('/api/placeholder/:dimensions', (req, res) => {
  const match = req.params.dimensions.match(/^(\d+)x(\d+)$/);
  if (!match) return res.status(400).json({ error: 'Format: /api/placeholder/300x200' });

  const w = Math.min(parseInt(match[1]), 2000);
  const h = Math.min(parseInt(match[2]), 2000);
  const { bg = '374151', fg = '9CA3AF', text } = req.query;
  const label = text || `${w}×${h}`;

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}">
    <rect width="100%" height="100%" fill="#${bg}"/>
    <text x="50%" y="50%" dominant-baseline="middle" text-anchor="middle"
          font-family="system-ui,sans-serif" font-size="${Math.max(12, Math.min(w, h) / 8)}" fill="#${fg}">
      ${label}
    </text>
  </svg>`;

  res.type('image/svg+xml').send(svg);
});

// Base64 Encode/Decode
app.get('/api/base64/encode', (req, res) => {
  const { text } = req.query;
  if (!text) return res.status(400).json({ error: 'Missing "text" parameter' });
  res.json({ encoded: Buffer.from(text).toString('base64'), input: text });
});

app.get('/api/base64/decode', (req, res) => {
  const { text } = req.query;
  if (!text) return res.status(400).json({ error: 'Missing "text" parameter' });
  try {
    res.json({ decoded: Buffer.from(text, 'base64').toString('utf-8'), input: text });
  } catch (e) {
    res.status(400).json({ error: 'Invalid base64 string' });
  }
});

// IP Info
app.get('/api/ip', (req, res) => {
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip;
  res.json({ ip, headers: { 'user-agent': req.headers['user-agent'] } });
});

// Timestamp converter
app.get('/api/timestamp', (req, res) => {
  const { ts } = req.query;
  const date = ts ? new Date(isNaN(ts) ? ts : parseInt(ts) * 1000) : new Date();
  if (isNaN(date.getTime())) return res.status(400).json({ error: 'Invalid timestamp' });

  res.json({
    unix: Math.floor(date.getTime() / 1000),
    iso: date.toISOString(),
    utc: date.toUTCString(),
    relative: getRelativeTime(date)
  });
});

function getRelativeTime(date) {
  const diff = Date.now() - date.getTime();
  const abs = Math.abs(diff);
  const units = [
    [60000, 'minute'], [3600000, 'hour'], [86400000, 'day'],
    [604800000, 'week'], [2592000000, 'month'], [31536000000, 'year']
  ];
  for (let i = units.length - 1; i >= 0; i--) {
    const [ms, name] = units[i];
    if (abs >= ms) {
      const n = Math.floor(abs / ms);
      return diff > 0 ? `${n} ${name}${n > 1 ? 's' : ''} ago` : `in ${n} ${name}${n > 1 ? 's' : ''}`;
    }
  }
  return 'just now';
}

// Lorem Ipsum Generator
app.get('/api/lorem', (req, res) => {
  const { paragraphs = 1, sentences = 5 } = req.query;
  const words = 'lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore et dolore magna aliqua ut enim ad minim veniam quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur excepteur sint occaecat cupidatat non proident sunt in culpa qui officia deserunt mollit anim id est laborum'.split(' ');

  const p = Math.min(parseInt(paragraphs) || 1, 20);
  const s = Math.min(parseInt(sentences) || 5, 20);

  const result = [];
  for (let i = 0; i < p; i++) {
    const para = [];
    for (let j = 0; j < s; j++) {
      const len = 5 + Math.floor(Math.random() * 10);
      const sent = Array.from({ length: len }, () => words[Math.floor(Math.random() * words.length)]);
      sent[0] = sent[0][0].toUpperCase() + sent[0].slice(1);
      para.push(sent.join(' ') + '.');
    }
    result.push(para.join(' '));
  }
  res.json({ text: result.join('\n\n'), paragraphs: p, sentences: s });
});

// Color converter
app.get('/api/color', (req, res) => {
  const { hex } = req.query;
  if (!hex) return res.status(400).json({ error: 'Missing "hex" parameter (e.g., hex=6366f1)' });

  const clean = hex.replace('#', '');
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return res.status(400).json({ error: 'Invalid hex color' });

  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);

  res.json({
    hex: `#${clean}`,
    rgb: `rgb(${r}, ${g}, ${b})`,
    hsl: rgbToHsl(r, g, b),
    values: { r, g, b }
  });
});

function rgbToHsl(r, g, b) {
  r /= 255; g /= 255; b /= 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b);
  let h, s, l = (max + min) / 2;
  if (max === min) { h = s = 0; }
  else {
    const d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    switch (max) {
      case r: h = ((g - b) / d + (g < b ? 6 : 0)) / 6; break;
      case g: h = ((b - r) / d + 2) / 6; break;
      case b: h = ((r - g) / d + 4) / 6; break;
    }
  }
  return `hsl(${Math.round(h * 360)}, ${Math.round(s * 100)}%, ${Math.round(l * 100)}%)`;
}

// API docs endpoint
app.get('/api', (req, res) => {
  res.json({
    name: 'DevAPI',
    version: '1.0.0',
    description: 'Free developer utility API',
    endpoints: {
      'GET /api/qr': 'Generate QR codes (params: text, size, format)',
      'GET /api/uuid': 'Generate UUIDs (params: count)',
      'GET /api/hash': 'Generate hashes (params: text, algorithm)',
      'POST /api/json/validate': 'Validate & format JSON (body: {json})',
      'GET /api/password': 'Generate secure passwords (params: length, numbers, symbols)',
      'GET /api/placeholder/:WxH': 'Placeholder images (params: bg, fg, text)',
      'GET /api/base64/encode': 'Base64 encode (params: text)',
      'GET /api/base64/decode': 'Base64 decode (params: text)',
      'GET /api/ip': 'Get your IP and user agent',
      'GET /api/timestamp': 'Convert timestamps (params: ts)',
      'GET /api/lorem': 'Lorem ipsum generator (params: paragraphs, sentences)',
      'GET /api/color': 'Color converter (params: hex)'
    },
    rateLimit: '100 requests/day (free)',
    upgrade: 'https://lucasmdevdev.github.io/devapi'
  });
});

app.listen(PORT, () => console.log(`DevAPI running on port ${PORT}`));
