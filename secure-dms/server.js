require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const path = require('path');
const { requireAuth } = require('./middleware/auth');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());

app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }));
app.use('/api/auth', require('./routes/auth'));
app.use('/api/documents', requireAuth, require('./routes/documents'));
app.use('/api/admin', require('./routes/admin'));

app.use(express.static(path.join(__dirname, 'public')));
app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

// Central error handler: never leak stack traces to the client
app.use((err, req, res, next) => {
  if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'File too large (max 5 MB)' });
  console.error('Server error:', err.message);
  res.status(500).json({ error: 'Server error' });
});

app.listen(process.env.PORT || 3000, () =>
  console.log(`Running on http://localhost:${process.env.PORT || 3000}`));