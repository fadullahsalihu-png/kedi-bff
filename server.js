require('dotenv').config();

const cors = require('cors');
const cookieParser = require('cookie-parser');
const express = require('express');
const session = require('express-session');
const { OAuth2Client } = require('google-auth-library');

const { GOOGLE_CLIENT_ID, SESSION_SECRET } = process.env;
if (!GOOGLE_CLIENT_ID || !SESSION_SECRET) {
  throw new Error('GOOGLE_CLIENT_ID and SESSION_SECRET must be set in the environment.');
}

const app = express();
const allowedOrigins = [
  'http://127.0.0.1:5500',
  'http://localhost:5500',
  'https://kedi.com.ng',
  'https://www.kedi.com.ng'
];
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

app.use(cors({
  origin: allowedOrigins,
  credentials: true
}));
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.post('/api/auth/google', async (req, res) => {
  if (!allowedOrigins.includes(req.get('origin'))) {
    return res.status(403).json({ error: 'Origin not allowed' });
  }

  const { credential } = req.body || {};
  if (typeof credential !== 'string' || credential.length === 0) {
    return res.status(400).json({ error: 'A Google credential is required' });
  }

  let user;
  try {
    const ticket = await googleClient.verifyIdToken({
      idToken: credential,
      audience: GOOGLE_CLIENT_ID
    });
    const payload = ticket.getPayload();

    if (!payload || !payload.sub || !payload.email || payload.email_verified !== true) {
      return res.status(401).json({ error: 'Invalid Google credential' });
    }

    user = {
      name: payload.name || payload.email,
      email: payload.email
    };
  } catch (error) {
    console.warn('Google credential verification failed.');
    return res.status(401).json({ error: 'Invalid Google credential' });
  }

  req.session.regenerate((error) => {
    if (error) {
      return res.status(500).json({ error: 'Unable to create an authenticated session' });
    }

    req.session.user = user;
    req.session.save((saveError) => {
      if (saveError) {
        return res.status(500).json({ error: 'Unable to save the authenticated session' });
      }

      return res.json({ status: 'authenticated' });
    });
  });
});

app.get('/api/auth/me', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  return res.json({ user: req.session.user });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('BFF running on port ' + PORT));
