const { sign, allowed } = require('../lib/session');

const DAYS = 7;

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'method' });
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.SESSION_SECRET) {
    return res.status(500).json({ error: 'server_config' });
  }

  const credential = req.body && req.body.credential;
  if (!credential) return res.status(400).json({ error: 'no_token' });

  // Verifikasi token Google
  let info;
  try {
    const r = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(credential));
    if (!r.ok) return res.status(401).json({ error: 'bad_token' });
    info = await r.json();
  } catch (e) {
    return res.status(502).json({ error: 'google_unreachable' });
  }

  if (info.aud !== process.env.GOOGLE_CLIENT_ID || String(info.email_verified) !== 'true') {
    return res.status(401).json({ error: 'bad_token' });
  }

  const email = String(info.email || '').toLowerCase();
  if (!allowed(email)) return res.status(403).json({ error: 'not_allowed' });

  const token = sign({ email, exp: Date.now() + DAYS * 86400000 });
  res.setHeader('Set-Cookie',
    'gal_session=' + token + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + DAYS * 86400);
  return res.status(200).json({ ok: true });
};
