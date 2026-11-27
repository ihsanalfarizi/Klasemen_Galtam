const fs = require('fs');
const path = require('path');
const { verify, allowed, getCookie } = require('../lib/session');

module.exports = (req, res) => {
  const session = verify(getCookie(req.headers.cookie, 'gal_session'));

  // Email dicek ulang tiap buka halaman, jadi kalau dihapus dari daftar akses langsung hilang
  if (!session || !allowed(session.email)) {
    res.statusCode = 302;
    res.setHeader('Location', '/');
    return res.end();
  }

  const html = fs.readFileSync(path.join(process.cwd(), 'private', 'galatama.html'), 'utf8');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'private, no-store');
  res.status(200).send(html);
};
