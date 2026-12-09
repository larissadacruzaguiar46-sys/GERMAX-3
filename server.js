require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
// Reconhece HTTPS quando o Node está atrás de um proxy de hospedagem.
app.set('trust proxy', 1);
const server = http.createServer(app);
const io = new Server(server);
const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data', 'analytics.json');
const CLIENTS_FILE = path.join(__dirname, 'data', 'clients.json');
const ADMIN_CODE = process.env.GERMAX_ADMIN_CODE || '';
const ADMIN_PASSWORD = process.env.GERMAX_ADMIN_PASSWORD || '';
const safeEqual = (a, b) => { const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b)); return aa.length === bb.length && crypto.timingSafeEqual(aa, bb); };
const allowedOrigins = (process.env.GERMAX_EXTERNAL_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean);
let workers = {};
try { workers = JSON.parse(process.env.GERMAX_WORKER_CODES || '{}'); } catch { console.error('GERMAX_WORKER_CODES precisa ser um JSON válido.'); }
const adminSessions = new Map();
const secureCookie = req => Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https');
const adminCookie = (sid, maxAge = 28800, secure = false) => `germax_admin=${sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
const getCookie = (req, name) => (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith(name + '='))?.slice(name.length + 1);
const requireAdmin = (req, res, next) => { const sid = getCookie(req, 'germax_admin'); if (!sid || !adminSessions.has(sid)) return res.redirect('/login-desenvolvedores/desenvolvedores.html'); next(); };
const clientSessions = new Map();
const loginAttempts = new Map();
let clients = {};
try { clients = JSON.parse(fs.readFileSync(CLIENTS_FILE, 'utf8')); } catch {}
const saveClients = () => fs.writeFileSync(CLIENTS_FILE, JSON.stringify(clients, null, 2));
const sessionCookie = (sid, maxAge = 604800, secure = false) => `germax_client=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
const hashPassword = (password, salt = crypto.randomBytes(16).toString('hex')) => new Promise((resolve, reject) => crypto.scrypt(password, salt, 64, (err, key) => err ? reject(err) : resolve({ salt, hash: key.toString('hex') })));
const verifyPassword = async (password, record) => { const derived = await hashPassword(password, record.salt); return crypto.timingSafeEqual(Buffer.from(derived.hash, 'hex'), Buffer.from(record.hash, 'hex')); };
const clientAuth = (req, res, next) => { const sid = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('germax_client='))?.split('=')[1]; const email = sid && clientSessions.get(sid); if (!email || !clients[email]) return res.status(401).json({ error: 'Faça login para acessar sua área.' }); req.clientEmail = email; next(); };
const online = new Map();
fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
let data = { visitors: [], daily: {} };
try { data = { ...data, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) }; } catch {}
const save = () => fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
const cookie = (req, res, next) => {
  let id = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('germax_vid='))?.split('=')[1];
  if (!id || !/^[a-f0-9-]{20,60}$/i.test(id)) {
    id = crypto.randomUUID();
    res.setHeader('Set-Cookie', `germax_vid=${id}; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
  }
  req.visitorId = id;
  next();
};
app.use((req, res, next) => { const origin = req.headers.origin; if (origin && allowedOrigins.includes(origin)) { res.setHeader('Access-Control-Allow-Origin', origin); res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS'); res.setHeader('Access-Control-Allow-Headers', 'Content-Type'); res.setHeader('Vary', 'Origin'); } if (req.method === 'OPTIONS') return res.sendStatus(204); next(); });
app.use(express.json());
app.use(cookie);
app.get('/api/health', (req, res) => res.json({ ok: true, service: 'GERMAX' }));
app.get('/', (req, res) => res.redirect('/site-publico/index.html'));
app.get('/painel-desenvolvedores/index.html', requireAdmin, (req, res) => res.sendFile(path.join(__dirname, 'painel-desenvolvedores', 'index.html')));
app.get('/area-cliente/index.html', (req, res, next) => { const sid = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('germax_client='))?.split('=')[1]; if (!sid || !clientSessions.has(sid) || !clients[clientSessions.get(sid)]) return res.redirect('/login-clientes/index.html'); next(); }, (req, res) => res.sendFile(path.join(__dirname, 'area-cliente', 'index.html')));
app.use((req, res, next) => { if (req.path.startsWith('/data/') || ['/.env','/server.js','/package.json','/package-lock.json'].includes(req.path)) return res.sendStatus(404); next(); });
app.use(express.static(path.join(__dirname)));
function metrics() {
  const today = new Date().toISOString().slice(0, 10);
  return { online: online.size, unique: data.visitors.length, today: (data.daily[today] || []).length };
}
function broadcast() { io.emit('metrics', metrics()); }
function touch(req) {
  const now = Date.now();
  online.set(req.visitorId, now);
  let changed = false;
  if (!data.visitors.includes(req.visitorId)) { data.visitors.push(req.visitorId); changed = true; }
  const day = new Date().toISOString().slice(0, 10);
  data.daily[day] = data.daily[day] || [];
  if (!data.daily[day].includes(req.visitorId)) { data.daily[day].push(req.visitorId); changed = true; }
  if (changed) save();
  broadcast();
}
app.post('/api/heartbeat', (req, res) => { const externalId = String(req.body.visitorId || ''); if (/^[a-f0-9-]{20,60}$/i.test(externalId)) req.visitorId = externalId; touch(req); res.json({ ok: true }); });
app.post('/api/client/register', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!/^[^\s@]+@gmail\.com$/.test(email)) return res.status(400).json({ error: 'Use um endereço Gmail válido.' });
  if (!/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$/.test(password)) return res.status(400).json({ error: 'A senha precisa ter 12 caracteres ou mais, com maiúscula, minúscula, número e símbolo.' });
  if (clients[email]) return res.status(409).json({ error: 'Já existe uma conta com esse Gmail. Entre com sua senha.' });
  try { clients[email] = { ...(await hashPassword(password)), createdAt: new Date().toISOString() }; saveClients(); const sid = crypto.randomBytes(32).toString('hex'); clientSessions.set(sid, email); res.setHeader('Set-Cookie', sessionCookie(sid, 604800, secureCookie(req))); res.json({ ok: true }); }
  catch { res.status(500).json({ error: 'Não foi possível criar sua conta agora.' }); }
});
app.post('/api/client/login', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(); const password = String(req.body.password || '');
  const ipKey = req.socket.remoteAddress || 'unknown'; const attempts = loginAttempts.get(ipKey) || { count: 0, until: 0 };
  if (attempts.until > Date.now()) return res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos e tente novamente.' });
  const record = clients[email]; let valid = false;
  if (record) { try { valid = await verifyPassword(password, record); } catch {} }
  if (!valid) { attempts.count++; if (attempts.count >= 8) { attempts.count = 0; attempts.until = Date.now() + 10 * 60 * 1000; } loginAttempts.set(ipKey, attempts); return res.status(401).json({ error: 'Gmail ou senha incorretos. Se ainda não tem conta, crie uma.' }); }
  loginAttempts.delete(ipKey); const sid = crypto.randomBytes(32).toString('hex'); clientSessions.set(sid, email); res.setHeader('Set-Cookie', sessionCookie(sid, 604800, secureCookie(req))); res.json({ ok: true });
});
app.get('/api/client/me', clientAuth, (req, res) => res.json({ email: req.clientEmail }));
app.post('/api/client/logout', (req, res) => { const sid = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('germax_client='))?.split('=')[1]; if (sid) clientSessions.delete(sid); res.setHeader('Set-Cookie', `germax_client=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureCookie(req) ? '; Secure' : ''}`); res.json({ ok: true }); });
app.post('/api/developer-access', (req, res) => {
  const code = String(req.body.code || '');
  const password = String(req.body.password || '');
  if (ADMIN_CODE && ADMIN_PASSWORD && safeEqual(code, ADMIN_CODE) && safeEqual(password, ADMIN_PASSWORD)) {
    const sid = crypto.randomBytes(32).toString('hex'); adminSessions.set(sid, Date.now());
    res.setHeader('Set-Cookie', adminCookie(sid, 28800, secureCookie(req)));
    return res.json({ type: 'admin' });
  }
  const destination = workers[code];
  if (!password && typeof destination === 'string' && /^https:\/\//i.test(destination)) return res.json({ type: 'worker', destination });
  return res.status(401).json({ error: 'Código ou senha inválidos. Trabalhadores devem informar somente o código individual.' });
});
app.get('/api/metrics', (req, res) => {
  const sid = getCookie(req, 'germax_admin');
  if (!sid || !adminSessions.has(sid)) return res.status(401).json({ error: 'Acesso não autorizado.' });
  res.json(metrics());
});
app.post('/api/developer-logout', (req, res) => {
  const sid = getCookie(req, 'germax_admin');
  if (sid) adminSessions.delete(sid);
  res.setHeader('Set-Cookie', adminCookie('', 0, secureCookie(req)));
  res.json({ ok: true });
});
io.use((socket, next) => {
  const sid = (socket.handshake.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('germax_admin='))?.slice('germax_admin='.length);
  if (sid && adminSessions.has(sid)) return next();
  next(new Error('Acesso não autorizado.'));
});
io.on('connection', socket => { socket.emit('metrics', metrics()); });
setInterval(() => {
  const cutoff = Date.now() - 60000;
  for (const [id, last] of online) if (last < cutoff) online.delete(id);
  broadcast();
}, 10000).unref();
server.listen(PORT, () => console.log(`GERMAX disponível na porta ${PORT}`));
