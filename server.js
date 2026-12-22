const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || __dirname;
const DATA_FILE = path.join(DATA_DIR, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const sessions = new Map(); // token -> { userId, username, role }

function loadData() {
  if (!fs.existsSync(DATA_FILE)) {
    const seed = {
      users: [
        {
          id: 'u_admin',
          username: 'admin',
          displayName: 'Administrador',
          role: 'admin',
          passwordHash: hashPassword('admin123'),
          createdAt: new Date().toISOString(),
        },
      ],
      notes: [],
    };
    fs.writeFileSync(DATA_FILE, JSON.stringify(seed, null, 2), 'utf8');
    return seed;
  }
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
}

function saveData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
}

function hashPassword(password) {
  const salt = 'blog-notas-salt-v1';
  return crypto.scryptSync(String(password), salt, 64).toString('hex');
}

function verifyPassword(password, hash) {
  return hashPassword(password) === hash;
}

function makeToken() {
  return crypto.randomBytes(32).toString('hex');
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  header.split(';').forEach((part) => {
    const [k, ...rest] = part.trim().split('=');
    if (!k) return;
    out[k] = decodeURIComponent(rest.join('='));
  });
  return out;
}

function getAuthUser(req) {
  const cookies = parseCookies(req);
  const token = cookies.session;
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  const data = loadData();
  const user = data.users.find((u) => u.id === session.userId);
  if (!user) {
    sessions.delete(token);
    return null;
  }
  return { token, session, user, data };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 1_000_000) {
        reject(new Error('Body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch (e) {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function safeUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName || user.username,
    role: user.role,
  };
}

function serveStatic(req, res, urlPath) {
  let filePath = urlPath === '/' ? '/index.html' : urlPath;
  // pretty routes
  if (filePath === '/admin') filePath = '/admin.html';
  if (filePath === '/notas') filePath = '/app.html';
  if (filePath === '/app') filePath = '/app.html';

  const resolved = path.join(PUBLIC_DIR, path.normalize(filePath));
  if (!resolved.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.readFile(resolved, (err, content) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('No encontrado');
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const types = {
      '.html': 'text/html; charset=utf-8',
      '.css': 'text/css; charset=utf-8',
      '.js': 'application/javascript; charset=utf-8',
      '.json': 'application/json; charset=utf-8',
      '.png': 'image/png',
      '.jpg': 'image/jpeg',
      '.jpeg': 'image/jpeg',
      '.svg': 'image/svg+xml',
      '.ico': 'image/x-icon',
    };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream' });
    res.end(content);
  });
}

function requireAuth(req, res, opts = {}) {
  const auth = getAuthUser(req);
  if (!auth) {
    sendJson(res, 401, { error: 'No autenticado' });
    return null;
  }
  if (opts.role && auth.user.role !== opts.role) {
    sendJson(res, 403, { error: 'No autorizado' });
    return null;
  }
  return auth;
}

async function handleApi(req, res, url) {
  const method = req.method;

  // GET /api/setup-status (public): tells the UI if an admin account exists
  if (url.pathname === '/api/setup-status' && method === 'GET') {
    const data = loadData();
    const hasAdmin = data.users.some((u) => u.role === 'admin');
    return sendJson(res, 200, { hasAdmin });
  }

  // POST /api/register-admin (public): create the first admin account
  if (url.pathname === '/api/register-admin' && method === 'POST') {
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const displayName = String(body.displayName || '').trim() || 'Administrador';
    const password = String(body.password || '');

    if (!username || !password) {
      return sendJson(res, 400, { error: 'Usuario y contraseña son obligatorios' });
    }
    if (!/^[a-z0-9._-]{3,30}$/i.test(username)) {
      return sendJson(res, 400, { error: 'El usuario debe tener 3-30 caracteres (letras, números, punto, guion o guion bajo)' });
    }
    if (password.length < 4) {
      return sendJson(res, 400, { error: 'La contraseña debe tener al menos 4 caracteres' });
    }

    const data = loadData();
    const hasAdmin = data.users.some((u) => u.role === 'admin');
    if (hasAdmin) {
      return sendJson(res, 409, { error: 'Ya existe una cuenta de administrador. Inicia sesión.' });
    }
    if (data.users.some((u) => u.username.toLowerCase() === username)) {
      return sendJson(res, 409, { error: 'Ese nombre de usuario ya existe' });
    }

    const newAdmin = {
      id: 'u_' + crypto.randomBytes(8).toString('hex'),
      username,
      displayName,
      role: 'admin',
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    data.users.push(newAdmin);
    saveData(data);
    return sendJson(res, 201, { ok: true, user: safeUser(newAdmin) });
  }

  // POST /api/login
  if (url.pathname === '/api/login' && method === 'POST') {
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    const asRole = String(body.role || 'user');

    if (!username || !password) {
      return sendJson(res, 400, { error: 'Usuario y contraseña son obligatorios' });
    }

    const data = loadData();
    const user = data.users.find((u) => u.username.toLowerCase() === username);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return sendJson(res, 401, { error: 'Usuario o contraseña incorrectos' });
    }

    // If they tried to login as admin but aren't, or as user but picked admin tab with a user account,
    // enforce role match for clarity.
    if (asRole === 'admin' && user.role !== 'admin') {
      return sendJson(res, 403, { error: 'Esta cuenta no es de administrador' });
    }
    if (asRole === 'user' && user.role === 'admin') {
      // allow admin to also use user view? No, keep it clear: admin uses admin panel.
      return sendJson(res, 403, { error: 'Usa el acceso de administrador para esta cuenta' });
    }

    const token = makeToken();
    sessions.set(token, { userId: user.id, username: user.username, role: user.role });
    return sendJson(res, 200, { ok: true, user: safeUser(user) }, {
      'Set-Cookie': `session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 7}`,
    });
  }

  // POST /api/logout
  if (url.pathname === '/api/logout' && method === 'POST') {
    const cookies = parseCookies(req);
    if (cookies.session) sessions.delete(cookies.session);
    return sendJson(res, 200, { ok: true }, {
      'Set-Cookie': 'session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0',
    });
  }

  // GET /api/me
  if (url.pathname === '/api/me' && method === 'GET') {
    const auth = getAuthUser(req);
    if (!auth) return sendJson(res, 200, { user: null });
    return sendJson(res, 200, { user: safeUser(auth.user) });
  }

  // GET /api/notes (current user's notes)
  if (url.pathname === '/api/notes' && method === 'GET') {
    const auth = requireAuth(req, res, { role: 'user' });
    if (!auth) return;
    const notes = auth.data.notes
      .filter((n) => n.userId === auth.user.id)
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
      .map((n) => ({
        id: n.id,
        title: n.title,
        content: n.content,
        createdAt: n.createdAt,
        authorName: n.authorName || 'Administrador',
      }));
    return sendJson(res, 200, { notes });
  }

  // ADMIN: GET /api/admin/users
  if (url.pathname === '/api/admin/users' && method === 'GET') {
    const auth = requireAuth(req, res, { role: 'admin' });
    if (!auth) return;
    const users = auth.data.users
      .filter((u) => u.role === 'user')
      .map((u) => ({
        id: u.id,
        username: u.username,
        displayName: u.displayName || u.username,
        createdAt: u.createdAt,
        notesCount: auth.data.notes.filter((n) => n.userId === u.id).length,
      }))
      .sort((a, b) => a.username.localeCompare(b.username));
    return sendJson(res, 200, { users });
  }

  // ADMIN: POST /api/admin/users (create user)
  if (url.pathname === '/api/admin/users' && method === 'POST') {
    const auth = requireAuth(req, res, { role: 'admin' });
    if (!auth) return;
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const displayName = String(body.displayName || '').trim() || username;
    const password = String(body.password || '');

    if (!username || !password) {
      return sendJson(res, 400, { error: 'Nombre de usuario y contraseña son obligatorios' });
    }
    if (!/^[a-z0-9._-]{3,30}$/i.test(username)) {
      return sendJson(res, 400, { error: 'El usuario debe tener 3-30 caracteres (letras, números, punto, guion o guion bajo)' });
    }
    if (password.length < 4) {
      return sendJson(res, 400, { error: 'La contraseña debe tener al menos 4 caracteres' });
    }
    const data = auth.data;
    if (data.users.some((u) => u.username.toLowerCase() === username)) {
      return sendJson(res, 409, { error: 'Ese nombre de usuario ya existe' });
    }
    const newUser = {
      id: 'u_' + crypto.randomBytes(8).toString('hex'),
      username,
      displayName,
      role: 'user',
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    data.users.push(newUser);
    saveData(data);
    return sendJson(res, 201, { ok: true, user: safeUser(newUser) });
  }

  // ADMIN: GET /api/admin/notes?username=...
  if (url.pathname === '/api/admin/notes' && method === 'GET') {
    const auth = requireAuth(req, res, { role: 'admin' });
    if (!auth) return;
    const filterUsername = String(url.searchParams.get('username') || '').trim().toLowerCase();
    let notes = auth.data.notes.slice();
    if (filterUsername) {
      notes = notes.filter((n) => (n.targetUsername || '').toLowerCase() === filterUsername);
    }
    notes.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    const result = notes.map((n) => ({
      id: n.id,
      title: n.title,
      content: n.content,
      createdAt: n.createdAt,
      targetUsername: n.targetUsername,
      targetDisplayName: n.targetDisplayName || n.targetUsername,
    }));
    return sendJson(res, 200, { notes: result });
  }

  // ADMIN: POST /api/admin/notes (create note for a user)
  if (url.pathname === '/api/admin/notes' && method === 'POST') {
    const auth = requireAuth(req, res, { role: 'admin' });
    if (!auth) return;
    const body = await readBody(req);
    const targetUsername = String(body.targetUsername || '').trim().toLowerCase();
    const title = String(body.title || '').trim();
    const content = String(body.content || '').trim();

    if (!targetUsername) {
      return sendJson(res, 400, { error: 'Debes indicar el nombre del usuario destinatario' });
    }
    if (!content) {
      return sendJson(res, 400, { error: 'La nota no puede estar vacía' });
    }
    const data = auth.data;
    const targetUser = data.users.find((u) => u.username.toLowerCase() === targetUsername && u.role === 'user');
    if (!targetUser) {
      return sendJson(res, 404, { error: `No existe un usuario con el nombre "${targetUsername}". Créalo primero.` });
    }

    const note = {
      id: 'n_' + crypto.randomBytes(8).toString('hex'),
      userId: targetUser.id,
      targetUsername: targetUser.username,
      targetDisplayName: targetUser.displayName || targetUser.username,
      title: title || 'Nota',
      content,
      createdAt: new Date().toISOString(),
      authorName: auth.user.displayName || 'Administrador',
    };
    data.notes.push(note);
    saveData(data);
    return sendJson(res, 201, { ok: true, note });
  }

  // ADMIN: DELETE /api/admin/notes/:id
  if (url.pathname.startsWith('/api/admin/notes/') && method === 'DELETE') {
    const auth = requireAuth(req, res, { role: 'admin' });
    if (!auth) return;
    const id = url.pathname.split('/').pop();
    const data = auth.data;
    const before = data.notes.length;
    data.notes = data.notes.filter((n) => n.id !== id);
    if (data.notes.length === before) {
      return sendJson(res, 404, { error: 'Nota no encontrada' });
    }
    saveData(data);
    return sendJson(res, 200, { ok: true });
  }

  // ADMIN: DELETE /api/admin/users/:id (optional but handy)
  if (url.pathname.startsWith('/api/admin/users/') && method === 'DELETE') {
    const auth = requireAuth(req, res, { role: 'admin' });
    if (!auth) return;
    const id = url.pathname.split('/').pop();
    const data = auth.data;
    const user = data.users.find((u) => u.id === id);
    if (!user) return sendJson(res, 404, { error: 'Usuario no encontrado' });
    if (user.role === 'admin') return sendJson(res, 400, { error: 'No se puede eliminar la cuenta de administrador' });
    data.users = data.users.filter((u) => u.id !== id);
    data.notes = data.notes.filter((n) => n.userId !== id);
    saveData(data);
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: 'Ruta no encontrada' });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  if (url.pathname.startsWith('/api/')) {
    try {
      await handleApi(req, res, url);
    } catch (err) {
      console.error('API error:', err);
      const status = err.message === 'Invalid JSON' || err.message === 'Body too large' ? 400 : 500;
      sendJson(res, status, { error: err.message || 'Error interno del servidor' });
    }
    return;
  }

  if (req.method !== 'GET') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Método no permitido');
    return;
  }

  serveStatic(req, res, url.pathname);
});

loadData(); // ensure seed
server.listen(PORT, () => {
  console.log(`Blog de notas corriendo en http://localhost:${PORT}`);
  console.log('Usuario admin por defecto: admin / admin123');
});
