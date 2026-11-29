const crypto = require('crypto');
const { db, verifyPassword, getEffectivePermissions } = require('./db');

const sessions = new Map();

function createSession(user) {
  const token = 'tok_' + crypto.randomBytes(32).toString('hex');
  const effectivePermissions = getEffectivePermissions(user, db.data.roles);
  const sessionData = {
    token,
    userId: user.id,
    username: user.username,
    name: user.name,
    role: user.role,
    customPermissions: user.customPermissions || null,
    effectivePermissions,
    createdAt: Date.now(),
    expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 7 // 7 days
  };
  sessions.set(token, sessionData);
  return sessionData;
}

function getSession(token) {
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessions.delete(token);
    return null;
  }
  const u = (db.data.users || []).find(x => x.id === session.userId);
  if (u) {
    if (!u.active) {
      sessions.delete(token);
      return null;
    }
    session.effectivePermissions = getEffectivePermissions(u, db.data.roles);
    session.name = u.name;
    session.role = u.role;
    session.customPermissions = u.customPermissions || null;
  }
  return session;
}

function destroySession(token) {
  if (!token) return false;
  if (sessions.has(token)) {
    sessions.delete(token);
    return true;
  }
  return false;
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  let token = null;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.substring(7);
  } else if (req.query && req.query.token) {
    token = req.query.token;
  }

  if (!token) {
    req.user = null;
    return next();
  }

  const session = getSession(token);
  if (session) {
    req.user = session;
  } else {
    req.user = null;
  }
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'No autorizado. Inicie sesión.' }));
  }
  next();
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'No autenticado.' }));
    }
    if (!allowedRoles.includes(req.user.role) && req.user.role !== 'admin') {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Acceso denegado: permisos insuficientes.' }));
    }
    next();
  };
}

module.exports = {
  createSession,
  getSession,
  destroySession,
  authenticateToken,
  requireAuth,
  requireRole
};
