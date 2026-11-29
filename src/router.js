const crypto = require('crypto');
const { db, hashPassword, verifyPassword, getEffectivePermissions, getDefaultRoles } = require('./db');
const { broadcaster } = require('./events');
const { createSession, destroySession } = require('./auth');

// Helper to generate ticket numbers
function getNextTicketNumber() {
  const count = (db.data.sales ? db.data.sales.length : 0) + 1;
  return `TICK-${String(count).padStart(6, '0')}`;
}

// Helper to get active cash shift
function getActiveCashShift() {
  if (!db.data.cashShifts) db.data.cashShifts = [];
  return db.data.cashShifts.find(s => s.status === 'open') || null;
}

// Helper to round according to settings
function roundAmount(amount) {
  const decimals = db.data.settings.decimals || 2;
  const factor = Math.pow(10, decimals);
  const rule = db.data.settings.roundingRule || 'round';
  if (rule === 'ceil') return Math.ceil(amount * factor) / factor;
  if (rule === 'floor') return Math.floor(amount * factor) / factor;
  return Math.round(amount * factor) / factor;
}

// Helper to sync table state based on its active orders
function syncTableState(tableId) {
  if (!tableId) return null;
  const table = (db.data.tables || []).find(t => t.id === tableId);
  if (!table) return null;

  const activeOrders = (db.data.orders || []).filter(o =>
    o.tableId === table.id && ['new', 'in_prep', 'ready', 'delivered'].includes(o.status)
  );

  if (activeOrders.length === 0) {
    table.status = 'available';
    table.currentOrderId = null;
  } else {
    const hasPendingPrep = activeOrders.some(o => ['new', 'in_prep'].includes(o.status));
    table.status = hasPendingPrep ? 'order_pending' : 'occupied';
    table.currentOrderId = activeOrders[activeOrders.length - 1].id;
  }
  return table;
}

const router = {
  // ================= AUTH =================
  async login(req, res, body) {
    const { username, password } = body;
    if (!username || !password) {
      return res.json({ error: 'Usuario y contraseña requeridos' }, 400);
    }
    const user = db.data.users.find(u => u.username.toLowerCase() === username.toLowerCase() && u.active);
    if (!user || !verifyPassword(password, user.password)) {
      return res.json({ error: 'Credenciales incorrectas o usuario inactivo' }, 401);
    }
    const session = createSession(user);
    const logEntry = {
      id: 'log_' + crypto.randomUUID(),
      userId: user.id,
      username: user.username,
      name: user.name,
      role: user.role,
      loginAt: new Date().toISOString(),
      logoutAt: null,
      status: 'Activo',
      activity: 'Inicio de sesión (Contraseña)'
    };
    if (!db.data.userAccessLogs) db.data.userAccessLogs = [];
    db.data.userAccessLogs.unshift(logEntry);
    if (db.data.userAccessLogs.length > 1000) db.data.userAccessLogs = db.data.userAccessLogs.slice(0, 1000);
    db.logAudit('USER_LOGIN', user.id, user.username, { role: user.role, method: 'password' });
    db.save();
    return res.json({ success: true, session: { ...session, logId: logEntry.id } });
  },

  async pinLogin(req, res, body) {
    const { pin } = body;
    if (!pin) {
      return res.json({ error: 'PIN requerido' }, 400);
    }
    const user = db.data.users.find(u => u.pin === String(pin).trim() && u.active);
    if (!user) {
      return res.json({ error: 'PIN inválido o usuario inactivo' }, 401);
    }
    const session = createSession(user);
    const logEntry = {
      id: 'log_' + crypto.randomUUID(),
      userId: user.id,
      username: user.username,
      name: user.name,
      role: user.role,
      loginAt: new Date().toISOString(),
      logoutAt: null,
      status: 'Activo',
      activity: 'Inicio de sesión (PIN Rápido)'
    };
    if (!db.data.userAccessLogs) db.data.userAccessLogs = [];
    db.data.userAccessLogs.unshift(logEntry);
    if (db.data.userAccessLogs.length > 1000) db.data.userAccessLogs = db.data.userAccessLogs.slice(0, 1000);
    db.logAudit('USER_PIN_LOGIN', user.id, user.username, { role: user.role, method: 'pin' });
    db.save();
    return res.json({ success: true, session: { ...session, logId: logEntry.id } });
  },

  async logout(req, res, body) {
    const authHeader = req.headers['authorization'];
    let token = null;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.substring(7);
    } else if (body && body.token) {
      token = body.token;
    }
    if (req.user) {
      if (db.data.userAccessLogs) {
        const log = db.data.userAccessLogs.find(l => l.userId === req.user.userId && !l.logoutAt);
        if (log) {
          log.logoutAt = new Date().toISOString();
          log.status = 'Cerrado';
        }
      }
      db.logAudit('USER_LOGOUT', req.user.userId, req.user.username, { role: req.user.role });
    }
    if (token) destroySession(token);
    db.save();
    return res.json({ success: true, message: 'Sesión cerrada exitosamente' });
  },

  async getMe(req, res) {
    if (!req.user) return res.json({ user: null });
    const user = db.data.users.find(u => u.id === req.user.userId);
    if (!user || !user.active) return res.json({ user: null });
    return res.json({
      user: {
        id: user.id,
        username: user.username,
        name: user.name,
        role: user.role,
        customPermissions: user.customPermissions || null,
        effectivePermissions: getEffectivePermissions(user, db.data.roles)
      }
    });
  },

  // ================= DASHBOARD & STATS =================
  async getDashboardStats(req, res) {
    /* ... el resto del archivo continúa igual ... */
