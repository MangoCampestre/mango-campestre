const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const os = require('os');
const { router } = require('./src/router');
const { broadcaster } = require('./src/events');
const { authenticateToken } = require('./src/auth');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.mp3': 'audio/mpeg'
};

// Simple URL route matching with params like /api/products/:id
function matchRoute(routePath, actualPath) {
  const routeParts = routePath.split('/').filter(Boolean);
  const actualParts = actualPath.split('/').filter(Boolean);
  if (routeParts.length !== actualParts.length) return null;

  const params = {};
  for (let i = 0; i < routeParts.length; i++) {
    if (routeParts[i].startsWith(':')) {
      params[routeParts[i].slice(1)] = decodeURIComponent(actualParts[i]);
    } else if (routeParts[i] !== actualParts[i]) {
      return null;
    }
  }
  return params;
}

// Routes registry
const routes = [
  // Auth
  { method: 'POST', path: '/api/auth/login', handler: router.login },
  { method: 'POST', path: '/api/auth/pin-login', handler: router.pinLogin },
  { method: 'POST', path: '/api/auth/logout', handler: router.logout },
  { method: 'GET', path: '/api/auth/me', handler: router.getMe },

  // Dashboard
  { method: 'GET', path: '/api/dashboard/stats', handler: router.getDashboardStats },

  // Products
  { method: 'GET', path: '/api/products', handler: router.getProducts },
  { method: 'POST', path: '/api/products', handler: router.createProduct },
  { method: 'PUT', path: '/api/products/:id', handler: router.updateProduct },
  { method: 'DELETE', path: '/api/products/:id', handler: router.deleteProduct },
  { method: 'PATCH', path: '/api/products/:id/toggle', handler: router.toggleProduct },

  // Categories
  { method: 'GET', path: '/api/categories', handler: router.getCategories },
  { method: 'POST', path: '/api/categories', handler: router.createCategory },
  { method: 'PUT', path: '/api/categories/:id', handler: router.updateCategory },
  { method: 'DELETE', path: '/api/categories/:id', handler: router.deleteCategory },

  // Tables
  { method: 'GET', path: '/api/tables', handler: router.getTables },
  { method: 'POST', path: '/api/tables', handler: router.createTable },
  { method: 'PUT', path: '/api/tables/:id', handler: router.updateTable },
  { method: 'DELETE', path: '/api/tables/:id', handler: router.deleteTable },
  { method: 'POST', path: '/api/tables/:id/transfer', handler: router.transferTable },

  // Orders & Multi-Accounts
  { method: 'GET', path: '/api/orders', handler: router.getOrders },
  { method: 'GET', path: '/api/orders/:id', handler: router.getOrder },
  { method: 'POST', path: '/api/orders', handler: router.createOrUpdateOrder },
  { method: 'PATCH', path: '/api/orders/:id/status', handler: router.updateOrderStatus },
  { method: 'PATCH', path: '/api/orders/:id/customer', handler: router.updateOrderCustomer },
  { method: 'POST', path: '/api/orders/:id/transfer', handler: router.transferOrderAccount },
  { method: 'DELETE', path: '/api/orders/:id', handler: router.cancelOrderAccount },

  // Payments
  { method: 'POST', path: '/api/payments/process', handler: router.processPayment },

  // Guests & Hostel
  { method: 'GET', path: '/api/guests', handler: router.getGuests },
  { method: 'POST', path: '/api/guests', handler: router.createGuest },
  { method: 'PUT', path: '/api/guests/:id', handler: router.updateGuest },
  { method: 'POST', path: '/api/guests/charge', handler: router.chargeToGuest },
  { method: 'GET', path: '/api/guests/:id/statement', handler: router.getGuestStatement },
  { method: 'POST', path: '/api/guests/:id/payment', handler: router.settleGuestAccount },
  { method: 'PUT', path: '/api/guests/charges/:id', handler: router.updateGuestCharge },
  { method: 'DELETE', path: '/api/guests/charges/:id', handler: router.deleteGuestCharge },
  { method: 'PUT', path: '/api/guests/:id/charges/:chargeId', handler: router.updateGuestCharge },
  { method: 'DELETE', path: '/api/guests/:id/charges/:chargeId', handler: router.deleteGuestCharge },

  // Tours & Activities Catalog
  { method: 'GET', path: '/api/tours', handler: (req, res, b, p) => router.getTours(req, res, b, p) },
  { method: 'POST', path: '/api/tours', handler: (req, res, b, p) => router.createTour(req, res, b, p) },
  { method: 'PUT', path: '/api/tours/:id', handler: (req, res, b, p) => router.updateTour(req, res, b, p) },
  { method: 'DELETE', path: '/api/tours/:id', handler: (req, res, b, p) => router.deleteTour(req, res, b, p) },

  // Sales
  { method: 'GET', path: '/api/sales', handler: router.getSales },
  { method: 'GET', path: '/api/sales/:id', handler: router.getSale },
  { method: 'POST', path: '/api/sales/:id/void', handler: router.voidSale },
  { method: 'POST', path: '/api/sales/:id/reopen-guest-account', handler: (req, res, b, p) => router.reopenGuestAccount(req, res, b, p) },
  { method: 'POST', path: '/api/guests/:id/reopen', handler: (req, res, b, p) => router.reopenGuestAccount(req, res, b, p) },

  // Cash Register
  { method: 'GET', path: '/api/cash/status', handler: router.getCashStatus },
  { method: 'POST', path: '/api/cash/open', handler: router.openCashShift },
  { method: 'POST', path: '/api/cash/movement', handler: router.recordCashMovement },
  { method: 'POST', path: '/api/cash/close', handler: router.closeCashShift },
  { method: 'GET', path: '/api/cash/history', handler: router.getCashHistory },

  // Users & Roles
  { method: 'GET', path: '/api/users', handler: router.getUsers },
  { method: 'POST', path: '/api/users', handler: router.createUser },
  { method: 'PUT', path: '/api/users/:id', handler: router.updateUser },
  { method: 'DELETE', path: '/api/users/:id', handler: router.deleteUser },
  { method: 'GET', path: '/api/roles', handler: router.getRoles },
  { method: 'POST', path: '/api/roles', handler: router.createRole },
  { method: 'PUT', path: '/api/roles/:id', handler: router.updateRole },
  { method: 'DELETE', path: '/api/roles/:id', handler: router.deleteRole },
  { method: 'GET', path: '/api/user-logs', handler: router.getUserAccessLogs },

  // Settings & System
  { method: 'GET', path: '/api/settings', handler: router.getSettings },
  { method: 'PUT', path: '/api/settings', handler: router.updateSettings },
  { method: 'GET', path: '/api/backup', handler: router.getBackup },
  { method: 'POST', path: '/api/restore', handler: router.restoreBackup },
  { method: 'GET', path: '/api/audit', handler: router.getAuditLogs }
];

const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);
  const pathname = parsedUrl.pathname;
  const method = req.method.toUpperCase();

  // CORS headers for all devices on network
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, PATCH, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  // Response helper
  res.json = (data, statusCode = 200) => {
    res.writeHead(statusCode, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(data));
  };

  // Real-time SSE endpoint
  if (pathname === '/api/events' && method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'Access-Control-Allow-Origin': '*'
    });
    res.write('event: connected\ndata: {"status":"online"}\n\n');
    broadcaster.addClient(res);

    // Heartbeat every 20 seconds to prevent connection drops on mobile/tablets
    const interval = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch (e) {
        clearInterval(interval);
      }
    }, 20000);

    req.on('close', () => clearInterval(interval));
    return;
  }

  // Handle API routes
  if (pathname.startsWith('/api/')) {
    authenticateToken(req, res, () => {
      let matchedRoute = null;
      let params = {};

      for (const r of routes) {
        if (r.method === method) {
          const match = matchRoute(r.path, pathname);
          if (match) {
            matchedRoute = r;
            params = match;
            break;
          }
        }
      }

      if (!matchedRoute) {
        return res.json({ error: `Ruta API no encontrada: ${method} ${pathname}` }, 404);
      }

      // Collect body for POST/PUT/PATCH
      if (['POST', 'PUT', 'PATCH'].includes(method)) {
        let bodyRaw = '';
        req.on('data', chunk => {
          bodyRaw += chunk;
          if (bodyRaw.length > 20 * 1024 * 1024) { // 20MB limit for backup/images
            res.json({ error: 'Payload demasiado grande' }, 413);
            req.destroy();
          }
        });

        req.on('end', async () => {
          let body = {};
          if (bodyRaw) {
            try {
              body = JSON.parse(bodyRaw);
            } catch (err) {
              return res.json({ error: 'Cuerpo de petición JSON inválido' }, 400);
            }
          }
          try {
            await matchedRoute.handler(req, res, body, params);
          } catch (err) {
            console.error('API Error:', err);
            return res.json({ error: 'Error interno del servidor: ' + err.message }, 500);
          }
        });
      } else {
        // GET / DELETE
        (async () => {
          try {
            await matchedRoute.handler(req, res, parsedUrl.query, params);
          } catch (err) {
            console.error('API Error:', err);
            return res.json({ error: 'Error interno del servidor: ' + err.message }, 500);
          }
        })();
      }
    });
    return;
  }

  // Static File Serving
  let filePath = path.join(PUBLIC_DIR, pathname === '/' ? 'index.html' : pathname);
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    return res.end('Acceso denegado');
  }

  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {
      // Fallback to index.html for SPA client-side routing
      const indexFile = path.join(PUBLIC_DIR, 'index.html');
      fs.readFile(indexFile, (readErr, content) => {
        if (readErr) {
          res.writeHead(404, { 'Content-Type': 'text/plain' });
          return res.end('404 No encontrado');
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(content);
      });
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';

    res.writeHead(200, { 'Content-Type': contentType });
    fs.createReadStream(filePath).pipe(res);
  });
});

// Helper to get local network IP addresses for tablet connectivity
function getLocalIPs() {
  const interfaces = os.networkInterfaces();
  const ips = [];
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) {
        ips.push(iface.address);
      }
    }
  }
  return ips;
}

server.listen(PORT, '0.0.0.0', () => {
  console.log(`=======================================================`);
  console.log(`  SISTEMA RESTAURANTE - MANGO CAMPESTRE`);
  console.log(`=======================================================`);
  console.log(`  Servidor activo y escuchando en el puerto: ${PORT}`);
  console.log(`  Local:            http://localhost:${PORT}`);
  const ips = getLocalIPs();
  ips.forEach(ip => {
    console.log(`  Tabletas/Móviles: http://${ip}:${PORT}`);
  });
  console.log(`=======================================================`);
});
