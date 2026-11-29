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
    const sales = db.data.sales || [];
    const activeShift = getActiveCashShift();
    const orders = db.data.orders || [];
    const tables = db.data.tables || [];

    const now = new Date();
    const todayStr = now.toISOString().split('T')[0];

    // Compute start of week (Monday)
    const dayOfWeek = (now.getDay() + 6) % 7;
    const startOfWeek = new Date(now);
    startOfWeek.setDate(now.getDate() - dayOfWeek);
    startOfWeek.setHours(0, 0, 0, 0);

    // Compute start of month
    const startOfMonth = new Date(now.getFullYear(), now.getMonth(), 1);

    let salesToday = 0;
    let salesWeek = 0;
    let salesMonth = 0;
    const paymentMethodsIncome = {
      cash: 0,
      cash_usd_in_nio: 0,
      cash_eur_in_nio: 0,
      pos: 0,
      revolut: 0,
      wise: 0,
      paypal: 0
    };

    const productSalesCount = {};

    for (const sale of sales) {
      if (sale.status === 'voided') continue;
      const saleDate = new Date(sale.createdAt);
      const isToday = sale.createdAt.startsWith(todayStr);
      const isThisWeek = saleDate >= startOfWeek;
      const isThisMonth = saleDate >= startOfMonth;

      if (isToday) salesToday += (sale.totalNIO || 0);
      if (isThisWeek) salesWeek += (sale.totalNIO || 0);
      if (isThisMonth) salesMonth += (sale.totalNIO || 0);

      // Break down payment methods
      if (sale.paymentMethods && Array.isArray(sale.paymentMethods)) {
        for (const pm of sale.paymentMethods) {
          const method = pm.method || 'cash';
          if (paymentMethodsIncome[method] !== undefined) {
            paymentMethodsIncome[method] += (pm.amountNIO || 0);
          } else {
            paymentMethodsIncome[method] = (pm.amountNIO || 0);
          }
        }
      }

      // Count product popularity
      if (sale.items && Array.isArray(sale.items)) {
        for (const item of sale.items) {
          productSalesCount[item.name] = (productSalesCount[item.name] || 0) + (item.quantity || 1);
        }
      }
    }

    // Top 5 products
    const topProducts = Object.entries(productSalesCount)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    // Order counts
    const totalOrdersCount = orders.length;
    const pendingOrdersCount = orders.filter(o => ['new', 'in_prep', 'ready'].includes(o.status)).length;
    const paidOrdersCount = sales.filter(s => s.status !== 'voided').length;

    // Open tables / accounts
    const openTablesCount = tables.filter(t => t.status !== 'available').length;

    // Cash in register summary
    let cashInRegister = {
      nio: 0,
      usd: 0,
      eur: 0,
      shiftActive: !!activeShift
    };

    if (activeShift) {
      cashInRegister.nio = activeShift.initialCashNIO || 0;
      cashInRegister.usd = activeShift.initialCashUSD || 0;
      cashInRegister.eur = activeShift.initialCashEUR || 0;

      // Add shift movements
      const shiftMovements = (db.data.cashMovements || []).filter(m => m.shiftId === activeShift.id);
      for (const m of shiftMovements) {
        const factor = m.type === 'in' ? 1 : -1;
        if (m.currency === 'USD') cashInRegister.usd += (m.amount * factor);
        else if (m.currency === 'EUR') cashInRegister.eur += (m.amount * factor);
        else cashInRegister.nio += (m.amount * factor);
      }

      // Add shift cash sales
      const shiftSales = sales.filter(s => s.shiftId === activeShift.id && s.status !== 'voided');
      for (const s of shiftSales) {
        if (s.paymentMethods) {
          for (const pm of s.paymentMethods) {
            if (pm.method === 'cash') {
              if (pm.currency === 'USD') {
                cashInRegister.usd += (pm.originalAmount || s.receivedAmount || 0);
                if (s.changeAmount > 0) cashInRegister.nio -= (s.changeAmount || 0);
              } else if (pm.currency === 'EUR') {
                cashInRegister.eur += (pm.originalAmount || s.receivedAmount || 0);
                if (s.changeAmount > 0) cashInRegister.nio -= (s.changeAmount || 0);
              } else {
                cashInRegister.nio += (pm.amountNIO || 0);
              }
            }
          }
        }
      }
    }

    // Generate recent hourly sales trend for today
    const hourlySales = Array(24).fill(0);
    for (const sale of sales) {
      if (sale.status === 'voided') continue;
      if (sale.createdAt.startsWith(todayStr)) {
        const hour = new Date(sale.createdAt).getHours();
        hourlySales[hour] += (sale.totalNIO || 0);
      }
    }

    return res.json({
      salesToday: roundAmount(salesToday),
      salesWeek: roundAmount(salesWeek),
      salesMonth: roundAmount(salesMonth),
      totalOrdersCount,
      pendingOrdersCount,
      paidOrdersCount,
      openTablesCount,
      paymentMethodsIncome,
      topProducts,
      cashInRegister,
      hourlySales,
      settings: db.data.settings
    });
  },

  // ================= PRODUCTS =================
  async getProducts(req, res) {
    const products = db.data.products || [];
    return res.json(products);
  },

  async createProduct(req, res, body) {
    const { name, categoryId, price, description, image, available, complements, stock, trackStock } = body;
    if (!name || price === undefined || !categoryId) {
      return res.json({ error: 'Nombre, categoría y precio son obligatorios' }, 400);
    }
    const cleanComplements = Array.isArray(complements) ? complements.filter(c => c && c.name && c.name.trim()).map(c => ({
      id: c.id || ('cmp_' + crypto.randomUUID()),
      name: c.name.trim(),
      active: c.active !== false
    })) : [];

    const newProduct = {
      id: 'prod_' + crypto.randomUUID(),
      name: name.trim(),
      categoryId,
      price: parseFloat(price) || 0,
      description: description ? description.trim() : '',
      image: image ? image.trim() : '',
      available: available !== undefined ? !!available : true,
      stock: stock !== undefined ? Math.max(0, parseInt(stock) || 0) : 50,
      trackStock: trackStock !== undefined ? !!trackStock : true,
      complements: cleanComplements,
      createdAt: new Date().toISOString()
    };
    db.data.products.push(newProduct);
    db.save();
    db.logAudit('PRODUCT_CREATE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { product: newProduct });
    broadcaster.broadcast('product:updated', { action: 'create', product: newProduct });
    return res.json({ success: true, product: newProduct });
  },

  async updateProduct(req, res, body, params) {
    const id = params.id;
    const index = db.data.products.findIndex(p => p.id === id);
    if (index === -1) return res.json({ error: 'Producto no encontrado' }, 404);

    const { name, categoryId, price, description, image, available, complements, stock, trackStock } = body;
    const product = db.data.products[index];

    if (name) product.name = name.trim();
    if (categoryId) product.categoryId = categoryId;
    if (price !== undefined) product.price = parseFloat(price) || 0;
    if (description !== undefined) product.description = description.trim();
    if (image !== undefined) product.image = image.trim();
    if (available !== undefined) product.available = !!available;
    if (trackStock !== undefined) product.trackStock = !!trackStock;
    if (stock !== undefined) {
      product.stock = Math.max(0, parseInt(stock) || 0);
      if (product.trackStock && product.stock === 0) product.available = false;
    }
    if (complements !== undefined && Array.isArray(complements)) {
      product.complements = complements.filter(c => c && c.name && c.name.trim()).map(c => ({
        id: c.id || ('cmp_' + crypto.randomUUID()),
        name: c.name.trim(),
        active: c.active !== false
      }));
    }
    product.updatedAt = new Date().toISOString();

    db.save();
    db.logAudit('PRODUCT_UPDATE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { product });
    broadcaster.broadcast('product:updated', { action: 'update', product });
    return res.json({ success: true, product });
  },

  async deleteProduct(req, res, body, params) {
    const id = params.id;
    const index = db.data.products.findIndex(p => p.id === id);
    if (index === -1) return res.json({ error: 'Producto no encontrado' }, 404);

    const deleted = db.data.products.splice(index, 1)[0];
    db.save();
    db.logAudit('PRODUCT_DELETE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { product: deleted });
    broadcaster.broadcast('product:updated', { action: 'delete', productId: id });
    return res.json({ success: true, message: 'Producto eliminado con éxito' });
  },

  async toggleProduct(req, res, body, params) {
    const id = params.id;
    const product = db.data.products.find(p => p.id === id);
    if (!product) return res.json({ error: 'Producto no encontrado' }, 404);

    product.available = !product.available;
    product.updatedAt = new Date().toISOString();
    db.save();
    broadcaster.broadcast('product:updated', { action: 'update', product });
    return res.json({ success: true, product });
  },

  // ================= CATEGORIES =================
  async getCategories(req, res) {
    const categories = (db.data.categories || []).sort((a, b) => (a.order || 0) - (b.order || 0));
    return res.json(categories);
  },

  async createCategory(req, res, body) {
    const { name, icon, color, order } = body;
    if (!name) return res.json({ error: 'El nombre de categoría es obligatorio' }, 400);

    const newCategory = {
      id: 'cat_' + crypto.randomUUID(),
      name: name.trim(),
      icon: icon || '🍽️',
      color: color || '#3b82f6',
      order: order ? parseInt(order) : (db.data.categories.length + 1),
      active: true
    };
    db.data.categories.push(newCategory);
    db.save();
    broadcaster.broadcast('category:updated', { action: 'create', category: newCategory });
    return res.json({ success: true, category: newCategory });
  },

  async updateCategory(req, res, body, params) {
    const id = params.id;
    const category = db.data.categories.find(c => c.id === id);
    if (!category) return res.json({ error: 'Categoría no encontrada' }, 404);

    const { name, icon, color, order, active } = body;
    if (name) category.name = name.trim();
    if (icon) category.icon = icon;
    if (color) category.color = color;
    if (order !== undefined) category.order = parseInt(order);
    if (active !== undefined) category.active = !!active;

    db.save();
    broadcaster.broadcast('category:updated', { action: 'update', category });
    return res.json({ success: true, category });
  },

  async deleteCategory(req, res, body, params) {
    const id = params.id;
    const { reassignToCategoryId } = body || {};
    const categoryIndex = db.data.categories.findIndex(c => c.id === id);
    if (categoryIndex === -1) return res.json({ error: 'Categoría no encontrada' }, 404);

    const linkedProducts = db.data.products.filter(p => p.categoryId === id);
    if (linkedProducts.length > 0) {
      if (!reassignToCategoryId) {
        return res.json({
          error: 'HAS_PRODUCTS',
          count: linkedProducts.length,
          message: `Esta categoría contiene ${linkedProducts.length} productos. Debe reasignarlos a otra categoría antes de eliminarla.`
        }, 400);
      }
      const targetCat = db.data.categories.find(c => c.id === reassignToCategoryId && c.id !== id);
      if (!targetCat) {
        return res.json({ error: 'La categoría destino para reasignar no es válida' }, 400);
      }
      // Reassign products
      for (const prod of linkedProducts) {
        prod.categoryId = reassignToCategoryId;
      }
    }

    db.data.categories.splice(categoryIndex, 1);
    db.save();
    broadcaster.broadcast('category:updated', { action: 'delete', categoryId: id });
    broadcaster.broadcast('product:updated', { action: 'refresh' });
    return res.json({ success: true, message: 'Categoría eliminada con éxito' });
  },

// ================= TABLES =================
  async getTables(req, res) {
    const orders = db.data.orders || [];
    const tables = (db.data.tables || []).map(t => {
      const activeOrders = orders.filter(o => o.tableId === t.id && ['new', 'in_prep', 'ready', 'delivered'].includes(o.status));
      const openAccountsCount = activeOrders.length;
      const clientNames = activeOrders.map(o => o.customerName ? o.customerName.trim() : '').filter(Boolean);
      const uniqueClientsCount = new Set(clientNames).size || (openAccountsCount > 0 ? openAccountsCount : 0);
      const totalAccumulatedNIO = roundAmount(activeOrders.reduce((sum, o) => sum + (parseFloat(o.total) || 0), 0));

      let status = t.status;
      if (openAccountsCount === 0) {
        status = 'available';
      } else {
        const hasPendingPrep = activeOrders.some(o => ['new', 'in_prep'].includes(o.status));
        status = hasPendingPrep ? 'order_pending' : 'occupied';
      }

      return {
        ...t,
        status,
        openAccountsCount,
        clientsCount: uniqueClientsCount,
        totalAccumulatedNIO,
        currentOrderId: activeOrders.length > 0 ? activeOrders[activeOrders.length - 1].id : null,
        activeOrders: activeOrders.map(o => ({
          id: o.id,
          orderNumber: o.orderNumber,
          accountNumber: o.accountNumber || `CUENTA ${o.orderNumber}`,
          customerName: o.customerName || 'Cliente General',
          waiterName: o.waiterName || 'Mesero',
          waiterId: o.waiterId,
          itemCount: (o.items || []).reduce((sum, i) => sum + (i.quantity || 1), 0),
          subtotal: o.subtotal || o.total,
          discountAmount: o.discountAmount || 0,
          extraAmount: o.extraAmount || 0,
          total: o.total,
          status: o.status,
          notes: o.notes || '',
          items: o.items || [],
          createdAt: o.createdAt,
          updatedAt: o.updatedAt
        }))
      };
    });
    return res.json(tables);
  },

  async createTable(req, res, body) {
    const { number, name, zone, capacity } = body;
    if (!number) return res.json({ error: 'El número o identificador de mesa es obligatorio' }, 400);

    const newTable = {
      id: 'tbl_' + crypto.randomUUID(),
      number: String(number).trim(),
      name: name ? name.trim() : `Mesa ${number}`,
      zone: zone ? zone.trim() : 'Salón',
      capacity: capacity ? parseInt(capacity) : 4,
      status: 'available', // available, occupied, order_pending, waiting_payment
      currentOrderId: null
    };
    db.data.tables.push(newTable);
    db.save();
    broadcaster.broadcast('table:updated', { action: 'create', table: newTable });
    return res.json({ success: true, table: newTable });
  },

  async updateTable(req, res, body, params) {
    const id = params.id;
    const table = db.data.tables.find(t => t.id === id);
    if (!table) return res.json({ error: 'Mesa no encontrada' }, 404);

    const { number, name, zone, capacity, status, currentOrderId } = body;
    if (number) table.number = String(number).trim();
    if (name) {
      table.name = name.trim();
      (db.data.orders || []).forEach(o => {
        if (o.tableId === id) o.tableName = table.name;
      });
    }
    if (zone) table.zone = zone.trim();
    if (capacity !== undefined) table.capacity = parseInt(capacity);
    if (status) table.status = status;
    if (currentOrderId !== undefined) table.currentOrderId = currentOrderId;

    db.save();
    broadcaster.broadcast('table:updated', { action: 'update', table });
    return res.json({ success: true, table });
  },

  async deleteTable(req, res, body, params) {
    const id = params.id;
    const table = db.data.tables.find(t => t.id === id);
    if (!table) return res.json({ error: 'Mesa no encontrada' }, 404);
    const activeOrders = (db.data.orders || []).filter(o => o.tableId === id && ['new', 'in_prep', 'ready', 'delivered'].includes(o.status));
    if (table.status !== 'available' || table.currentOrderId || activeOrders.length > 0) {
      return res.json({ error: 'No se puede eliminar la mesa porque tiene cuentas abiertas o pedidos activos. Primero deben cerrarse o trasladarse sus cuentas.' }, 400);
    }

    db.data.tables = db.data.tables.filter(t => t.id !== id);
    db.save();
    broadcaster.broadcast('table:updated', { action: 'delete', tableId: id });
    return res.json({ success: true, message: 'Mesa eliminada' });
  },

  async transferTable(req, res, body, params) {
    const originTableId = params.id;
    const { targetTableId } = body;
    if (!targetTableId) return res.json({ error: 'Mesa destino obligatoria' }, 400);

    const originTable = db.data.tables.find(t => t.id === originTableId);
    const targetTable = db.data.tables.find(t => t.id === targetTableId);

    if (!originTable || !targetTable) return res.json({ error: 'Mesas no encontradas' }, 404);
    if (!originTable.currentOrderId) {
      return res.json({ error: 'La mesa origen no tiene comanda activa' }, 400);
    }
    if (targetTable.currentOrderId && targetTable.id !== originTable.id) {
      return res.json({ error: 'La mesa de destino ya está ocupada con otra cuenta' }, 400);
    }

    const order = db.data.orders.find(o => o.id === originTable.currentOrderId);
    if (order) {
      order.tableId = targetTable.id;
      order.tableName = targetTable.name;
      order.tableNumber = targetTable.number;
    }

    targetTable.currentOrderId = originTable.currentOrderId;
    targetTable.status = originTable.status;

    originTable.currentOrderId = null;
    originTable.status = 'available';

    db.save();
    db.logAudit('TABLE_TRANSFER', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', {
      origin: originTable.name,
      target: targetTable.name,
      orderId: targetTable.currentOrderId
    });

    broadcaster.broadcast('table:updated', { action: 'transfer', originTable, targetTable });
    broadcaster.broadcast('order:updated', { order });
    return res.json({ success: true, message: `Cuenta trasladada a ${targetTable.name}` });
  },

  // ================= ORDERS (TABLET & POS COMMANDS) =================
  async getOrders(req, res, query) {
    let orders = db.data.orders || [];
    if (query && query.status) {
      orders = orders.filter(o => o.status === query.status);
    }
    if (query && query.tableId) {
      orders = orders.filter(o => o.tableId === query.tableId);
    }
    if (query && query.activeOnly === 'true') {
      orders = orders.filter(o => ['new', 'in_prep', 'ready', 'delivered'].includes(o.status));
    }
    return res.json(orders);
  },

  async getOrder(req, res, body, params) {
    const id = params.id;
    const order = (db.data.orders || []).find(o => o.id === id);
    if (!order) return res.json({ error: 'Pedido no encontrado' }, 404);
    return res.json(order);
  },

  async createOrUpdateOrder(req, res, body) {
    const { 
      tableId, 
      orderId, 
      isNewAccount,
      items, 
      notes, 
      waiterName, 
      customerName, 
      accountNumber,
      discountAmount, 
      extraAmount,
      overrideItems 
    } = body;

    if (!items || !Array.isArray(items) || items.length === 0) {
      return res.json({ error: 'Debe incluir al menos un producto' }, 400);
    }

    let table = null;
    if (tableId) {
      table = db.data.tables.find(t => t.id === tableId);
    }

    const trimmedCustomer = customerName ? customerName.trim() : '';
    // Mandatory customer name when opening a new account on a table
    if (table && (!orderId || isNewAccount) && !trimmedCustomer) {
      return res.json({ error: 'El nombre del cliente es obligatorio para abrir una cuenta en la mesa.' }, 400);
    }

    let order = null;
    if (orderId) {
      order = (db.data.orders || []).find(o => o.id === orderId && ['new', 'in_prep', 'ready', 'delivered'].includes(o.status));
    }

    const currentUserName = req.user ? req.user.name : (waiterName || 'Mesero General');
    const currentUserId = req.user ? req.user.userId : 'usr_mesero';

    if (order) {
      if (trimmedCustomer) order.customerName = trimmedCustomer;

      if (overrideItems) {
        order.items = items.map(newItem => ({
          id: newItem.id || ('item_' + crypto.randomUUID()),
          productId: newItem.productId,
          name: newItem.name,
          price: parseFloat(newItem.price) || 0,
          originalPrice: parseFloat(newItem.originalPrice) || parseFloat(newItem.price) || 0,
          discountPercent: parseFloat(newItem.discountPercent) || 0,
          quantity: newItem.quantity || 1,
          notes: newItem.notes || '',
          complements: Array.isArray(newItem.complements) ? newItem.complements : [],
          total: newItem.total !== undefined ? roundAmount(newItem.total) : roundAmount((newItem.quantity || 1) * (newItem.price || 0)),
          addedAt: newItem.addedAt || new Date().toISOString(),
          addedBy: newItem.addedBy || currentUserName
        }));
      } else {
        const sameComplements = (c1, c2) => {
          const a1 = Array.isArray(c1) ? [...c1].sort() : [];
          const a2 = Array.isArray(c2) ? [...c2].sort() : [];
          if (a1.length !== a2.length) return false;
          return a1.every((val, idx) => val === a2[idx]);
        };

        for (const newItem of items) {
          const existing = order.items.find(i => 
            i.productId === newItem.productId && 
            (i.notes || '').trim() === (newItem.notes || '').trim() &&
            sameComplements(i.complements, newItem.complements) &&
            (parseFloat(i.discountPercent) || 0) === (parseFloat(newItem.discountPercent) || 0)
          );
          if (existing) {
            existing.quantity += (newItem.quantity || 1);
            existing.total = roundAmount(existing.quantity * existing.price);
          } else {
            order.items.push({
              id: 'item_' + crypto.randomUUID(),
              productId: newItem.productId,
              name: newItem.name,
              price: parseFloat(newItem.price) || 0,
              originalPrice: parseFloat(newItem.originalPrice) || parseFloat(newItem.price) || 0,
              discountPercent: parseFloat(newItem.discountPercent) || 0,
              quantity: newItem.quantity || 1,
              notes: newItem.notes || '',
              complements: Array.isArray(newItem.complements) ? newItem.complements : [],
              total: newItem.total !== undefined ? roundAmount(newItem.total) : roundAmount((newItem.quantity || 1) * (newItem.price || 0)),
              addedAt: new Date().toISOString(),
              addedBy: currentUserName
            });
          }
        }
      }

      if (notes !== undefined) {
        order.notes = notes ? notes.trim() : '';
      }
      if (discountAmount !== undefined) order.discountAmount = parseFloat(discountAmount) || 0;
      if (extraAmount !== undefined) order.extraAmount = parseFloat(extraAmount) || 0;
      order.updatedAt = new Date().toISOString();

      const subtotal = order.items.reduce((sum, i) => sum + (i.total || (i.price * i.quantity)), 0);
      order.subtotal = roundAmount(subtotal);
      order.total = roundAmount(order.subtotal - (order.discountAmount || 0) + (order.extraAmount || 0));

      if (order.status === 'ready' || order.status === 'delivered') {
        order.status = 'in_prep';
      }
      if (table) {
        syncTableState(table.id);
      }
    } else {
      // Create new independent customer account
      const processedItems = items.map(item => ({
        id: 'item_' + crypto.randomUUID(),
        productId: item.productId,
        name: item.name,
        price: parseFloat(item.price) || 0,
        originalPrice: parseFloat(item.originalPrice) || parseFloat(item.price) || 0,
        discountPercent: parseFloat(item.discountPercent) || 0,
        quantity: item.quantity || 1,
        notes: item.notes || '',
        complements: Array.isArray(item.complements) ? item.complements : [],
        total: item.total !== undefined ? roundAmount(item.total) : roundAmount((item.quantity || 1) * (item.price || 0)),
        addedAt: new Date().toISOString(),
        addedBy: currentUserName
      }));

      const subtotal = processedItems.reduce((sum, i) => sum + i.total, 0);
      const discount = parseFloat(discountAmount) || 0;
      const extra = parseFloat(extraAmount) || 0;
      const total = roundAmount(subtotal - discount + extra);

      let calculatedAccountNumber = accountNumber;
      if (!calculatedAccountNumber && table) {
        const activeTableOrders = (db.data.orders || []).filter(o => 
          o.tableId === table.id && ['new', 'in_prep', 'ready', 'delivered'].includes(o.status)
        );
        calculatedAccountNumber = `CUENTA ${String(activeTableOrders.length + 1).padStart(2, '0')}`;
      } else if (!calculatedAccountNumber) {
        calculatedAccountNumber = 'CUENTA 01';
      }

      order = {
        id: 'ord_' + crypto.randomUUID(),
        orderNumber: 'ORD-' + Math.floor(1000 + Math.random() * 9000),
        accountNumber: calculatedAccountNumber,
        tableId: table ? table.id : null,
        tableName: table ? table.name : 'Barra / Para Llevar',
        tableNumber: table ? table.number : 'Barra',
        customerName: trimmedCustomer || 'Cliente Mostrador',
        waiterId: currentUserId,
        waiterName: currentUserName,
        status: 'new',
        items: processedItems,
        notes: notes ? notes.trim() : '',
        subtotal,
        discountAmount: discount,
        extraAmount: extra,
        total,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };

      if (!db.data.orders) db.data.orders = [];
      db.data.orders.push(order);

      if (table) {
        syncTableState(table.id);
      }
    }

    db.save();
    broadcaster.broadcast('order:created', { order });
    broadcaster.broadcast('order:updated', { order });
    if (table) broadcaster.broadcast('table:updated', { table });

    return res.json({ success: true, order });
  },

  async updateOrderStatus(req, res, body, params) {
    const id = params.id;
    const { status } = body;
    const order = (db.data.orders || []).find(o => o.id === id);
    if (!order) return res.json({ error: 'Pedido no encontrado' }, 404);

    const validStatuses = ['new', 'in_prep', 'ready', 'delivered', 'cancelled'];
    if (!validStatuses.includes(status)) {
      return res.json({ error: 'Estado de pedido no válido' }, 400);
    }

    order.status = status;
    order.updatedAt = new Date().toISOString();

    if (order.tableId) {
      const table = syncTableState(order.tableId);
      if (table) broadcaster.broadcast('table:updated', { table });
    }

    db.save();
    broadcaster.broadcast('order:status_change', { orderId: order.id, status, order });
    return res.json({ success: true, order });
  },

  async updateOrderCustomer(req, res, body, params) {
    const orderId = params.id;
    const { customerName, notes } = body;
    const order = (db.data.orders || []).find(o => o.id === orderId);
    if (!order) return res.json({ error: 'Cuenta no encontrada' }, 404);

    if (customerName) {
      order.customerName = customerName.trim();
    }
    if (notes !== undefined) {
      order.notes = notes.trim();
    }
    order.updatedAt = new Date().toISOString();

    db.save();
    broadcaster.broadcast('order:updated', { order });
    if (order.tableId) {
      const table = (db.data.tables || []).find(t => t.id === order.tableId);
      if (table) broadcaster.broadcast('table:updated', { table });
    }
    return res.json({ success: true, order });
  },

  async transferOrderAccount(req, res, body, params) {
    const orderId = params.id;
    const { targetTableId } = body;
    if (!targetTableId) return res.json({ error: 'Mesa de destino obligatoria' }, 400);

    const order = (db.data.orders || []).find(o => o.id === orderId);
    if (!order) return res.json({ error: 'Cuenta no encontrada' }, 404);

    const oldTableId = order.tableId;
    const oldTable = (db.data.tables || []).find(t => t.id === oldTableId);
    const targetTable = (db.data.tables || []).find(t => t.id === targetTableId);
    if (!targetTable) return res.json({ error: 'Mesa destino no encontrada' }, 404);

    const targetActiveOrders = (db.data.orders || []).filter(o => 
      o.tableId === targetTable.id && o.id !== order.id && ['new', 'in_prep', 'ready', 'delivered'].includes(o.status)
    );
    order.tableId = targetTable.id;
    order.tableName = targetTable.name;
    order.tableNumber = targetTable.number;
    order.accountNumber = `CUENTA ${String(targetActiveOrders.length + 1).padStart(2, '0')}`;
    order.updatedAt = new Date().toISOString();

    if (oldTable) syncTableState(oldTable.id);
    syncTableState(targetTable.id);

    db.save();
    db.logAudit('ORDER_ACCOUNT_TRANSFERRED', req.user ? req.user.userId : 'usr_mesero', req.user ? req.user.name : 'Mesero', {
      orderId: order.id,
      customerName: order.customerName,
      fromTable: oldTable ? oldTable.name : 'N/A',
      toTable: targetTable.name
    });

    broadcaster.broadcast('order:updated', { order });
    if (oldTable) broadcaster.broadcast('table:updated', { table: oldTable });
    broadcaster.broadcast('table:updated', { table: targetTable });

    return res.json({ success: true, message: `Cuenta de ${order.customerName} trasladada a ${targetTable.name}`, order });
  },

  async cancelOrderAccount(req, res, body, params) {
    const orderId = params.id;
    const order = (db.data.orders || []).find(o => o.id === orderId);
    if (!order) return res.json({ error: 'Cuenta no encontrada' }, 404);

    order.status = 'cancelled';
    order.updatedAt = new Date().toISOString();

    if (order.tableId) {
      syncTableState(order.tableId);
    }

    db.save();
    broadcaster.broadcast('order:status_change', { orderId: order.id, status: 'cancelled', order });
    if (order.tableId) {
      const table = (db.data.tables || []).find(t => t.id === order.tableId);
      if (table) broadcaster.broadcast('table:updated', { table });
    }
    return res.json({ success: true, message: 'Cuenta cancelada con éxito' });
  },

  // ================= PAYMENTS & CHECKOUT =================
  async processPayment(req, res, body) {
    const {
      orderId,
      items,
      tableId,
      customerName,
      subtotal,
      discountAmount,
      extraAmount,
      tipPercent,
      tipAmount,
      totalNIO,
      currencyReceived, // NIO, USD, EUR
      exchangeRateUsed,
      receivedAmount,
      changeAmount,
      paymentMethods // [{ method: 'cash'|'revolut'|'wise'|'paypal'|'pos', amountNIO: number, originalAmount?: number, currency?: string }]
    } = body;

    const finalTotalNIO = roundAmount(parseFloat(totalNIO) || 0);
    if (finalTotalNIO <= 0) {
      return res.json({ error: 'El total a pagar debe ser mayor a 0' }, 400);
    }

    if (!paymentMethods || !Array.isArray(paymentMethods) || paymentMethods.length === 0) {
      return res.json({ error: 'Debe especificar al menos un método de pago' }, 400);
    }

    // Verify split payment total sum matches finalTotalNIO (within 0.05 margin for rounding)
    const sumMethodsNIO = roundAmount(paymentMethods.reduce((sum, pm) => sum + (parseFloat(pm.amountNIO) || 0), 0));
    if (Math.abs(sumMethodsNIO - finalTotalNIO) > 0.05) {
      return res.json({
        error: `La suma de métodos de pago (C$${sumMethodsNIO}) no coincide con el total de la cuenta (C$${finalTotalNIO})`
      }, 400);
    }

    const activeShift = getActiveCashShift();
    const cashierName = req.user ? req.user.name : 'Cajero General';
    const cashierId = req.user ? req.user.userId : 'usr_cajero';

    const ticketNumber = getNextTicketNumber();
    const currentRates = {
      USD: db.data.settings.exchangeRates.USD || 36.80,
      EUR: db.data.settings.exchangeRates.EUR || 42.50
    };

    let order = null;
    if (orderId) {
      order = (db.data.orders || []).find(o => o.id === orderId);
    }

    let finalItems = [];
    if (items && Array.isArray(items) && items.length > 0) {
      finalItems = items;
    } else if (order && order.items) {
      finalItems = order.items;
    }

    let table = null;
    const finalTableId = tableId || (order ? order.tableId : null);
    if (finalTableId) {
      table = db.data.tables.find(t => t.id === finalTableId);
    }

    const sale = {
      id: 'sal_' + crypto.randomUUID(),
      ticketNumber,
      orderId: order ? order.id : null,
      tableId: table ? table.id : null,
      tableName: table ? table.name : (order ? order.tableName : 'Venta Rápida'),
      tableNumber: table ? table.number : (order ? order.tableNumber : 'Barra'),
      customerName: customerName || (order ? order.customerName : 'Cliente Mostrador'),
      cashierId,
      cashierName,
      waiterId: order ? order.waiterId : cashierId,
      waiterName: order ? order.waiterName : cashierName,
      shiftId: activeShift ? activeShift.id : null,
      items: finalItems,
      notes: (order && order.notes) ? order.notes : (body.notes || ''),
      subtotal: roundAmount(parseFloat(subtotal) || finalTotalNIO),
      discountAmount: roundAmount(parseFloat(discountAmount) || 0),
      extraAmount: roundAmount(parseFloat(extraAmount) || 0),
      tipPercent: parseFloat(body.tipPercent !== undefined ? body.tipPercent : (db.data.settings.tipPercent || 5)),
      tipAmount: roundAmount(parseFloat(body.tipAmount !== undefined ? body.tipAmount : 0)),
      totalNIO: finalTotalNIO,
      currencyReceived: currencyReceived || 'NIO',
      exchangeRateUsed: parseFloat(exchangeRateUsed) || (currencyReceived === 'USD' ? currentRates.USD : currencyReceived === 'EUR' ? currentRates.EUR : 1),
      receivedAmount: roundAmount(parseFloat(receivedAmount) || finalTotalNIO),
      receivedAmountNIO: roundAmount(parseFloat(body.receivedAmountNIO) || (
        currencyReceived === 'USD' ? ((parseFloat(receivedAmount) || 0) * currentRates.USD) :
        currencyReceived === 'EUR' ? ((parseFloat(receivedAmount) || 0) * currentRates.EUR) :
        (parseFloat(receivedAmount) || finalTotalNIO)
      ) || finalTotalNIO),
      changeAmount: roundAmount(parseFloat(changeAmount) || 0),
      paymentMethods,
      historicalRates: currentRates,
      status: 'paid', // paid, voided
      createdAt: new Date().toISOString()
    };

    if (!db.data.sales) db.data.sales = [];
    db.data.sales.unshift(sale);

    // If order exists, mark paid
    if (order) {
      order.status = 'paid';
      order.saleId = sale.id;
      order.updatedAt = new Date().toISOString();
    }

    // Free or sync table if associated: table is only available when ALL its accounts are closed
    if (table) {
      syncTableState(table.id);
    }

    db.save();
    db.logAudit('PAYMENT_PROCESSED', cashierId, cashierName, {
      ticketNumber,
      totalNIO: finalTotalNIO,
      paymentMethods
    });

    broadcaster.broadcast('sale:completed', { sale });
    if (order) broadcaster.broadcast('order:updated', { order });
    if (table) broadcaster.broadcast('table:updated', { table });
    broadcaster.broadcast('dashboard:refresh', {});

    return res.json({ success: true, sale, ticket: sale });
  },

  // ================= HOSTEL GUESTS & ROOM CONSUMPTIONS =================
  async getGuests(req, res) {
    const guests = db.data.guests || [];
    // Compute current pending balance for each guest and normalize status
    for (const g of guests) {
      if (!g.status) {
        g.status = (g.checkedOut || g.status === 'checked_out') ? 'PAGADA' : 'PENDIENTE';
      }
      if (g.status === 'checked_out') g.status = 'PAGADA';
      if (!g.createdAt) {
        g.createdAt = g.checkInDate ? new Date(g.checkInDate).toISOString() : new Date(0).toISOString();
      }

      const transactions = (db.data.guestTransactions || []).filter(t => t.guestId === g.id && t.status !== 'voided');
      const pendingCharges = transactions.filter(t => t.type === 'charge' && t.status === 'pending');
      const pendingSum = roundAmount(pendingCharges.reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0));

      if (g.status === 'PAGADA' || g.checkedOut) {
        g.balanceNIO = 0;
      } else {
        const totalCharges = transactions.filter(t => t.type === 'charge').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
        const totalPayments = transactions.filter(t => (t.type === 'payment' || t.type === 'checkout') && t.status !== 'reopened').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
        g.balanceNIO = roundAmount(Math.max(0, totalCharges - totalPayments));
      }
    }
    // Sort descending: most recently created account always on top
    guests.sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
    return res.json(guests);
  },

  async createGuest(req, res, body) {
    const { fullName, roomNumber, reservationCode, passportOrId, checkInDate, checkOutDate, notes } = body;
    if (!fullName || !roomNumber) {
      return res.json({ error: 'Nombre de huésped y número de habitación son obligatorios' }, 400);
    }
    const newGuest = {
      id: 'gst_' + crypto.randomUUID(),
      fullName: fullName.trim(),
      roomNumber: roomNumber.trim(),
      reservationCode: reservationCode ? reservationCode.trim() : 'RES-' + Math.floor(1000 + Math.random() * 9000),
      passportOrId: passportOrId ? passportOrId.trim() : '',
      checkInDate: checkInDate || new Date().toISOString().split('T')[0],
      checkOutDate: checkOutDate || '',
      notes: notes ? notes.trim() : '',
      balanceNIO: 0,
      active: true,
      status: 'PENDIENTE',
      checkedOut: false,
      createdAt: new Date().toISOString()
    };
    if (!db.data.guests) db.data.guests = [];
    db.data.guests.unshift(newGuest);
    db.save();
    broadcaster.broadcast('guest:updated', { action: 'create', guest: newGuest });
    return res.json({ success: true, guest: newGuest });
  },

  async updateGuest(req, res, body, params) {
    const id = params.id;
    const guest = (db.data.guests || []).find(g => g.id === id);
    if (!guest) return res.json({ error: 'Huésped no encontrado' }, 404);

    const { fullName, roomNumber, reservationCode, passportOrId, checkInDate, checkOutDate, notes, active } = body;
    if (fullName) guest.fullName = fullName.trim();
    if (roomNumber) guest.roomNumber = roomNumber.trim();
    if (reservationCode) guest.reservationCode = reservationCode.trim();
    if (passportOrId !== undefined) guest.passportOrId = passportOrId.trim();
    if (checkInDate) guest.checkInDate = checkInDate;
    if (checkOutDate !== undefined) guest.checkOutDate = checkOutDate;
    if (notes !== undefined) guest.notes = notes.trim();
    if (active !== undefined) guest.active = !!active;

    db.save();
    broadcaster.broadcast('guest:updated', { action: 'update', guest });
    return res.json({ success: true, guest });
  },

  async chargeToGuest(req, res, body) {
    const { guestId, orderId, items, subtotal, discountAmount, extraAmount, totalNIO, tableId, concept, price, quantity, currency, originalAmount, exchangeRateUsed, notes, consumptionDate } = body;
    if (!guestId) return res.json({ error: 'Debe seleccionar un huésped' }, 400);

    const guest = (db.data.guests || []).find(g => g.id === guestId);
    if (!guest) return res.json({ error: 'Huésped no encontrado' }, 404);

    let calcTotalNIO = parseFloat(totalNIO);
    if (isNaN(calcTotalNIO) || calcTotalNIO <= 0) {
      if (price !== undefined) {
        const qty = parseInt(quantity) || 1;
        const p = parseFloat(price) || 0;
        let unitNIO = p;
        if (currency === 'USD') unitNIO = p * (db.data.settings?.exchangeRates?.USD || 36.80);
        else if (currency === 'EUR') unitNIO = p * (db.data.settings?.exchangeRates?.EUR || 42.50);
        calcTotalNIO = unitNIO * qty;
      }
    }
    const finalTotalNIO = roundAmount(calcTotalNIO || 0);
    if (finalTotalNIO <= 0) {
      return res.json({ error: 'El importe a cargar debe ser mayor a 0' }, 400);
    }

    const currentUserName = req.user ? req.user.name : 'Usuario Sistema';
    const currentUserId = req.user ? req.user.userId : 'usr_system';

    const finalConsumptionDate = (consumptionDate && typeof consumptionDate === 'string' && consumptionDate.trim())
      ? consumptionDate.trim().split('T')[0]
      : new Date().toISOString().split('T')[0];

    let order = null;
    if (orderId) {
      order = (db.data.orders || []).find(o => o.id === orderId);
    }

    let finalItems = [];
    if (items && Array.isArray(items) && items.length > 0) {
      finalItems = items;
    } else if (concept) {
      const qty = parseInt(quantity) || 1;
      const unitPrice = parseFloat(price) || (finalTotalNIO / qty);
      finalItems = [{
        name: concept.trim(),
        quantity: qty,
        price: unitPrice,
        total: finalTotalNIO,
        notes: (notes && !notes.startsWith('Cálculo:') && !/lavander[íi]a|laundry/i.test(concept)) ? notes.trim() : ''
      }];
    } else if (order && order.items) {
      finalItems = order.items;
    } else {
      finalItems = [{
        name: 'Cargo Manual a Cuenta',
        quantity: 1,
        price: finalTotalNIO,
        total: finalTotalNIO,
        notes: notes ? notes.trim() : ''
      }];
    }

    let table = null;
    const finalTableId = tableId || (order ? order.tableId : null);
    if (finalTableId) {
      table = db.data.tables.find(t => t.id === finalTableId);
    }

    const voucherNumber = 'HAB-' + Math.floor(100000 + Math.random() * 900000);
    const createdTransactions = [];

    if (!db.data.guestTransactions) db.data.guestTransactions = [];

    for (const item of finalItems) {
      const qty = Math.max(1, parseInt(item.quantity) || 1);
      const unitPrice = roundAmount(parseFloat(item.price) || (item.total / qty) || (finalTotalNIO / qty) || 0);
      let discPercent = parseFloat(item.discountPercent) || parseFloat(body.discountPercent) || 0;
      let origPrice = parseFloat(item.originalPrice) || parseFloat(body.originalPrice) || 0;

      if (!discPercent && origPrice > unitPrice) {
        discPercent = Math.round(((origPrice - unitPrice) / origPrice) * 100);
      }
      if (discPercent > 0 && (!origPrice || origPrice <= unitPrice)) {
        origPrice = roundAmount(unitPrice / (1 - discPercent / 100));
      }
      if (!origPrice || origPrice < unitPrice) {
        origPrice = unitPrice;
      }
      const discAmount = roundAmount(Math.max(0, origPrice - unitPrice));

      for (let u = 0; u < qty; u++) {
        const itemCreatedAt = item.addedAt || new Date().toISOString();
        const singleTx = {
          id: 'gtx_' + crypto.randomUUID(),
          voucherNumber,
          orderId: order ? order.id : null,
          customerName: order ? order.customerName : (body.customerName || ''),
          waiterName: order ? order.waiterName : (body.waiterName || currentUserName),
          guestId: guest.id,
          guestName: guest.fullName,
          roomNumber: guest.roomNumber,
          reservationCode: guest.reservationCode,
          type: 'charge', // charge to room
          status: 'pending', // pending, paid, voided
          items: [{
            id: (qty === 1 && item.id) ? item.id : ('item_' + crypto.randomUUID()),
            productId: item.productId || null,
            name: item.name,
            price: unitPrice,
            originalPrice: origPrice,
            discountPercent: discPercent,
            discountAmount: discAmount,
            quantity: 1,
            total: unitPrice,
            notes: item.notes || '',
            complements: Array.isArray(item.complements) ? item.complements : []
          }],
          concept: item.name,
          subtotal: origPrice,
          originalPrice: origPrice,
          discountPercent: discPercent,
          discountAmount: discAmount,
          extraAmount: 0,
          amountNIO: unitPrice,
          currency: currency || 'NIO',
          originalAmount: unitPrice,
          exchangeRateUsed: exchangeRateUsed || 1,
          notes: notes ? notes.trim() : (item.notes || ''),
          tableId: table ? table.id : null,
          tableName: table ? table.name : (order ? order.tableName : (body.tableName || 'Recepción / Hostel')),
          registeredById: currentUserId,
          registeredByName: currentUserName,
          consumptionDate: finalConsumptionDate,
          createdAt: itemCreatedAt
        };

        db.data.guestTransactions.unshift(singleTx);
        createdTransactions.push(singleTx);
      }
    }

    // If order was open, mark as charged to room
    if (order) {
      order.status = 'charged_to_room';
      order.guestTransactionId = createdTransactions[0]?.id || null;
      order.guestId = guest.id;
      order.guestName = guest.fullName;
      order.roomNumber = guest.roomNumber;
      order.chargedToRoomAt = new Date().toISOString();
      order.updatedAt = new Date().toISOString();
    }

    // Free or sync table: table is only available when ALL its accounts are closed
    if (table) {
      syncTableState(table.id);
    }

    // Update guest balance
    guest.balanceNIO = roundAmount((guest.balanceNIO || 0) + finalTotalNIO);

    db.save();
    db.logAudit('ROOM_CHARGE_ADDED', currentUserId, currentUserName, {
      guest: guest.fullName,
      room: guest.roomNumber,
      amountNIO: finalTotalNIO,
      voucher: voucherNumber,
      consumptionDate: finalConsumptionDate,
      chargesCount: createdTransactions.length
    });

    const voucherObject = {
      voucherNumber,
      guestId: guest.id,
      guestName: guest.fullName,
      roomNumber: guest.roomNumber,
      reservationCode: guest.reservationCode,
      items: finalItems,
      amountNIO: finalTotalNIO,
      registeredByName: currentUserName,
      waiterName: order ? order.waiterName : (body.waiterName || currentUserName),
      tableName: table ? table.name : (order ? order.tableName : (body.tableName || 'Recepción / Hostel')),
      consumptionDate: finalConsumptionDate,
      createdAt: new Date().toISOString()
    };

    broadcaster.broadcast('guest:updated', { action: 'charge', guest, transactions: createdTransactions });
    if (order) broadcaster.broadcast('order:updated', { order });
    if (table) broadcaster.broadcast('table:updated', { table });

    return res.json({
      success: true,
      transaction: createdTransactions[0],
      transactions: createdTransactions,
      voucher: voucherObject,
      message: `Consumo de C$${finalTotalNIO} agregado a la habitación ${guest.roomNumber} de ${guest.fullName}`
    });
  },

  async getGuestStatement(req, res, body, params) {
    const guestId = params.id;
    const guest = (db.data.guests || []).find(g => g.id === guestId);
    if (!guest) return res.json({ error: 'Huésped no encontrado' }, 404);

    const transactions = (db.data.guestTransactions || []).filter(t => t.guestId === guestId);
    const totalCharges = transactions.filter(t => t.type === 'charge' && t.status !== 'voided').reduce((sum, t) => sum + (t.amountNIO || 0), 0);
    const totalPayments = transactions.filter(t => (t.type === 'payment' || t.type === 'checkout') && t.status !== 'voided' && t.status !== 'reopened').reduce((sum, t) => sum + (t.amountNIO || 0), 0);
    const pendingCharges = transactions.filter(t => t.type === 'charge' && t.status === 'pending').reduce((sum, t) => sum + (t.amountNIO || 0), 0);
    const balanceNIO = (guest.status === 'PAGADA' || guest.checkedOut) ? 0 : roundAmount(Math.max(0, totalCharges - totalPayments));

    return res.json({
      guest,
      transactions,
      summary: {
        totalCharges: roundAmount(totalCharges),
        totalPayments: roundAmount(totalPayments),
        balanceNIO
      }
    });
  },

  async settleGuestAccount(req, res, body, params) {
    const guestId = params.id;
    const guest = (db.data.guests || []).find(g => g.id === guestId);
    if (!guest) return res.json({ error: 'Huésped no encontrado' }, 404);

    const { amountNIO, paymentMethods, currencyReceived, receivedAmount, changeAmount, isCheckOut, idempotencyKey, notes } = body;

    // ================= PARTIAL PAYMENT (ABONO) FLOW =================
    if (!isCheckOut) {
      if (idempotencyKey && Array.isArray(db.data.guestTransactions)) {
        const existingTx = db.data.guestTransactions.find(t => t.idempotencyKey === idempotencyKey && t.guestId === guest.id && t.status !== 'voided');
        if (existingTx) {
          const existingSale = (db.data.sales || []).find(s => s.id === existingTx.saleId || s.guestSettlementId === existingTx.id) || null;
          return res.json({
            success: true,
            duplicate: true,
            guest,
            paymentTx: existingTx,
            abonoReceipt: existingTx,
            saleTicket: existingSale,
            receipt: existingSale,
            message: `Abono ${existingTx.receiptNumber} ya registrado previamente`
          });
        }
      }

      if (guest.status === 'PAGADA' || guest.checkedOut) {
        return res.json({ error: 'La cuenta de este huésped ya se encuentra pagada/liquidada.' }, 400);
      }

      const rawPaymentAmount = roundAmount(parseFloat(amountNIO) || 0);
      if (rawPaymentAmount <= 0) {
        return res.json({ error: 'El importe del abono debe ser mayor a C$ 0.00' }, 400);
      }

      if (!paymentMethods || !Array.isArray(paymentMethods) || paymentMethods.length === 0) {
        return res.json({ error: 'Debe especificar al menos un método de pago' }, 400);
      }

      const activeTxs = (db.data.guestTransactions || []).filter(t => t.guestId === guest.id && t.status !== 'voided');
      const totalCharges = activeTxs.filter(t => t.type === 'charge').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
      const totalPayments = activeTxs.filter(t => (t.type === 'payment' || t.type === 'checkout') && t.status !== 'reopened').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
      const previousBalanceNIO = roundAmount(Math.max(0, totalCharges - totalPayments));

      if (previousBalanceNIO <= 0) {
        return res.json({ error: 'La cuenta del huésped no tiene saldo pendiente por abonar.' }, 400);
      }

      if (rawPaymentAmount > previousBalanceNIO + 0.01) {
        return res.json({
          error: `El abono (C$ ${rawPaymentAmount.toFixed(2)}) no puede superar el saldo pendiente actual (C$ ${previousBalanceNIO.toFixed(2)}).`
        }, 400);
      }

      const appliedPaymentNIO = roundAmount(Math.min(rawPaymentAmount, previousBalanceNIO));
      if (appliedPaymentNIO <= 0) {
        return res.json({ error: 'El importe del abono debe ser mayor a C$ 0.00' }, 400);
      }

      const currentUserName = req.user ? req.user.name : 'Cajero General';
      const currentUserId = req.user ? req.user.userId : 'usr_cajero';
      const activeShift = getActiveCashShift();
      const nowIso = new Date().toISOString();

      // Generate unique Abono receipt number
      let receiptNumber = '';
      do {
        receiptNumber = 'ABN-' + Math.floor(100000 + Math.random() * 900000);
      } while ((db.data.guestTransactions || []).some(t => t.receiptNumber === receiptNumber));

      const currRec = currencyReceived || 'NIO';
      const currentRates = {
        USD: db.data.settings.exchangeRates?.USD || 36.80,
        EUR: db.data.settings.exchangeRates?.EUR || 42.50
      };
      const rateUsed = parseFloat(body.exchangeRateUsed) || (
        currRec === 'USD' ? currentRates.USD :
        currRec === 'EUR' ? currentRates.EUR : 1
      );
      const recAmount = roundAmount(parseFloat(receivedAmount) || appliedPaymentNIO);
      const recAmountNIO = roundAmount(parseFloat(body.receivedAmountNIO) || (
        currRec === 'USD' ? (recAmount * rateUsed) :
        currRec === 'EUR' ? (recAmount * rateUsed) :
        recAmount
      ) || appliedPaymentNIO);
      const chgAmount = roundAmount(Math.max(0, parseFloat(changeAmount) || 0));

      const normalizedMethods = paymentMethods.map(pm => ({
        method: pm.method || 'cash',
        amountNIO: roundAmount(parseFloat(pm.amountNIO) || appliedPaymentNIO),
        currency: pm.currency || (pm.method === 'cash' ? currRec : 'NIO'),
        originalAmount: roundAmount(parseFloat(pm.originalAmount) || (pm.method === 'cash' ? recAmount : appliedPaymentNIO)),
        exchangeRateUsed: parseFloat(pm.exchangeRateUsed) || (pm.method === 'cash' ? rateUsed : 1)
      }));

      if (normalizedMethods.some(pm => pm.method === 'cash') && recAmountNIO < appliedPaymentNIO - 0.01) {
        return res.json({
          error: `El efectivo recibido (C$ ${recAmountNIO.toFixed(2)}) no puede ser menor al importe del abono (C$ ${appliedPaymentNIO.toFixed(2)}).`
        }, 400);
      }

      let newBalanceNIO = roundAmount(Math.max(0, previousBalanceNIO - appliedPaymentNIO));
      const isFullSettlement = newBalanceNIO <= 0.009;
      if (isFullSettlement) newBalanceNIO = 0;

      const accountStatusLabel = isFullSettlement ? 'CUENTA LIQUIDADA' : 'ABONO PARCIAL';
      const saleId = 'sal_' + crypto.randomUUID();
      const ticketNumber = getNextTicketNumber();

      const paymentTx = {
        id: 'gtx_' + crypto.randomUUID(),
        receiptNumber,
        idempotencyKey: idempotencyKey || null,
        saleId,
        ticketNumber,
        guestId: guest.id,
        guestName: guest.fullName,
        roomNumber: guest.roomNumber,
        reservationCode: guest.reservationCode || 'S/N',
        type: 'payment',
        isAbono: true,
        status: 'completed',
        amountNIO: appliedPaymentNIO,
        previousBalanceNIO,
        newBalanceNIO,
        accountStatusLabel,
        paymentMethods: normalizedMethods,
        currencyReceived: currRec,
        exchangeRateUsed: rateUsed,
        receivedAmount: recAmount,
        receivedAmountNIO: recAmountNIO,
        changeAmount: chgAmount,
        historicalRates: currentRates,
        notes: notes ? String(notes).trim() : '',
        shiftId: activeShift ? activeShift.id : null,
        registeredById: currentUserId,
        registeredByName: currentUserName,
        createdAt: nowIso
      };

      if (!db.data.guestTransactions) db.data.guestTransactions = [];
      db.data.guestTransactions.unshift(paymentTx);

      const saleTicket = {
        id: saleId,
        ticketNumber,
        guestSettlementId: paymentTx.id,
        guestId: guest.id,
        guestFullName: guest.fullName,
        guestRoomNumber: guest.roomNumber,
        guestReservationCode: guest.reservationCode || 'S/N',
        abonoReceiptNumber: receiptNumber,
        customerName: `${guest.fullName} (${guest.roomNumber})`,
        tableName: `Hab. ${guest.roomNumber}`,
        cashierId: currentUserId,
        cashierName: currentUserName,
        waiterId: currentUserId,
        waiterName: currentUserName,
        shiftId: activeShift ? activeShift.id : null,
        items: [{
          id: 'item_abono_' + crypto.randomUUID().slice(0, 8),
          name: isFullSettlement
            ? `Liquidación por Abono (${receiptNumber}) - Hab. ${guest.roomNumber}`
            : `Abono Parcial (${receiptNumber}) - Hab. ${guest.roomNumber}`,
          price: appliedPaymentNIO,
          quantity: 1,
          total: appliedPaymentNIO
        }],
        subtotal: appliedPaymentNIO,
        discountAmount: 0,
        extraAmount: 0,
        totalNIO: appliedPaymentNIO,
        previousBalanceNIO,
        newBalanceNIO,
        accountStatusLabel,
        currencyReceived: currRec,
        exchangeRateUsed: rateUsed,
        receivedAmount: recAmount,
        receivedAmountNIO: recAmountNIO,
        changeAmount: chgAmount,
        paymentMethods: normalizedMethods,
        historicalRates: currentRates,
        status: 'paid',
        isHostelSettlement: true,
        isHostelAbono: true,
        guestPaidAccount: isFullSettlement,
        notes: `Abono a cuenta Habitación ${guest.roomNumber} (${receiptNumber}) - ${accountStatusLabel}`,
        createdAt: nowIso
      };

      if (!db.data.sales) db.data.sales = [];
      db.data.sales.unshift(saleTicket);

      guest.balanceNIO = newBalanceNIO;
      if (isFullSettlement) {
        guest.status = 'PAGADA';
        guest.checkedOut = true;
        guest.checkedOutAt = nowIso;
        const pendingCharges = db.data.guestTransactions.filter(t => t.guestId === guest.id && t.type === 'charge' && t.status === 'pending');
        for (const c of pendingCharges) {
          c.status = 'settled';
          c.settledAt = nowIso;
          c.settledBySaleId = saleTicket.id;
        }
      } else {
        guest.status = 'ABONO PARCIAL';
      }

      db.save();
      db.logAudit('HOSTEL_GUEST_ABONO', currentUserId, currentUserName, {
        guestId: guest.id,
        guest: guest.fullName,
        room: guest.roomNumber,
        reservationCode: guest.reservationCode,
        receiptNumber,
        saleTicketNumber: saleTicket.ticketNumber,
        previousBalanceNIO,
        amountNIO: appliedPaymentNIO,
        newBalanceNIO,
        accountStatusLabel,
        paymentMethods: normalizedMethods
      });

      broadcaster.broadcast('guest:updated', { action: 'abono', guest, paymentTx });
      broadcaster.broadcast('sale:completed', { sale: saleTicket });
      broadcaster.broadcast('dashboard:refresh', {});

      return res.json({
        success: true,
        guest,
        paymentTx,
        abonoReceipt: paymentTx,
        saleTicket,
        receipt: saleTicket,
        message: isFullSettlement
          ? `Abono ${receiptNumber} por C$ ${appliedPaymentNIO.toFixed(2)} registrado. Cuenta de ${guest.fullName} LIQUIDADA.`
          : `Abono ${receiptNumber} por C$ ${appliedPaymentNIO.toFixed(2)} aplicado. Nuevo saldo: C$ ${newBalanceNIO.toFixed(2)}`
      });
    }

    const paymentAmount = roundAmount(parseFloat(amountNIO) || 0);
    if (paymentAmount <= 0 && !isCheckOut) {
      return res.json({ error: 'El monto a abonar o liquidar debe ser mayor a 0' }, 400);
    }

    if (paymentAmount > 0 && (!paymentMethods || !Array.isArray(paymentMethods) || paymentMethods.length === 0)) {
      return res.json({ error: 'Debe especificar al menos un método de pago' }, 400);
    }

    const currentUserName = req.user ? req.user.name : 'Cajero General';
    const currentUserId = req.user ? req.user.userId : 'usr_cajero';
    const activeShift = getActiveCashShift();
    const receiptNumber = 'LIQ-' + Math.floor(100000 + Math.random() * 900000);

    const currRec = currencyReceived || 'NIO';
    const currentRates = {
      USD: db.data.settings.exchangeRates?.USD || 36.80,
      EUR: db.data.settings.exchangeRates?.EUR || 42.50
    };
    const rateUsed = parseFloat(body.exchangeRateUsed) || (
      currRec === 'USD' ? currentRates.USD :
      currRec === 'EUR' ? currentRates.EUR : 1
    );
    const recAmount = roundAmount(parseFloat(receivedAmount) || paymentAmount);
    const recAmountNIO = roundAmount(parseFloat(body.receivedAmountNIO) || (
      currRec === 'USD' ? (recAmount * rateUsed) :
      currRec === 'EUR' ? (recAmount * rateUsed) :
      recAmount
    ) || paymentAmount);
    const chgAmount = roundAmount(parseFloat(changeAmount) || 0);

    const paymentTx = {
      id: 'gtx_' + crypto.randomUUID(),
      receiptNumber,
      guestId: guest.id,
      guestName: guest.fullName,
      roomNumber: guest.roomNumber,
      reservationCode: guest.reservationCode,
      type: isCheckOut ? 'checkout' : 'payment', // payment / checkout / settlement
      status: 'completed',
      amountNIO: paymentAmount,
      paymentMethods: paymentMethods || [{ method: 'cash', amountNIO: paymentAmount, currency: currRec, originalAmount: recAmount, exchangeRateUsed: rateUsed }],
      currencyReceived: currRec,
      exchangeRateUsed: rateUsed,
      receivedAmount: recAmount,
      receivedAmountNIO: recAmountNIO,
      changeAmount: chgAmount,
      shiftId: activeShift ? activeShift.id : null,
      registeredById: currentUserId,
      registeredByName: currentUserName,
      createdAt: new Date().toISOString()
    };

    if (!db.data.guestTransactions) db.data.guestTransactions = [];
    db.data.guestTransactions.unshift(paymentTx);

    // Helper to format charge date with day in English: (DD/MM) EnglishDay
    function formatChargeDateWithEnglishDay(dateInput) {
      if (!dateInput) return '';
      let d;
      if (typeof dateInput === 'string' && /^\d{4}-\d{2}-\d{2}/.test(dateInput.trim())) {
        const datePart = dateInput.trim().split('T')[0];
        const parts = datePart.split('-');
        const y = parseInt(parts[0], 10);
        const m = parseInt(parts[1], 10);
        const day = parseInt(parts[2], 10);
        d = new Date(y, m - 1, day, 12, 0, 0);
      } else {
        d = new Date(dateInput);
        if (isNaN(d.getTime())) return '';
      }

      const dayStr = String(d.getDate()).padStart(2, '0');
      const monthStr = String(d.getMonth() + 1).padStart(2, '0');
      const englishDays = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
      const dayName = englishDays[d.getDay()];

      return `(${dayStr}/${monthStr}) ${dayName}`;
    }

    // Collect all pending charges before marking them as settled to detail them in the ticket
    const pendingCharges = (db.data.guestTransactions || []).filter(t => t.guestId === guest.id && t.type === 'charge' && t.status === 'pending');
    
    let settledItems = [];
    for (const c of pendingCharges) {
      const dateFormatted = formatChargeDateWithEnglishDay(c.consumptionDate || c.createdAt);
      const dateSuffix = dateFormatted ? ` ${dateFormatted}` : '';
      if (Array.isArray(c.items) && c.items.length > 0) {
        for (const it of c.items) {
          const rawName = (it.name || '').replace(/\s*\[HAB-[^\]]+\]\s*/gi, ' ').replace(/\s*\(\d{1,2}\/\d{1,2}\)(\s+[A-Za-z]+)?/g, '').trim();
          const itemNotes = (it.notes && !it.notes.startsWith('Cálculo:') && !/lavander[íi]a|laundry/i.test(rawName) && !/lavander[íi]a|laundry/i.test(it.notes)) ? it.notes : '';
          const itPrice = roundAmount(it.price || 0);
          const itQty = it.quantity || 1;
          const itTotal = roundAmount(it.total || (itPrice * itQty));
          let itDiscPercent = parseFloat(it.discountPercent) || parseFloat(c.discountPercent) || 0;
          let itOrigPrice = parseFloat(it.originalPrice) || parseFloat(c.originalPrice) || 0;

          if (!itDiscPercent && itOrigPrice > itPrice) {
            itDiscPercent = Math.round(((itOrigPrice - itPrice) / itOrigPrice) * 100);
          }
          if (itDiscPercent > 0 && (!itOrigPrice || itOrigPrice <= itPrice)) {
            itOrigPrice = roundAmount(itPrice / (1 - itDiscPercent / 100));
          }
          if (!itOrigPrice || itOrigPrice < itPrice) {
            itOrigPrice = itPrice;
          }
          const itDiscountAmount = roundAmount(Math.max(0, (itOrigPrice - itPrice) * itQty));

          settledItems.push({
            id: it.id || ('it_' + crypto.randomUUID().slice(0, 8)),
            productId: it.productId || null,
            name: `${rawName}${dateSuffix}`,
            price: itPrice,
            originalPrice: itOrigPrice,
            discountPercent: itDiscPercent,
            discountAmount: itDiscountAmount,
            quantity: itQty,
            total: itTotal,
            notes: itemNotes,
            complements: Array.isArray(it.complements) ? it.complements : []
          });
        }
      } else {
        const rawName = (c.concept || c.description || 'Consumo Hostel').replace(/\s*\[HAB-[^\]]+\]\s*/gi, ' ').replace(/\s*\(\d{1,2}\/\d{1,2}\)(\s+[A-Za-z]+)?/g, '').trim();
        const chargeNotes = (c.notes && !c.notes.startsWith('Cálculo:') && !/lavander[íi]a|laundry/i.test(rawName) && !/lavander[íi]a|laundry/i.test(c.notes)) ? c.notes : '';
        const cPrice = roundAmount(c.amountNIO || 0);
        let cDiscPercent = parseFloat(c.discountPercent) || 0;
        let cOrigPrice = parseFloat(c.originalPrice) || 0;
        if (!cDiscPercent && cOrigPrice > cPrice) {
          cDiscPercent = Math.round(((cOrigPrice - cPrice) / cOrigPrice) * 100);
        }
        if (cDiscPercent > 0 && (!cOrigPrice || cOrigPrice <= cPrice)) {
          cOrigPrice = roundAmount(cPrice / (1 - cDiscPercent / 100));
        }
        if (!cOrigPrice || cOrigPrice < cPrice) {
          cOrigPrice = cPrice;
        }
        const cDiscountAmount = roundAmount(Math.max(0, cOrigPrice - cPrice));

        settledItems.push({
          id: 'it_' + crypto.randomUUID().slice(0, 8),
          name: `${rawName}${dateSuffix}`,
          price: cPrice,
          originalPrice: cOrigPrice,
          discountPercent: cDiscPercent,
          discountAmount: cDiscountAmount,
          quantity: 1,
          total: cPrice,
          notes: chargeNotes
        });
      }
    }

    if (settledItems.length === 0) {
      settledItems.push({
        id: 'item_settlement',
        name: isCheckOut ? `Liquidación de Check Out - Hab. ${guest.roomNumber}` : `Liquidación de Cuenta Hostel - Hab. ${guest.roomNumber}`,
        price: paymentAmount,
        quantity: 1,
        total: paymentAmount
      });
    }

    const itemsNetSum = roundAmount(settledItems.reduce((acc, it) => acc + (it.total || 0), 0));
    const itemsGrossSum = roundAmount(settledItems.reduce((acc, it) => {
      const orig = (it.originalPrice && it.originalPrice > it.price) ? it.originalPrice : it.price;
      return acc + (orig * (it.quantity || 1));
    }, 0));
    const itemsDiscounts = roundAmount(Math.max(0, itemsGrossSum - itemsNetSum));

    let subtotal = itemsGrossSum > itemsNetSum ? itemsGrossSum : itemsNetSum;
    let discountAmount = itemsDiscounts;
    let extraAmount = 0;

    if (paymentAmount < itemsNetSum) {
      // Partial payment (abono)
      discountAmount = roundAmount(discountAmount + (itemsNetSum - paymentAmount));
    } else if (paymentAmount > itemsNetSum) {
      extraAmount = roundAmount(paymentAmount - itemsNetSum);
    }

    // Also record in sales history as a settled sale ticket so it shows in daily revenue and cash reports
    const lastReopen = (guest.reopenHistory && guest.reopenHistory.length > 0) ? guest.reopenHistory[guest.reopenHistory.length - 1] : null;

    const saleTicket = {
      id: 'sal_' + crypto.randomUUID(),
      ticketNumber: getNextTicketNumber(),
      guestSettlementId: paymentTx.id,
      guestId: guest.id,
      customerName: `${guest.fullName} (${guest.roomNumber})`,
      cashierId: currentUserId,
      cashierName: currentUserName,
      waiterId: currentUserId,
      waiterName: currentUserName,
      shiftId: activeShift ? activeShift.id : null,
      items: settledItems,
      subtotal,
      discountAmount,
      extraAmount,
      totalNIO: paymentAmount,
      currencyReceived: currRec,
      exchangeRateUsed: rateUsed,
      receivedAmount: recAmount,
      receivedAmountNIO: recAmountNIO,
      changeAmount: chgAmount,
      paymentMethods: paymentMethods || [{ method: 'cash', amountNIO: paymentAmount, currency: currRec, originalAmount: recAmount, exchangeRateUsed: rateUsed }],
      historicalRates: currentRates,
      status: 'paid',
      isHostelSettlement: true,
      reopenedFromSaleId: lastReopen ? lastReopen.previousSaleId : null,
      reopenedFromTicketNumber: lastReopen ? lastReopen.previousTicketNumber : null,
      notes: isCheckOut 
        ? `Check Out & Liquidación Habitación ${guest.roomNumber}${lastReopen ? ` (Reliquidación de ${lastReopen.previousTicketNumber})` : ''}` 
        : `Liquidación de cuenta Habitación ${guest.roomNumber}`,
      createdAt: new Date().toISOString()
    };

    if (!db.data.sales) db.data.sales = [];
    if (paymentAmount > 0) {
      db.data.sales.unshift(saleTicket);
    }

    // Update guest balance and status
    guest.balanceNIO = roundAmount(Math.max(0, (guest.balanceNIO || 0) - paymentAmount));
    if (isCheckOut) {
      guest.checkedOut = true;
      guest.checkedOutAt = new Date().toISOString();
      guest.status = 'PAGADA';
      guest.balanceNIO = 0;
    }

    if (lastReopen && isCheckOut) {
      lastReopen.newSaleId = saleTicket.id;
      lastReopen.newTicketNumber = saleTicket.ticketNumber;
      lastReopen.newPaymentAmountNIO = paymentAmount;
      lastReopen.newPaidAt = saleTicket.createdAt;
      lastReopen.newPaymentMethods = saleTicket.paymentMethods;
    }

    // Mark previous pending charges as paid/settled only when checking out
    if (isCheckOut) {
      for (const c of pendingCharges) {
        c.status = 'settled';
        c.settledAt = new Date().toISOString();
        c.settledBySaleId = saleTicket.id;
      }
    }

    db.save();
    db.logAudit('HOSTEL_ACCOUNT_SETTLED', currentUserId, currentUserName, {
      guest: guest.fullName,
      room: guest.roomNumber,
      amountNIO: paymentAmount,
      receiptNumber,
      saleTicketNumber: saleTicket.ticketNumber,
      isCheckOut: !!isCheckOut,
      reopenedFromTicketNumber: lastReopen ? lastReopen.previousTicketNumber : null
    });

    broadcaster.broadcast('guest:updated', { action: 'settle', guest, paymentTx, isCheckOut });
    if (paymentAmount > 0) {
      broadcaster.broadcast('sale:completed', { sale: saleTicket });
    }
    broadcaster.broadcast('dashboard:refresh', {});

    return res.json({
      success: true,
      paymentTx,
      saleTicket,
      receipt: saleTicket,
      message: isCheckOut 
        ? `Check Out completado y cuenta de ${guest.fullName} liquidada con éxito` 
        : `Abono de C$${paymentAmount} aplicado con éxito a la cuenta de ${guest.fullName}`
    });
  },

  // Update a guest consumption/charge from Check Out / settlement
  async updateGuestCharge(req, res, body, params) {
    const chargeId = params.chargeId || params.id;
    if (!chargeId) return res.json({ error: 'ID de cargo no especificado' }, 400);

    const transaction = (db.data.guestTransactions || []).find(t => t.id === chargeId);
    if (!transaction) return res.json({ error: 'Consumo o cargo no encontrado' }, 404);

    const { name, quantity, amountNIO, originalPrice, discountPercent } = body;
    const cleanName = (name || '').trim();
    if (!cleanName) {
      return res.json({ error: 'El nombre del producto o servicio es obligatorio' }, 400);
    }

    const qty = Math.max(1, parseInt(quantity) || 1);
    const newAmountNIO = roundAmount(parseFloat(amountNIO) || 0);
    if (newAmountNIO <= 0) {
      return res.json({ error: 'El importe en córdobas debe ser mayor a 0' }, 400);
    }

    let discPercent = parseFloat(discountPercent) || 0;
    let origPrice = parseFloat(originalPrice) || 0;
    if (!discPercent && origPrice > newAmountNIO) {
      discPercent = Math.round(((origPrice - newAmountNIO) / origPrice) * 100);
    }
    if (discPercent > 0 && (!origPrice || origPrice <= newAmountNIO)) {
      origPrice = roundAmount(newAmountNIO / (1 - discPercent / 100));
    }
    if (!origPrice || origPrice < newAmountNIO) {
      origPrice = newAmountNIO;
    }
    const discAmount = roundAmount(Math.max(0, origPrice - newAmountNIO));

    const currentUserName = req.user ? req.user.name : 'Usuario Sistema';
    const currentUserId = req.user ? req.user.userId : 'usr_system';

    const oldAmountNIO = transaction.amountNIO;
    const oldDesc = (transaction.items && transaction.items.length)
      ? transaction.items.map(it => `${it.quantity}x ${it.name}`).join(', ')
      : (transaction.concept || '');

    // Record audit history inside transaction
    if (!transaction.auditHistory) transaction.auditHistory = [];
    transaction.auditHistory.push({
      action: 'edit',
      timestamp: new Date().toISOString(),
      userId: currentUserId,
      userName: currentUserName,
      previous: {
        concept: transaction.concept,
        amountNIO: oldAmountNIO,
        items: JSON.parse(JSON.stringify(transaction.items || []))
      },
      updated: {
        name: cleanName,
        quantity: qty,
        amountNIO: newAmountNIO,
        originalPrice: origPrice,
        discountPercent: discPercent
      }
    });

    // Update transaction fields
    transaction.concept = cleanName;
    transaction.amountNIO = newAmountNIO;
    transaction.subtotal = origPrice;
    transaction.originalPrice = origPrice;
    transaction.discountPercent = discPercent;
    transaction.discountAmount = discAmount;
    transaction.originalAmount = newAmountNIO;
    transaction.currency = 'NIO';
    transaction.exchangeRateUsed = 1;
    transaction.items = [{
      id: transaction.items?.[0]?.id || ('it_' + crypto.randomUUID().slice(0, 8)),
      name: cleanName,
      quantity: qty,
      price: roundAmount(newAmountNIO / qty),
      originalPrice: roundAmount(origPrice / qty),
      discountPercent: discPercent,
      discountAmount: roundAmount(discAmount / qty),
      total: newAmountNIO,
      notes: transaction.notes || ''
    }];
    transaction.updatedAt = new Date().toISOString();
    transaction.updatedById = currentUserId;
    transaction.updatedByName = currentUserName;

    // Recalculate guest balance
    const guest = (db.data.guests || []).find(g => g.id === transaction.guestId);
    if (guest) {
      const transactions = (db.data.guestTransactions || []).filter(t => t.guestId === guest.id && t.status !== 'voided');
      const totalCharges = transactions.filter(t => t.type === 'charge').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
      const totalPayments = transactions.filter(t => (t.type === 'payment' || t.type === 'checkout') && t.status !== 'reopened').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
      guest.balanceNIO = (guest.status === 'PAGADA' || guest.checkedOut) ? 0 : roundAmount(Math.max(0, totalCharges - totalPayments));
    }

    db.save();

    db.logAudit('GUEST_CHARGE_UPDATED', currentUserId, currentUserName, {
      guestId: transaction.guestId,
      guestName: transaction.guestName,
      roomNumber: transaction.roomNumber,
      reservationCode: transaction.reservationCode,
      chargeId: transaction.id,
      voucherNumber: transaction.voucherNumber,
      oldDesc,
      oldAmountNIO,
      newName: cleanName,
      quantity: qty,
      newAmountNIO
    });

    broadcaster.broadcast('guest:updated', { action: 'charge_updated', guest, transaction });

    return res.json({
      success: true,
      transaction,
      guest,
      message: 'Consumo actualizado correctamente'
    });
  },

  // Delete a guest consumption/charge from Check Out / settlement
  async deleteGuestCharge(req, res, body, params) {
    const chargeId = params.chargeId || params.id;
    if (!chargeId) return res.json({ error: 'ID de cargo no especificado' }, 400);

    const transaction = (db.data.guestTransactions || []).find(t => t.id === chargeId);
    if (!transaction) return res.json({ error: 'Consumo o cargo no encontrado' }, 404);

    const currentUserName = req.user ? req.user.name : 'Usuario Sistema';
    const currentUserId = req.user ? req.user.userId : 'usr_system';

    const desc = (transaction.items && transaction.items.length)
      ? transaction.items.map(it => `${it.quantity}x ${it.name}`).join(', ')
      : (transaction.concept || 'Consumo Hostel');

    // Mark as voided to preserve traceability and prevent reappearing
    transaction.status = 'voided';
    transaction.voidedAt = new Date().toISOString();
    transaction.voidedById = currentUserId;
    transaction.voidedByName = currentUserName;
    transaction.voidReason = body?.reason || 'Eliminado de la liquidación de Check Out';

    // If there was a linked restaurant order, mark it as voided
    const linkedOrder = (db.data.orders || []).find(o => o.guestTransactionId === transaction.id);
    if (linkedOrder) {
      linkedOrder.status = 'voided';
      linkedOrder.voidReason = 'Cargo a habitación eliminado de la liquidación de huésped';
      linkedOrder.updatedAt = new Date().toISOString();
    }

    // Recalculate guest balance
    const guest = (db.data.guests || []).find(g => g.id === transaction.guestId);
    if (guest) {
      const transactions = (db.data.guestTransactions || []).filter(t => t.guestId === guest.id && t.status !== 'voided');
      const totalCharges = transactions.filter(t => t.type === 'charge').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
      const totalPayments = transactions.filter(t => (t.type === 'payment' || t.type === 'checkout') && t.status !== 'reopened').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
      guest.balanceNIO = (guest.status === 'PAGADA' || guest.checkedOut) ? 0 : roundAmount(Math.max(0, totalCharges - totalPayments));
    }

    db.save();

    db.logAudit('GUEST_CHARGE_DELETED', currentUserId, currentUserName, {
      guestId: transaction.guestId,
      guestName: transaction.guestName,
      roomNumber: transaction.roomNumber,
      reservationCode: transaction.reservationCode,
      chargeId: transaction.id,
      voucherNumber: transaction.voucherNumber,
      amountNIO: transaction.amountNIO,
      description: desc
    });

    broadcaster.broadcast('guest:updated', { action: 'charge_deleted', guest, chargeId: transaction.id });

    return res.json({
      success: true,
      message: 'Consumo eliminado de la liquidación exitosamente',
      guest,
      chargeId: transaction.id
    });
  },

  // ================= TOURS & ACTIVITIES CATALOG =================
  async getTours(req, res) {
    if (!db.data.tours || !Array.isArray(db.data.tours) || db.data.tours.length === 0) {
      db.data.tours = [
        { id: 'tour_maderas', name: 'Tour Maderas', priceNIO: 990, createdAt: new Date().toISOString() },
        { id: 'tour_concepcion', name: 'Tour Concepción', priceNIO: 1100, createdAt: new Date().toISOString() }
      ];
      db.save();
    }
    return res.json(db.data.tours);
  },

  async createTour(req, res, body) {
    const { name, priceNIO } = body;
    if (!name || !name.trim()) {
      return res.json({ error: 'El nombre del tour es requerido' }, 400);
    }
    const price = roundAmount(parseFloat(priceNIO) || 0);
    if (price <= 0) {
      return res.json({ error: 'El precio del tour debe ser mayor a 0' }, 400);
    }

    if (!db.data.tours) db.data.tours = [];
    const newTour = {
      id: 'tour_' + crypto.randomUUID(),
      name: name.trim(),
      priceNIO: price,
      createdAt: new Date().toISOString()
    };
    db.data.tours.push(newTour);
    db.save();
    broadcaster.broadcast('tours:updated', { tours: db.data.tours });
    return res.json({ success: true, tour: newTour, tours: db.data.tours, message: 'Tour agregado con éxito' });
  },

  async updateTour(req, res, body, params) {
    const id = params.id;
    const { name, priceNIO } = body;
    if (!db.data.tours) db.data.tours = [];
    const tour = db.data.tours.find(t => t.id === id);
    if (!tour) return res.json({ error: 'Tour no encontrado' }, 404);

    if (name && name.trim()) {
      tour.name = name.trim();
    }
    if (priceNIO !== undefined) {
      const price = roundAmount(parseFloat(priceNIO) || 0);
      if (price <= 0) return res.json({ error: 'El precio del tour debe ser mayor a 0' }, 400);
      tour.priceNIO = price;
    }
    tour.updatedAt = new Date().toISOString();
    db.save();
    broadcaster.broadcast('tours:updated', { tours: db.data.tours });
    return res.json({ success: true, tour, tours: db.data.tours, message: 'Tour actualizado con éxito' });
  },

  async deleteTour(req, res, body, params) {
    const id = params.id;
    if (!db.data.tours) db.data.tours = [];
    const index = db.data.tours.findIndex(t => t.id === id);
    if (index === -1) return res.json({ error: 'Tour no encontrado' }, 404);

    const deleted = db.data.tours.splice(index, 1)[0];
    db.save();
    broadcaster.broadcast('tours:updated', { tours: db.data.tours });
    return res.json({ success: true, deleted, tours: db.data.tours, message: 'Tour eliminado con éxito' });
  },

  // ================= SALES HISTORY & VOIDING =================
  async getSales(req, res, query) {
    let sales = db.data.sales || [];

    if (query) {
      if (query.date) {
        sales = sales.filter(s => s.createdAt.startsWith(query.date));
      }
      if (query.status) {
        sales = sales.filter(s => s.status === query.status);
      }
      if (query.cashierId) {
        sales = sales.filter(s => s.cashierId === query.cashierId);
      }
      if (query.ticketNumber) {
        const q = query.ticketNumber.toLowerCase();
        sales = sales.filter(s => s.ticketNumber && s.ticketNumber.toLowerCase().includes(q));
      }
    }

    return res.json(sales);
  },

  async getSale(req, res, body, params) {
    const id = params.id;
    const sale = (db.data.sales || []).find(s => s.id === id || s.ticketNumber === id);
    if (!sale) return res.json({ error: 'Venta no encontrada' }, 404);
    return res.json(sale);
  },

  async voidSale(req, res, body, params) {
    const id = params.id;
    const { reason } = body;
    if (!reason || !reason.trim()) {
      return res.json({ error: 'El motivo de anulación es obligatorio' }, 400);
    }

    const sale = (db.data.sales || []).find(s => s.id === id);
    if (!sale) return res.json({ error: 'Venta no encontrada' }, 404);
    if (sale.status === 'voided') {
      return res.json({ error: 'Esta venta ya se encuentra anulada' }, 400);
    }

    sale.status = 'voided';
    sale.voidReason = reason.trim();
    sale.voidedAt = new Date().toISOString();
    sale.voidedById = req.user ? req.user.userId : 'usr_admin';
    sale.voidedByName = req.user ? req.user.name : 'Administrador';

    if (sale.isHostelAbono && sale.guestSettlementId) {
      const paymentTx = (db.data.guestTransactions || []).find(t => t.id === sale.guestSettlementId);
      if (paymentTx) {
        paymentTx.status = 'voided';
        paymentTx.voidedAt = sale.voidedAt;
        paymentTx.voidedById = sale.voidedById;
        paymentTx.voidedByName = sale.voidedByName;
        paymentTx.voidReason = sale.voidReason;
      }
      const guest = (db.data.guests || []).find(g => g.id === sale.guestId);
      if (guest) {
        if (sale.guestPaidAccount) {
          const settledByThis = (db.data.guestTransactions || []).filter(t => t.guestId === guest.id && t.type === 'charge' && t.settledBySaleId === sale.id);
          for (const ch of settledByThis) {
            ch.status = 'pending';
            delete ch.settledAt;
            delete ch.settledBySaleId;
          }
          guest.checkedOut = false;
          delete guest.checkedOutAt;
        }
        const activeTxs = (db.data.guestTransactions || []).filter(t => t.guestId === guest.id && t.status !== 'voided');
        const totalCharges = activeTxs.filter(t => t.type === 'charge').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
        const totalPayments = activeTxs.filter(t => (t.type === 'payment' || t.type === 'checkout') && t.status !== 'reopened').reduce((sum, t) => sum + (parseFloat(t.amountNIO) || 0), 0);
        guest.balanceNIO = roundAmount(Math.max(0, totalCharges - totalPayments));
        if (!guest.checkedOut) {
          guest.status = totalPayments > 0 ? 'ABONO PARCIAL' : 'PENDIENTE';
        }
        broadcaster.broadcast('guest:updated', { action: 'abono_voided', guest });
      }
    }

    db.save();
    db.logAudit('SALE_VOIDED', sale.voidedById, sale.voidedByName, {
      ticketNumber: sale.ticketNumber,
      totalNIO: sale.totalNIO,
      reason
    });

    broadcaster.broadcast('sale:voided', { sale });
    broadcaster.broadcast('dashboard:refresh', {});
    return res.json({ success: true, message: `Venta ${sale.ticketNumber} anulada correctamente`, sale });
  },

  // ================= REABRIR CUENTA DE HUÉSPED =================
  async reopenGuestAccount(req, res, body, params) {
    const saleId = params.id;
    const sale = (db.data.sales || []).find(s => s.id === saleId || s.ticketNumber === saleId);
    if (!sale) return res.json({ error: 'Venta no encontrada' }, 404);

    if (sale.status === 'voided') {
      return res.json({ error: 'No se puede reabrir una venta que ha sido anulada' }, 400);
    }
    if (sale.status === 'reopened') {
      return res.json({ error: 'Esta cuenta ya ha sido reabierta previamente' }, 400);
    }

    // Identificar al huésped original
    let guest = null;
    if (sale.guestId) {
      guest = (db.data.guests || []).find(g => g.id === sale.guestId);
    }
    if (!guest && sale.guestSettlementId) {
      const ptx = (db.data.guestTransactions || []).find(t => t.id === sale.guestSettlementId);
      if (ptx && ptx.guestId) {
        guest = (db.data.guests || []).find(g => g.id === ptx.guestId);
      }
    }
    if (!guest && sale.customerName) {
      const namePart = sale.customerName.split('(')[0].trim().toLowerCase();
      guest = (db.data.guests || []).find(g => g.fullName.toLowerCase() === namePart);
    }

    if (!guest) {
      return res.json({ error: 'No se encontró la cuenta original del huésped asociada a esta venta' }, 404);
    }

    const currentUserId = req.user ? req.user.userId : 'usr_admin';
    const currentUserName = req.user ? req.user.name : 'Administrador';
    const reopenedAt = new Date().toISOString();

    if (!db.data.guestTransactions) db.data.guestTransactions = [];

    // 1. Recuperar consumos y cargos asociados a este huésped
    let chargesToRestore = db.data.guestTransactions.filter(t =>
      t.guestId === guest.id &&
      t.type === 'charge' &&
      (t.settledBySaleId === sale.id || t.status === 'settled')
    );

    // Si no existen cargos individuales en transacciones, reconstruirlos a partir de sale.items
    if (chargesToRestore.length === 0 && Array.isArray(sale.items) && sale.items.length > 0) {
      for (const item of sale.items) {
        const restoredCharge = {
          id: 'gtx_' + crypto.randomUUID(),
          voucherNumber: sale.ticketNumber,
          guestId: guest.id,
          guestName: guest.fullName,
          roomNumber: guest.roomNumber,
          reservationCode: guest.reservationCode || '',
          type: 'charge',
          status: 'pending',
          items: [{
            id: item.id || ('it_' + crypto.randomUUID().slice(0, 8)),
            name: item.name || 'Consumo Hostel',
            price: roundAmount(item.price || item.total || 0),
            originalPrice: roundAmount(item.originalPrice || item.price || item.total || 0),
            discountPercent: parseFloat(item.discountPercent) || 0,
            discountAmount: roundAmount(item.discountAmount || 0),
            quantity: item.quantity || 1,
            total: roundAmount(item.total || (item.price * (item.quantity || 1))),
            notes: item.notes || ''
          }],
          amountNIO: roundAmount(item.total || 0),
          originalPrice: roundAmount(item.originalPrice || item.price || item.total || 0),
          discountPercent: parseFloat(item.discountPercent) || 0,
          discountAmount: roundAmount(item.discountAmount || 0),
          concept: item.name || 'Consumo Hostel',
          currency: 'NIO',
          originalAmount: roundAmount(item.total || 0),
          exchangeRateUsed: 1,
          notes: item.notes || `Recuperado de venta ${sale.ticketNumber}`,
          registeredById: currentUserId,
          registeredByName: currentUserName,
          createdAt: sale.createdAt || reopenedAt
        };
        db.data.guestTransactions.push(restoredCharge);
        chargesToRestore.push(restoredCharge);
      }
    } else {
      // Revertir estado a pendiente
      for (const c of chargesToRestore) {
        c.status = 'pending';
      }
    }

    // Actualizar transacciones de liquidación previas a 'reopened'
    const checkoutTxs = db.data.guestTransactions.filter(t =>
      t.guestId === guest.id &&
      (t.type === 'checkout' || t.id === sale.guestSettlementId) &&
      t.status === 'completed'
    );
    for (const ctx of checkoutTxs) {
      ctx.status = 'reopened';
      ctx.reopenedAt = reopenedAt;
    }

    // 2. Recalcular el saldo pendiente del huésped
    const pendingCharges = db.data.guestTransactions.filter(t => t.guestId === guest.id && t.type === 'charge' && t.status === 'pending');
    guest.balanceNIO = roundAmount(pendingCharges.reduce((sum, c) => sum + (parseFloat(c.amountNIO) || 0), 0));

    // 3. Cambiar estado del huésped a REABIERTA para que vuelva a Cuentas de Huéspedes
    guest.status = 'REABIERTA';
    guest.checkedOut = false;
    guest.active = true;

    // 4. Preservar trazabilidad del pago anterior y de la reapertura
    if (!guest.reopenHistory) guest.reopenHistory = [];
    guest.reopenHistory.push({
      reopenedAt,
      reopenedById: currentUserId,
      reopenedByName: currentUserName,
      previousSaleId: sale.id,
      previousTicketNumber: sale.ticketNumber,
      previousPaidAt: sale.createdAt,
      previousTotalNIO: sale.totalNIO,
      previousPaymentMethods: sale.paymentMethods,
      previousCurrencyReceived: sale.currencyReceived,
      previousReceivedAmount: sale.receivedAmount
    });

    // 5. Actualizar estado de la venta en el historial a 'reopened' (sin borrarla ni sobrescribirla)
    sale.status = 'reopened';
    sale.reopened = true;
    sale.reopenedAt = reopenedAt;
    sale.reopenedById = currentUserId;
    sale.reopenedByName = currentUserName;
    sale.reopenedGuestId = guest.id;

    db.save();

    // 6. Registro de auditoría
    db.logAudit('GUEST_ACCOUNT_REOPENED', currentUserId, currentUserName, {
      ticketNumber: sale.ticketNumber,
      guestId: guest.id,
      guestName: guest.fullName,
      roomNumber: guest.roomNumber,
      amountNIO: sale.totalNIO,
      recoveredChargesCount: chargesToRestore.length
    });

    broadcaster.broadcast('guest:updated', { action: 'reopen', guest });
    broadcaster.broadcast('sales:updated', { sale });
    broadcaster.broadcast('dashboard:refresh', {});

    return res.json({
      success: true,
      message: `Cuenta de ${guest.fullName} (${guest.roomNumber}) reabierta exitosamente. Ya está disponible en Cuentas de Huéspedes.`,
      guest,
      sale
    });
  },

  // ================= CASH REGISTER CONTROL =================
  async getCashStatus(req, res) {
    const activeShift = getActiveCashShift();
    if (!activeShift) {
      return res.json({ hasActiveShift: false, shift: null });
    }

    // Calculate totals for this shift
    const movements = (db.data.cashMovements || []).filter(m => m.shiftId === activeShift.id);
    const sales = (db.data.sales || []).filter(s => s.shiftId === activeShift.id && s.status !== 'voided');

    let totalCashNIO = activeShift.initialCashNIO || 0;
    let totalCashUSD = activeShift.initialCashUSD || 0;
    let totalCashEUR = activeShift.initialCashEUR || 0;

    let totalElectronicNIO = 0;
    const electronicBreakdown = {
      pos: 0,
      revolut: 0,
      wise: 0,
      paypal: 0
    };

    let totalCashSalesNIO = 0;

    // Process movements
    for (const m of movements) {
      const factor = m.type === 'in' ? 1 : -1;
      if (m.currency === 'USD') totalCashUSD += (m.amount * factor);
      else if (m.currency === 'EUR') totalCashEUR += (m.amount * factor);
      else totalCashNIO += (m.amount * factor);
    }

    // Process sales
    for (const s of sales) {
      if (s.paymentMethods && Array.isArray(s.paymentMethods)) {
        for (const pm of s.paymentMethods) {
          if (pm.method === 'cash') {
            if (pm.currency === 'USD') {
              totalCashUSD += (pm.originalAmount || s.receivedAmount || 0);
              if (s.changeAmount > 0) totalCashNIO -= (s.changeAmount || 0);
            } else if (pm.currency === 'EUR') {
              totalCashEUR += (pm.originalAmount || s.receivedAmount || 0);
              if (s.changeAmount > 0) totalCashNIO -= (s.changeAmount || 0);
            } else {
              totalCashNIO += (pm.amountNIO || 0);
            }
            totalCashSalesNIO += (pm.amountNIO || 0);
          } else {
            totalElectronicNIO += (pm.amountNIO || 0);
            if (electronicBreakdown[pm.method] !== undefined) {
              electronicBreakdown[pm.method] += (pm.amountNIO || 0);
            } else {
              electronicBreakdown[pm.method] = (pm.amountNIO || 0);
            }
          }
        }
      }
    }

    return res.json({
      hasActiveShift: true,
      shift: activeShift,
      expected: {
        cashNIO: roundAmount(totalCashNIO),
        cashUSD: roundAmount(totalCashUSD),
        cashEUR: roundAmount(totalCashEUR),
        cashSalesNIO: roundAmount(totalCashSalesNIO),
        electronicNIO: roundAmount(totalElectronicNIO),
        electronicBreakdown
      },
      movements
    });
  },

  async openCashShift(req, res, body) {
    const existing = getActiveCashShift();
    if (existing) {
      return res.json({ error: 'Ya existe una caja abierta en este momento', shift: existing }, 400);
    }

    const initialCashNIO = parseFloat(body.initialCashNIO || body.initialNIO) || 0;
    const initialCashUSD = parseFloat(body.initialCashUSD || body.initialUSD) || 0;
    const initialCashEUR = parseFloat(body.initialCashEUR || body.initialEUR) || 0;
    const notes = body.notes;
    const currentUserName = req.user ? req.user.name : 'Cajero General';
    const currentUserId = req.user ? req.user.userId : 'usr_cajero';

    const newShift = {
      id: 'shf_' + crypto.randomUUID(),
      shiftNumber: 'CAJA-' + Math.floor(1000 + Math.random() * 9000),
      cashierId: currentUserId,
      cashierName: currentUserName,
      openedAt: new Date().toISOString(),
      closedAt: null,
      status: 'open', // open, closed
      initialCashNIO,
      initialCashUSD,
      initialCashEUR,
      notes: notes ? notes.trim() : ''
    };

    if (!db.data.cashShifts) db.data.cashShifts = [];
    db.data.cashShifts.unshift(newShift);

    db.save();
    db.logAudit('CASH_OPEN', currentUserId, currentUserName, { shift: newShift });
    broadcaster.broadcast('cash:opened', { shift: newShift });
    return res.json({ success: true, shift: newShift, message: 'Caja abierta con éxito' });
  },

  async recordCashMovement(req, res, body) {
    const activeShift = getActiveCashShift();
    if (!activeShift) {
      return res.json({ error: 'No hay ninguna caja abierta. Debe abrir caja antes de registrar movimientos.' }, 400);
    }

    const { type, amount, currency, reason, category } = body; // type: 'in' | 'out'
    if (!type || !amount || !reason) {
      return res.json({ error: 'Tipo (entrada/salida), monto y motivo son obligatorios' }, 400);
    }

    const currentUserName = req.user ? req.user.name : 'Cajero General';
    const currentUserId = req.user ? req.user.userId : 'usr_cajero';

    const movement = {
      id: 'mov_' + crypto.randomUUID(),
      shiftId: activeShift.id,
      type: type === 'in' ? 'in' : 'out',
      amount: parseFloat(amount) || 0,
      currency: currency || 'NIO', // NIO, USD, EUR
      category: category || (type === 'in' ? 'Sencillo/Cambio' : 'Gasto General'),
      reason: reason.trim(),
      registeredById: currentUserId,
      registeredByName: currentUserName,
      createdAt: new Date().toISOString()
    };

    if (!db.data.cashMovements) db.data.cashMovements = [];
    db.data.cashMovements.unshift(movement);

    db.save();
    db.logAudit('CASH_MOVEMENT', currentUserId, currentUserName, { movement });
    broadcaster.broadcast('cash:movement', { movement });
    return res.json({ success: true, movement });
  },

  async closeCashShift(req, res, body) {
    const activeShift = getActiveCashShift();
    if (!activeShift) {
      return res.json({ error: 'No hay ninguna caja abierta para cerrar.' }, 400);
    }

    const { countedNIO, countedUSD, countedEUR, closeNotes } = body;
    const currentUserName = req.user ? req.user.name : 'Cajero General';
    const currentUserId = req.user ? req.user.userId : 'usr_cajero';

    // Compute expected numbers
    const movements = (db.data.cashMovements || []).filter(m => m.shiftId === activeShift.id);
    const sales = (db.data.sales || []).filter(s => s.shiftId === activeShift.id && s.status !== 'voided');

    let expectedNIO = activeShift.initialCashNIO || 0;
    let expectedUSD = activeShift.initialCashUSD || 0;
    let expectedEUR = activeShift.initialCashEUR || 0;
    let totalElectronicNIO = 0;
    const electronicBreakdown = { pos: 0, revolut: 0, wise: 0, paypal: 0 };

    for (const m of movements) {
      const factor = m.type === 'in' ? 1 : -1;
      if (m.currency === 'USD') expectedUSD += (m.amount * factor);
      else if (m.currency === 'EUR') expectedEUR += (m.amount * factor);
      else expectedNIO += (m.amount * factor);
    }

    for (const s of sales) {
      if (s.paymentMethods) {
        for (const pm of s.paymentMethods) {
          if (pm.method === 'cash') {
            if (pm.currency === 'USD') expectedUSD += (pm.originalAmount || 0);
            else if (pm.currency === 'EUR') expectedEUR += (pm.originalAmount || 0);
            else expectedNIO += (pm.amountNIO || 0);
          } else {
            totalElectronicNIO += (pm.amountNIO || 0);
            if (electronicBreakdown[pm.method] !== undefined) {
              electronicBreakdown[pm.method] += (pm.amountNIO || 0);
            } else {
              electronicBreakdown[pm.method] = (pm.amountNIO || 0);
            }
          }
        }
      }
    }

    const finalCountedNIO = parseFloat(countedNIO) || 0;
    const finalCountedUSD = parseFloat(countedUSD) || 0;
    const finalCountedEUR = parseFloat(countedEUR) || 0;

    const diffNIO = roundAmount(finalCountedNIO - expectedNIO);
    const diffUSD = roundAmount(finalCountedUSD - expectedUSD);
    const diffEUR = roundAmount(finalCountedEUR - expectedEUR);

    activeShift.status = 'closed';
    activeShift.closedAt = new Date().toISOString();
    activeShift.closedById = currentUserId;
    activeShift.closedByName = currentUserName;
    activeShift.closeNotes = closeNotes ? closeNotes.trim() : '';

    activeShift.closingSummary = {
      expectedNIO: roundAmount(expectedNIO),
      expectedUSD: roundAmount(expectedUSD),
      expectedEUR: roundAmount(expectedEUR),
      countedNIO: roundAmount(finalCountedNIO),
      countedUSD: roundAmount(finalCountedUSD),
      countedEUR: roundAmount(finalCountedEUR),
      diffNIO,
      diffUSD,
      diffEUR,
      electronicNIO: roundAmount(totalElectronicNIO),
      electronicBreakdown,
      salesCount: sales.length
    };

    db.save();
    db.logAudit('CASH_CLOSE', currentUserId, currentUserName, { summary: activeShift.closingSummary });
    broadcaster.broadcast('cash:closed', { shift: activeShift });
    return res.json({ success: true, shift: activeShift, report: activeShift });
  },

  async getCashHistory(req, res) {
    const shifts = db.data.cashShifts || [];
    return res.json(shifts);
  },

  // ================= USERS MANAGEMENT =================
  async getUsers(req, res) {
    const roles = db.data.roles || [];
    const users = (db.data.users || []).map(u => {
      const roleObj = roles.find(r => r.key === u.role || r.id === u.role);
      return {
        id: u.id,
        username: u.username,
        name: u.name,
        role: u.role,
        roleName: roleObj ? roleObj.name : u.role.toUpperCase(),
        pin: u.pin,
        active: u.active,
        customPermissions: u.customPermissions || null,
        hasCustomPermissions: Array.isArray(u.customPermissions) && u.customPermissions.length > 0,
        effectivePermissions: getEffectivePermissions(u, roles),
        createdAt: u.createdAt
      };
    });
    return res.json(users);
  },

  async createUser(req, res, body) {
    const { username, name, password, pin, role, customPermissions, active } = body;
    if (!username || !password || !role) {
      return res.json({ error: 'Usuario, contraseña y rol son obligatorios' }, 400);
    }
    const exists = db.data.users.find(u => u.username.toLowerCase() === username.toLowerCase());
    if (exists) {
      return res.json({ error: 'El nombre de usuario ya está registrado' }, 400);
    }

    const newUser = {
      id: 'usr_' + crypto.randomUUID(),
      username: username.trim(),
      name: name ? name.trim() : username.trim(),
      password: hashPassword(password),
      pin: pin ? String(pin).trim() : '0000',
      role: role.toLowerCase(),
      customPermissions: Array.isArray(customPermissions) ? customPermissions : null,
      active: active !== undefined ? !!active : true,
      createdAt: new Date().toISOString()
    };

    db.data.users.push(newUser);
    db.save();
    db.logAudit('USER_CREATE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { user: newUser.username, role: newUser.role });
    return res.json({ success: true, user: newUser });
  },

  async updateUser(req, res, body, params) {
    const id = params.id;
    const user = db.data.users.find(u => u.id === id);
    if (!user) return res.json({ error: 'Usuario no encontrado' }, 404);

    const { name, password, pin, role, customPermissions, active } = body;
    if (id === 'usr_admin') {
      if (active === false) return res.json({ error: 'No se puede desactivar el administrador principal' }, 400);
      if (role && role !== 'admin') return res.json({ error: 'No se puede cambiar el rol del administrador principal' }, 400);
    }

    if (name) user.name = name.trim();
    if (password) user.password = hashPassword(password);
    if (pin) user.pin = String(pin).trim();
    if (role) user.role = role.toLowerCase();
    if (customPermissions !== undefined) {
      user.customPermissions = Array.isArray(customPermissions) ? customPermissions : null;
    }
    if (active !== undefined) user.active = !!active;

    db.save();
    db.logAudit('USER_UPDATE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { user: user.username, role: user.role });
    return res.json({ success: true, user });
  },

  async deleteUser(req, res, body, params) {
    const id = params.id;
    if (id === 'usr_admin') {
      return res.json({ error: 'No se puede eliminar el administrador principal' }, 400);
    }
    if (req.user && req.user.userId === id) {
      return res.json({ error: 'No puede eliminar su propio usuario mientras tiene sesión iniciada' }, 400);
    }
    const index = db.data.users.findIndex(u => u.id === id);
    if (index === -1) return res.json({ error: 'Usuario no encontrado' }, 404);

    const deleted = db.data.users.splice(index, 1)[0];
    db.save();
    db.logAudit('USER_DELETE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { user: deleted.username });
    return res.json({ success: true, message: 'Usuario eliminado' });
  },

  // ================= ROLES MANAGEMENT =================
  async getRoles(req, res) {
    if (!db.data.roles || !Array.isArray(db.data.roles) || db.data.roles.length === 0) {
      db.data.roles = getDefaultRoles();
      db.save();
    }
    const roles = db.data.roles.map(r => ({
      ...r,
      userCount: (db.data.users || []).filter(u => u.role === r.key || u.role === r.id).length
    }));
    return res.json(roles);
  },

  async createRole(req, res, body) {
    const { name, description, permissions } = body;
    if (!name || !name.trim()) {
      return res.json({ error: 'El nombre del rol es obligatorio' }, 400);
    }
    const cleanName = name.trim();
    const key = cleanName.toLowerCase().replace(/[^a-z0-9]/g, '_');
    const exists = (db.data.roles || []).find(r => r.key === key || r.name.toLowerCase() === cleanName.toLowerCase());
    if (exists) {
      return res.json({ error: 'Ya existe un rol con ese nombre' }, 400);
    }

    const newRole = {
      id: 'role_' + crypto.randomUUID(),
      key,
      name: cleanName,
      description: description ? description.trim() : '',
      permissions: Array.isArray(permissions) ? permissions : ['tables'],
      isSystem: false
    };

    if (!db.data.roles) db.data.roles = [];
    db.data.roles.push(newRole);
    db.save();
    db.logAudit('ROLE_CREATE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { role: newRole.name });
    return res.json({ success: true, role: newRole });
  },

  async updateRole(req, res, body, params) {
    const id = params.id;
    if (!db.data.roles) db.data.roles = [];
    const role = db.data.roles.find(r => r.id === id || r.key === id);
    if (!role) return res.json({ error: 'Rol no encontrado' }, 404);

    const { name, description, permissions } = body;
    if (name) role.name = name.trim();
    if (description !== undefined) role.description = description.trim();
    if (Array.isArray(permissions)) {
      if (role.key === 'admin' && !permissions.includes('users')) {
        permissions.push('users');
      }
      role.permissions = permissions;
    }

    db.save();
    db.logAudit('ROLE_UPDATE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { role: role.name, permissions: role.permissions });
    return res.json({ success: true, role });
  },

  async deleteRole(req, res, body, params) {
    const id = params.id;
    if (!db.data.roles) db.data.roles = [];
    const index = db.data.roles.findIndex(r => r.id === id || r.key === id);
    if (index === -1) return res.json({ error: 'Rol no encontrado' }, 404);

    const role = db.data.roles[index];
    if (role.isSystem) {
      return res.json({ error: 'No se pueden eliminar los roles predeterminados del sistema' }, 400);
    }
    const hasUsers = (db.data.users || []).some(u => u.role === role.key || u.role === role.id);
    if (hasUsers) {
      return res.json({ error: 'No se puede eliminar el rol: hay usuarios asignados a él. Reasigne esos usuarios primero.' }, 400);
    }

    const deleted = db.data.roles.splice(index, 1)[0];
    db.save();
    db.logAudit('ROLE_DELETE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { role: deleted.name });
    return res.json({ success: true, message: 'Rol eliminado' });
  },

  // ================= USER ACCESS LOGS =================
  async getUserAccessLogs(req, res) {
    const logs = (db.data.userAccessLogs || []).slice(0, 150);
    return res.json(logs);
  },

  // ================= SETTINGS & BACKUPS =================
  async getSettings(req, res) {
    return res.json(db.data.settings);
  },

  async updateSettings(req, res, body) {
    const {
      businessName,
      ticketHeader,
      address,
      phone,
      exchangeRates,
      decimals,
      roundingRule,
      ticketWidth,
      autoPrintTicket,
      footerMessage,
      wifiPassword
    } = body;

    const s = db.data.settings;
    if (businessName) s.businessName = businessName.trim();
    if (ticketHeader) s.ticketHeader = ticketHeader.trim();
    if (address !== undefined) s.address = address.trim();
    if (phone !== undefined) s.phone = phone.trim();
    if (exchangeRates) {
      if (exchangeRates.USD) s.exchangeRates.USD = parseFloat(exchangeRates.USD);
      if (exchangeRates.EUR) s.exchangeRates.EUR = parseFloat(exchangeRates.EUR);
    }
    if (decimals !== undefined) s.decimals = parseInt(decimals);
    if (roundingRule) s.roundingRule = roundingRule;
    if (body.tipPercent !== undefined) s.tipPercent = Math.max(0, parseFloat(body.tipPercent) || 0);
    if (ticketWidth) s.ticketWidth = ticketWidth;
    if (autoPrintTicket !== undefined) s.autoPrintTicket = !!autoPrintTicket;
    if (footerMessage !== undefined) s.footerMessage = footerMessage.trim();
    if (wifiPassword !== undefined) s.wifiPassword = wifiPassword.trim();
    if (body.laundryExtraBlockPrice !== undefined) {
      s.laundryExtraBlockPrice = Math.max(0, parseFloat(body.laundryExtraBlockPrice) || 0);
    }
    s.laundryBaseBlockPrice = 95; // Regla 1: El precio base siempre será de C$95 para el primer bloque de hasta 10 libras

    db.save();
    broadcaster.broadcast('settings:updated', { settings: s });
    db.logAudit('SETTINGS_UPDATE', req.user ? req.user.userId : 'system', req.user ? req.user.username : 'system', { settings: s });
    return res.json({ success: true, settings: s });
  },

  async getBackup(req, res) {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Content-Disposition': `attachment; filename="backup_mango_campestre_${Date.now()}.json"`
    });
    return res.end(JSON.stringify(db.data, null, 2));
  },

  async restoreBackup(req, res, body) {
    try {
      db.restore(JSON.stringify(body));
      broadcaster.broadcast('system:restore', {});
      return res.json({ success: true, message: 'Base de datos restaurada exitosamente' });
    } catch (err) {
      return res.json({ error: 'Error al restaurar: ' + err.message }, 400);
    }
  },

  // ================= AUDIT LOGS =================
  async getAuditLogs(req, res) {
    return res.json(db.data.auditLogs || []);
  }
};

module.exports = { router };
