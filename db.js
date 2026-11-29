const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const BACKUPS_DIR = path.join(DATA_DIR, 'backups');
const DB_FILE = path.join(DATA_DIR, 'database.json');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}
if (!fs.existsSync(BACKUPS_DIR)) {
  fs.mkdirSync(BACKUPS_DIR, { recursive: true });
}

// Password hashing helpers
function hashPassword(password, salt = null) {
  if (!salt) {
    salt = crypto.randomBytes(16).toString('hex');
  }
  const hash = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, originalHash] = storedHash.split(':');
  const checkHash = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512').toString('hex');
  return checkHash === originalHash;
}

function getDefaultRoles() {
  return [
    {
      id: 'role_admin',
      key: 'admin',
      name: 'Administrador',
      description: 'Acceso total y completo a todas las funciones y configuraciones del sistema.',
      permissions: [
        'dashboard', 'pos', 'tablet', 'kitchen',
        'guests', 'cash', 'sales', 'products', 'categories',
        'users', 'settings'
      ],
      isSystem: true
    },
    {
      id: 'role_mesero',
      key: 'mesero',
      name: 'Mesero / Restaurante Tablet',
      description: 'Atención exclusiva de mesas y comandas desde tableta.',
      permissions: [
        'tablet'
      ],
      isSystem: true
    },
    {
      id: 'role_cajero',
      key: 'cajero',
      name: 'Cajero',
      description: 'Punto de venta, cobros, arqueo de caja e historial de ventas.',
      permissions: [
        'pos', 'cash', 'sales', 'guests'
      ],
      isSystem: true
    },
    {
      id: 'role_supervisor',
      key: 'supervisor',
      name: 'Supervisor',
      description: 'Supervisión de operaciones, consultas de caja y reportes.',
      permissions: [
        'dashboard', 'pos', 'tablet', 'guests', 'cash', 'sales'
      ],
      isSystem: false
    },
    {
      id: 'role_cocina',
      key: 'cocina',
      name: 'Cocina / Bar (KDS)',
      description: 'Pantalla de preparación de comandas en tiempo real.',
      permissions: [
        'kitchen'
      ],
      isSystem: true
    }
  ];
}

function getEffectivePermissions(user, roles) {
  if (!user) return [];
  if (user.customPermissions && Array.isArray(user.customPermissions)) {
    return user.customPermissions;
  }
  const roleObj = (roles || []).find(r => r.key === user.role || r.id === user.role);
  if (roleObj && Array.isArray(roleObj.permissions)) {
    return roleObj.permissions;
  }
  if (user.role === 'admin') {
    return [
      'dashboard', 'pos', 'tablet', 'kitchen', 'tables',
      'guests', 'cash', 'sales', 'products', 'categories',
      'users', 'settings'
    ];
  }
  if (user.role === 'mesero') {
    return ['tables'];
  }
  if (user.role === 'cajero') {
    return ['pos', 'cash', 'sales', 'guests'];
  }
  if (user.role === 'cocina') {
    return ['kitchen'];
  }
  return ['tables'];
}

// Initial default state
function getDefaultData() {
  const adminPassword = hashPassword('admin123');
  const cajeroPassword = hashPassword('cajero123');
  const meseroPassword = hashPassword('mesero123');
  const cocinaPassword = hashPassword('cocina123');

  return {
    version: 1,
    settings: {
      businessName: 'MANGO CAMPESTRE',
      ticketHeader: 'MANGO CAMPESTRE',
      address: 'Calle Real, Frente a la Plaza Central, Granada/San Juan del Sur, Nicaragua',
      phone: '+505 8888-9999',
      primaryCurrency: 'NIO',
      primaryCurrencySymbol: 'C$',
      exchangeRates: {
        USD: 36.80,
        EUR: 42.50
      },
      decimals: 2,
      roundingRule: 'round', // round, ceil, floor
      ticketWidth: '80mm',
      tipPercent: 5, // 80mm or 58mm
      autoPrintTicket: false,
      footerMessage: '¡Gracias por su visita a Mango Campestre! Vuelva pronto.',
      wifiPassword: 'mangocampestrewifi',
      laundryBaseBlockPrice: 95,
      laundryExtraBlockPrice: 95
    },
    users: [
      {
        id: 'usr_admin',
        username: 'admin',
        name: 'Administrador General',
        password: adminPassword,
        pin: '9999',
        role: 'admin', // admin, cajero, mesero, cocina
        active: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'usr_cajero',
        username: 'cajero',
        name: 'Carlos Cajero',
        password: cajeroPassword,
        pin: '1234',
        role: 'cajero',
        active: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'usr_mesero',
        username: 'mesero',
        name: 'María Mesera',
        password: meseroPassword,
        pin: '5678',
        role: 'mesero',
        active: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'usr_cocina',
        username: 'cocina',
        name: 'Chef / Barra',
        password: cocinaPassword,
        pin: '0000',
        role: 'cocina',
        active: true,
        createdAt: new Date().toISOString()
      }
    ],
    categories: [
      {
        id: 'cat_desayunos',
        name: 'Desayunos',
        icon: '🍳',
        color: '#f59e0b',
        order: 1,
        active: true
      },
      {
        id: 'cat_platos',
        name: 'Almuerzos & Cenas',
        icon: '🍔',
        color: '#ef4444',
        order: 2,
        active: true
      },
      {
        id: 'cat_snacks',
        name: 'Snacks & Tapas',
        icon: '🍟',
        color: '#10b981',
        order: 3,
        active: true
      },
      {
        id: 'cat_cocteles',
        name: 'Tragos & Cócteles',
        icon: '🍹',
        color: '#8b5cf6',
        order: 4,
        active: true
      },
      {
        id: 'cat_cervezas',
        name: 'Cervezas',
        icon: '🍺',
        color: '#06b6d4',
        order: 5,
        active: true
      },
      {
        id: 'cat_bebidas',
        name: 'Bebidas Sin Alcohol',
        icon: '🥤',
        color: '#3b82f6',
        order: 6,
        active: true
      },
      {
        id: 'cat_postres',
        name: 'Postres & Café',
        icon: '☕',
        color: '#d97706',
        order: 7,
        active: true
      }
    ],
    products: [
      {
        id: 'prod_desayuno_tipico',
        name: 'Desayuno Típico Nica',
        categoryId: 'cat_desayunos',
        price: 180,
        description: 'Gallo pinto fresco, dos huevos al gusto, queso frito, plátano maduro frito, crema y tortilla caliente.',
        image: 'https://images.unsplash.com/photo-1533089860892-a7c6f0a88666?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_pancakes',
        name: 'Pancakes de la Casa con Fruta',
        categoryId: 'cat_desayunos',
        price: 195,
        description: 'Torre de 3 panqueques esponjosos con banano, fresas, miel de maple orgánica y mantequilla.',
        image: 'https://images.unsplash.com/photo-1528207776546-365bb710ee93?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_burrito_desayuno',
        name: 'Burrito Hostelero',
        categoryId: 'cat_desayunos',
        price: 210,
        description: 'Tortilla de harina gigante rellena de huevo revuelto, frijoles refritos, queso derretido, tocino y aguacate.',
        image: 'https://images.unsplash.com/photo-1626700051175-6818013e1d4f?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_burger_urraca',
        name: 'Hamburguesa Urraca Loca',
        categoryId: 'cat_platos',
        price: 320,
        description: 'Carne artesanal de 200g, queso cheddar fundido, tocino crujiente, cebolla caramelizada, lechuga, tomate y salsa especial de la casa. Incluye papas fritas.',
        image: 'https://images.unsplash.com/photo-1568901346375-23c9450c58cd?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_tacos_pescado',
        name: 'Tacos de Pescado Caribeño',
        categoryId: 'cat_platos',
        price: 280,
        description: 'Tres tacos de pescado fresco empanizado o a la plancha, ensalada de repollo morado con aderezo de cilantro y pico de gallo.',
        image: 'https://images.unsplash.com/photo-1551504734-5ee1c4a1479b?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_ceviche_mixto',
        name: 'Ceviche Mixto Hostel',
        categoryId: 'cat_platos',
        price: 310,
        description: 'Pescado fresco y camarones marinados en limón criollo con cebolla morada, chiltoma, culantro y chips de plátano.',
        image: 'https://images.unsplash.com/photo-1535400255456-984241443b29?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_nachos_locos',
        name: 'Nachos Locos para Compartir',
        categoryId: 'cat_snacks',
        price: 260,
        description: 'Totopos crujientes cubiertos de frijoles molidos, queso fundido abundante, guacamole casero, jalapeños y crema.',
        image: 'https://images.unsplash.com/photo-1513456852971-30c0b8199d4d?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_alitas_bbq',
        name: 'Alitas BBQ / Bufalo (8 uds)',
        categoryId: 'cat_snacks',
        price: 275,
        description: 'Alitas de pollo marinadas y bañadas en salsa BBQ ahumada o búfalo picante, servidas con palitos de apio y aderezo ranch.',
        image: 'https://images.unsplash.com/photo-1567620832903-9fc6debc209f?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_macua',
        name: 'El Macuá (Cóctel Nacional)',
        categoryId: 'cat_cocteles',
        price: 180,
        description: 'Ron Flor de Caña 4 años, jugo de guayaba, jugo de naranja fresca, jugo de limón y toque de jarabe de azúcar.',
        image: 'https://images.unsplash.com/photo-1514362545857-3bc16c4c7d1b?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_mojito_clasico',
        name: 'Mojito Cubano con Flor de Caña',
        categoryId: 'cat_cocteles',
        price: 190,
        description: 'Hierbabuena fresca machacada con azúcar morena, jugo de limón, Ron Flor de Caña y soda helada.',
        image: 'https://images.unsplash.com/photo-1551024709-8f23befc6f87?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_margarita',
        name: 'Margarita Pasión Frozen',
        categoryId: 'cat_cocteles',
        price: 200,
        description: 'Tequila, triple sec, pulpa de maracuyá natural, escarchado con sal marina o chile tajín.',
        image: 'https://images.unsplash.com/photo-1544145945-f90425340c7e?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_cerveza_tona',
        name: 'Cerveza Toña 350ml',
        categoryId: 'cat_cervezas',
        price: 85,
        description: 'La cerveza nacional de Nicaragua, suave, refrescante y bien fría.',
        image: 'https://images.unsplash.com/photo-1608270586620-248524c67de9?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_cerveza_victoria',
        name: 'Cerveza Victoria Clásica',
        categoryId: 'cat_cervezas',
        price: 85,
        description: 'Cerveza rubia nicaragüense con cuerpo balanceado.',
        image: 'https://images.unsplash.com/photo-1608270586620-248524c67de9?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_smoothie_tropical',
        name: 'Smoothie Tropical (Mango/Maracuyá)',
        categoryId: 'cat_bebidas',
        price: 110,
        description: 'Frutas naturales licuadas con hielo y leche de coco o agua.',
        image: 'https://images.unsplash.com/photo-1505252585461-04db1eb84625?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_coca_cola',
        name: 'Gaseosa Coca-Cola 350ml',
        categoryId: 'cat_bebidas',
        price: 60,
        description: 'Coca-Cola clásica bien fría en botella.',
        image: 'https://images.unsplash.com/photo-1622483767028-3f66f32aef97?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_cafe_expresso',
        name: 'Café Espresso Orgánico de Matagalpa',
        categoryId: 'cat_postres',
        price: 65,
        description: 'Café nicaragüense de altura cosechado en fincas ecológicas de Matagalpa.',
        image: 'https://images.unsplash.com/photo-1514432324607-a09d9b4aefdd?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      },
      {
        id: 'prod_brownie_helado',
        name: 'Brownie Caliente con Helado de Vainilla',
        categoryId: 'cat_postres',
        price: 140,
        description: 'Brownie de chocolate oscuro recién horneado con bola de helado y sirope de chocolate.',
        image: 'https://images.unsplash.com/photo-1606313564200-e75d5e30476c?w=400&auto=format&fit=crop&q=80',
        available: true,
        createdAt: new Date().toISOString()
      }
    ],
    tables: [
      { id: 'tbl_1', number: '1', name: 'Mesa 1', zone: 'Salón', capacity: 4, status: 'available', currentOrderId: null },
      { id: 'tbl_2', number: '2', name: 'Mesa 2', zone: 'Salón', capacity: 4, status: 'available', currentOrderId: null },
      { id: 'tbl_3', number: '3', name: 'Mesa 3', zone: 'Salón', capacity: 6, status: 'available', currentOrderId: null },
      { id: 'tbl_4', number: '4', name: 'Mesa 4', zone: 'Terraza', capacity: 4, status: 'available', currentOrderId: null },
      { id: 'tbl_5', number: '5', name: 'Mesa 5', zone: 'Terraza', capacity: 4, status: 'available', currentOrderId: null },
      { id: 'tbl_6', number: '6', name: 'Mesa 6 (Piscina)', zone: 'Piscina', capacity: 4, status: 'available', currentOrderId: null },
      { id: 'tbl_7', number: '7', name: 'Mesa 7 (Piscina)', zone: 'Piscina', capacity: 6, status: 'available', currentOrderId: null },
      { id: 'tbl_8', number: 'B1', name: 'Barra 1', zone: 'Bar', capacity: 2, status: 'available', currentOrderId: null },
      { id: 'tbl_9', number: 'B2', name: 'Barra 2', zone: 'Bar', capacity: 2, status: 'available', currentOrderId: null }
    ],
    guests: [
      {
        id: 'gst_1',
        fullName: 'Lucas Dupont',
        roomNumber: 'Hab. 102',
        reservationCode: 'RES-9410',
        passportOrId: 'FR-8829102',
        checkInDate: new Date(Date.now() - 2 * 86400000).toISOString().split('T')[0],
        checkOutDate: new Date(Date.now() + 3 * 86400000).toISOString().split('T')[0],
        notes: 'Huésped de Francia, prefiere pagos en EUR al final.',
        balanceNIO: 0,
        active: true
      },
      {
        id: 'gst_2',
        fullName: 'Sarah Jenkins',
        roomNumber: 'Dorm 4 Cama A',
        reservationCode: 'RES-9415',
        passportOrId: 'US-5541992',
        checkInDate: new Date(Date.now() - 1 * 86400000).toISOString().split('T')[0],
        checkOutDate: new Date(Date.now() + 4 * 86400000).toISOString().split('T')[0],
        notes: 'Estadía semanal para surf.',
        balanceNIO: 0,
        active: true
      },
      {
        id: 'gst_3',
        fullName: 'Matteo Rossi',
        roomNumber: 'Hab. 201 (Privada)',
        reservationCode: 'RES-9422',
        passportOrId: 'IT-4491200',
        checkInDate: new Date().toISOString().split('T')[0],
        checkOutDate: new Date(Date.now() + 5 * 86400000).toISOString().split('T')[0],
        notes: 'Habitación privada frente al jardín.',
        balanceNIO: 0,
        active: true
      }
    ],
    orders: [], // active and closed orders
    sales: [], // completed paid sales with tickets
    guestTransactions: [], // room consumption charges and payments
    cashShifts: [], // register shifts (open/close)
    cashMovements: [], // in/out cash ledger
    auditLogs: [],
    roles: getDefaultRoles(),
    userAccessLogs: [],
    tours: [
      { id: 'tour_maderas', name: 'Tour Maderas', priceNIO: 990, createdAt: new Date().toISOString() },
      { id: 'tour_concepcion', name: 'Tour Concepción', priceNIO: 1100, createdAt: new Date().toISOString() }
    ]
  };
}

class Database {
  constructor() {
    this.data = null;
    this.init();
  }

  init() {
    if (fs.existsSync(DB_FILE)) {
      try {
        const raw = fs.readFileSync(DB_FILE, 'utf8');
        this.data = JSON.parse(raw);
        if (!this.data.roles || !Array.isArray(this.data.roles) || this.data.roles.length === 0) {
          this.data.roles = getDefaultRoles();
          this.save();
        }
        if (!this.data.userAccessLogs) {
          this.data.userAccessLogs = [];
          this.save();
        }
        if (!this.data.tours || !Array.isArray(this.data.tours) || this.data.tours.length === 0) {
          this.data.tours = [
            { id: 'tour_maderas', name: 'Tour Maderas', priceNIO: 990, createdAt: new Date().toISOString() },
            { id: 'tour_concepcion', name: 'Tour Concepción', priceNIO: 1100, createdAt: new Date().toISOString() }
          ];
          this.save();
        }
        if (!this.data.settings) this.data.settings = {};
        if (this.data.settings.laundryBaseBlockPrice === undefined) {
          this.data.settings.laundryBaseBlockPrice = 95;
          this.save();
        }
        if (this.data.settings.laundryExtraBlockPrice === undefined) {
          this.data.settings.laundryExtraBlockPrice = 95;
          this.save();
        }
        this.normalizePendingGuestCharges();
      } catch (err) {
        console.error('Error reading existing database, creating backup and new one:', err);
        const backupPath = path.join(BACKUPS_DIR, `corrupt_backup_${Date.now()}.json`);
        try { fs.copyFileSync(DB_FILE, backupPath); } catch (e) {}
        this.data = getDefaultData();
        this.save();
      }
    } else {
      this.data = getDefaultData();
      this.save();
    }
  }

  // Ensures every pending consumption charge is stored as an individual 1-unit record
  normalizePendingGuestCharges() {
    if (!this.data.guestTransactions || !Array.isArray(this.data.guestTransactions)) return;

    let modified = false;
    const newTransactions = [];

    for (const t of this.data.guestTransactions) {
      if (t.type === 'charge' && t.status === 'pending') {
        const items = (Array.isArray(t.items) && t.items.length > 0) ? t.items : [{
          id: 'it_' + crypto.randomUUID().slice(0, 8),
          name: t.concept || 'Consumo Hostel',
          price: t.amountNIO || 0,
          quantity: 1,
          total: t.amountNIO || 0
        }];

        const needsSplit = items.length > 1 || items.some(i => (parseInt(i.quantity) || 1) > 1) || (parseInt(t.quantity) || 1) > 1;
        if (needsSplit) {
          modified = true;
          for (const it of items) {
            const qty = Math.max(1, parseInt(it.quantity) || 1);
            const uPrice = Math.round(((parseFloat(it.price) || (it.total / qty) || (t.amountNIO / qty) || 0)) * 100) / 100;
            for (let u = 0; u < qty; u++) {
              newTransactions.push({
                ...t,
                id: 'gtx_' + crypto.randomUUID(),
                items: [{
                  ...it,
                  id: (qty === 1 && it.id) ? it.id : ('item_' + crypto.randomUUID()),
                  quantity: 1,
                  price: uPrice,
                  total: uPrice
                }],
                concept: it.name || t.concept || 'Consumo Hostel',
                amountNIO: uPrice,
                subtotal: uPrice,
                originalAmount: uPrice,
                createdAt: it.addedAt || t.createdAt
              });
            }
          }
        } else {
          newTransactions.push(t);
        }
      } else {
        newTransactions.push(t);
      }
    }

    if (modified) {
      this.data.guestTransactions = newTransactions;
      this.save();
      console.log('✅ Normalized pending guest charges into individual consumption records');
    }
  }

  save() {
    try {
      const tempPath = `${DB_FILE}.tmp.${Date.now()}`;
      fs.writeFileSync(tempPath, JSON.stringify(this.data, null, 2), 'utf8');
      fs.renameSync(tempPath, DB_FILE);
      return true;
    } catch (err) {
      console.error('CRITICAL: Failed to write database file:', err);
      return false;
    }
  }

  backup() {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupFile = path.join(BACKUPS_DIR, `backup_${timestamp}.json`);
    fs.copyFileSync(DB_FILE, backupFile);
    return backupFile;
  }

  restore(jsonString) {
    const parsed = JSON.parse(jsonString);
    if (!parsed || !parsed.settings || !parsed.users) {
      throw new Error('Formato de base de datos inválido');
    }
    this.backup(); // backup current before restore
    this.data = parsed;
    this.save();
    return true;
  }

  // Audit log helper
  logAudit(action, userId, username, details = {}) {
    const entry = {
      id: 'aud_' + crypto.randomUUID(),
      action,
      userId,
      username,
      details,
      timestamp: new Date().toISOString()
    };
    if (!this.data.auditLogs) this.data.auditLogs = [];
    this.data.auditLogs.unshift(entry);
    // keep maximum 2000 logs
    if (this.data.auditLogs.length > 2000) {
      this.data.auditLogs = this.data.auditLogs.slice(0, 2000);
    }
    this.save();
    return entry;
  }
}

const db = new Database();

module.exports = {
  db,
  hashPassword,
  verifyPassword,
  getDefaultRoles,
  getEffectivePermissions
};
