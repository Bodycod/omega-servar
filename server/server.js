'use strict';

// Omega Sales sync server v3
// One shared admin document + one JSON document per sales user.
// The server owns all merges, stock reservations and manager decisions.

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8080);
const KEY = process.env.OMEGA_KEY || '';
const DATA_DIR = path.resolve(process.env.OMEGA_DATA_DIR || path.join(__dirname, 'storage'));
const USERS_DIR = path.join(DATA_DIR, 'users');
const ADMIN_FILE = path.join(DATA_DIR, 'admin.json');
const SESSION_FILE = path.join(DATA_DIR, 'sessions.json');
const SESSIONS = new Map();
const SESSION_TTL = 30 * 24 * 60 * 60 * 1000;
const MAX_BODY = 30 * 1024 * 1024;
const SCHEMA_VERSION = 3;
const DEFAULT_SHIPPING = { 'القاهرة':35,'الجيزة':35,'القليوبية':40,'الإسكندرية':40,'البحيرة':40,'المنوفية':40,'الغربية':40,'كفر الشيخ':40,'الدقهلية':40,'الشرقية':40,'دمياط':45,'بورسعيد':45,'الإسماعيلية':45,'السويس':45,'بني سويف':50,'الفيوم':50,'المنيا':60,'أسيوط':60,'سوهاج':60,'قنا':60,'الأقصر':65,'أسوان':70,'البحر الأحمر':75,'مطروح':75,'الوادي الجديد':75,'جنوب سيناء':75 };

if (process.env.NODE_ENV === 'production' && KEY.length < 24) {
  throw new Error('Set OMEGA_KEY to a strong secret of at least 24 characters in production.');
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS',
  'Access-Control-Allow-Headers': 'content-type,x-key,x-token',
};

function send(res, status, body) {
  res.writeHead(status, { ...CORS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}

function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch { return fallback; }
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(value, null, 2), 'utf8');
  fs.renameSync(temp, file);
}

function safeName(value) {
  const valueSafe = String(value || 'user').trim().toLowerCase()
    .replace(/[^a-z0-9_-]/g, '_').replace(/_+/g, '_').slice(0, 48);
  return valueSafe || 'user';
}

function passwordHash(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(String(password), salt, 160000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

function passwordMatches(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const [salt, expected] = stored.split(':');
  if (!salt || !expected) return false;
  const actual = crypto.pbkdf2Sync(String(password), salt, 160000, 64, 'sha512');
  const expectedBuffer = Buffer.from(expected, 'hex');
  return actual.length === expectedBuffer.length && crypto.timingSafeEqual(actual, expectedBuffer);
}

function cleanUser(user) {
  const { password, passwordHash: ignoredHash, ...safe } = user;
  return { ...safe, password: '' };
}

function seedAdmin() {
  return {
    schemaVersion: SCHEMA_VERSION,
    users: [
      { id: 1, name: 'مدير الفريق', username: 'manager', passwordHash: passwordHash('1234'), role: 'manager', base: 0, commission: 0, status: 'active' },
      { id: 2, name: 'أحمد محمد', username: 'ahmed', passwordHash: passwordHash('1234'), role: 'sales', base: 3000, commission: 5, status: 'active', perms: { create: true, viewTeam: false, editHeld: true, exportExcel: false, returns: true } },
      { id: 3, name: 'منى علي', username: 'mona', passwordHash: passwordHash('1234'), role: 'sales', base: 3000, commission: 5, status: 'active', perms: { create: true, viewTeam: false, editHeld: true, exportExcel: false, returns: true } },
      { id: 4, name: 'كريم سعيد', username: 'karim', passwordHash: passwordHash('1234'), role: 'sales', base: 3000, commission: 5, status: 'active', perms: { create: true, viewTeam: false, editHeld: true, exportExcel: false, returns: true } },
    ],
    stock: [], company: { phone: '', address: '' }, shipping: { ...DEFAULT_SHIPPING }, shippingMeta: {}, expenses: [], expensesDeleted: [], attendance: [], stockDeleted: [],
  };
}

let admin;

function userFile(userOrId) {
  const user = typeof userOrId === 'object'
    ? userOrId
    : admin.users.find(item => String(item.id) === String(userOrId));
  if (!user) return null;
  return path.join(USERS_DIR, `${safeName(user.username)}-${String(user.id).replace(/[^0-9A-Za-z_-]/g, '_')}.json`);
}

function readSellerDocs() {
  if (!fs.existsSync(USERS_DIR)) return [];
  return fs.readdirSync(USERS_DIR)
    .filter(name => name.endsWith('.json'))
    .map(name => readJson(path.join(USERS_DIR, name), null))
    .filter(doc => doc && doc.userId !== undefined && Array.isArray(doc.orders));
}

function findSellerDoc(userId, docs = readSellerDocs()) {
  return docs.find(doc => String(doc.userId) === String(userId)) || null;
}

function saveSellerDoc(doc) {
  const user = admin.users.find(item => String(item.id) === String(doc.userId));
  const filename = user ? userFile(user) : path.join(USERS_DIR, `archived-${String(doc.userId).replace(/[^0-9A-Za-z_-]/g, '_')}.json`);
  // A username rename moves the same stable user document instead of leaving duplicates.
  for (const name of fs.readdirSync(USERS_DIR)) {
    if (!name.endsWith('.json')) continue;
    const existingPath = path.join(USERS_DIR, name);
    if (path.resolve(existingPath) === path.resolve(filename)) continue;
    const existing = readJson(existingPath, null);
    if (existing && String(existing.userId) === String(doc.userId)) fs.unlinkSync(existingPath);
  }
  writeJsonAtomic(filename, doc);
}

function normalizeUser(user) {
  const out = { ...user };
  if (!out.status) out.status = out.deleted ? 'deleted' : 'active';
  if (out.role === 'sales' && !out.perms) {
    out.perms = { create: true, viewTeam: false, editHeld: true, exportExcel: false, returns: true };
  }
  if (!out.passwordHash && out.password) out.passwordHash = passwordHash(out.password);
  delete out.password;
  return out;
}

function initializeStorage() {
  fs.mkdirSync(USERS_DIR, { recursive: true });
  if (fs.existsSync(ADMIN_FILE)) {
    admin = readJson(ADMIN_FILE, seedAdmin());
    admin.users = (Array.isArray(admin.users) ? admin.users : []).map(normalizeUser);
    admin.stock = Array.isArray(admin.stock) ? admin.stock.map(item => ({ ...item, _qtyUpdatedAt: Number(item._qtyUpdatedAt) || 0, _costUpdatedAt: Number(item._costUpdatedAt) || 0 })) : [];
    admin.expenses = Array.isArray(admin.expenses) ? admin.expenses : [];
    admin.attendance = Array.isArray(admin.attendance) ? admin.attendance : [];
    admin.shipping = { ...DEFAULT_SHIPPING, ...(admin.shipping || {}) };
    admin.shippingMeta = admin.shippingMeta || {};
    admin.company = admin.company || { phone: '', address: '' };
    admin.expensesDeleted = Array.isArray(admin.expensesDeleted) ? admin.expensesDeleted.map(String) : [];
    admin.stockDeleted = Array.isArray(admin.stockDeleted) ? admin.stockDeleted.map(String) : [];
    admin.schemaVersion = SCHEMA_VERSION;
  } else {
    // Automatic one-time import from the previous all-in-one data.json format.
    const defaultLegacyPath = fs.existsSync(path.join(__dirname, 'data.json'))
      ? path.join(__dirname, 'data.json')
      : path.join(DATA_DIR, 'data.json');
    const legacyPath = path.resolve(process.env.DATA_FILE || defaultLegacyPath);
    const legacy = readJson(legacyPath, null);
    if (legacy && Array.isArray(legacy.users)) {
      admin = seedAdmin();
      admin.users = legacy.users.map(normalizeUser);
      admin.stock = (legacy.stock || []).map(item => ({ ...item, _qtyUpdatedAt: Date.now(), _costUpdatedAt: Date.now() }));
      admin.company = legacy.company || admin.company;
      admin.shipping = { ...DEFAULT_SHIPPING, ...(legacy.shipping || {}) };
      admin.expenses = legacy.expenses || [];
      admin.attendance = legacy.attendance || [];
      const grouped = new Map();
      for (const order of (legacy.orders || [])) {
        const ownerId = order.createdBy;
        if (!grouped.has(String(ownerId))) grouped.set(String(ownerId), []);
        grouped.get(String(ownerId)).push(order);
      }
      for (const [userId, orders] of grouped) {
        const user = admin.users.find(item => String(item.id) === userId);
        const doc = { userId: Number(userId), username: user?.username || `archived_${userId}`, orders };
        const filename = user ? userFile(user) : path.join(USERS_DIR, `archived-${safeName(userId)}.json`);
        writeJsonAtomic(filename, doc);
      }
      writeJsonAtomic(ADMIN_FILE, admin);
      try { fs.renameSync(legacyPath, `${legacyPath}.migrated`); } catch { /* keep the original backup if rename is unavailable */ }
      console.log(`Imported legacy database from ${legacyPath}`);
    } else {
      admin = seedAdmin();
      writeJsonAtomic(ADMIN_FILE, admin);
    }
  }
  // Ensure each current sales account has its own file, without deleting archived files.
  for (const user of admin.users.filter(item => item.role === 'sales')) {
    if (!findSellerDoc(user.id)) saveSellerDoc({ userId: user.id, username: user.username, orders: [] });
  }
  writeJsonAtomic(ADMIN_FILE, admin);
}

function composeDatabase(user) {
  const docs = readSellerDocs();
  let orders = docs.flatMap(doc => doc.orders || []);
  if (user && user.role === 'sales' && !user.perms?.viewTeam) {
    orders = orders.filter(order => String(order.createdBy) === String(user.id));
  }
  return {
    schemaVersion: SCHEMA_VERSION,
    users: admin.users.map(cleanUser),
    orders,
    stock: admin.stock.filter(item => !item.deleted).map(item => ({ ...item })),
    attendance: user?.role === 'manager' ? admin.attendance : [],
    company: { ...admin.company },
    shipping: { ...admin.shipping },
    shippingMeta: { ...admin.shippingMeta },
    expenses: user?.role === 'manager' ? [...admin.expenses] : [],
    expensesDeleted: user?.role === 'manager' ? [...admin.expensesDeleted] : [],
    stockDeleted: user?.role === 'manager' ? [...admin.stockDeleted] : [],
    v2: true, v3: true,
  };
}

function isRestricted(user) {
  if (user.deleted || user.status === 'deleted') return true;
  if (user.status !== 'restricted') return false;
  if (!user.restrictedUntil) return true;
  const until = Date.parse(user.restrictedUntil);
  if (!Number.isFinite(until)) return true;
  if (until <= Date.now()) {
    user.status = 'active';
    user.restrictedUntil = '';
    user.restrictionReason = '';
    writeJsonAtomic(ADMIN_FILE, admin);
    return false;
  }
  return true;
}

function tokenKey(token) { return crypto.createHash('sha256').update(String(token)).digest('hex'); }

function saveSessions() {
  writeJsonAtomic(SESSION_FILE, [...SESSIONS.entries()].map(([key, value]) => ({ key, ...value })));
}

function createSession(user) {
  const token = crypto.randomBytes(36).toString('base64url');
  SESSIONS.set(tokenKey(token), { userId: user.id, expiresAt: Date.now() + SESSION_TTL });
  saveSessions();
  return token;
}

function authenticated(req, res) {
  if (KEY && req.headers['x-key'] !== KEY) {
    send(res, 401, { error: 'wrong_key', message: 'مفتاح السيرفر غير صحيح' });
    return null;
  }
  const token = String(req.headers['x-token'] || '');
  const key = token ? tokenKey(token) : '';
  const session = SESSIONS.get(key);
  if (!session || session.expiresAt <= Date.now()) {
    if (token) { SESSIONS.delete(key); saveSessions(); }
    send(res, 401, { error: 'session_expired', message: 'انتهت جلسة الدخول. سجّل الدخول مرة أخرى.' });
    return null;
  }
  const user = admin.users.find(item => String(item.id) === String(session.userId));
  if (!user || isRestricted(user)) {
    SESSIONS.delete(key);
    saveSessions();
    send(res, 403, { error: 'account_disabled', message: 'هذا الحساب محذوف أو مقيّد حالياً' });
    return null;
  }
  return { user, token };
}

function parseBody(req, res, callback) {
  let size = 0;
  const chunks = [];
  req.on('data', chunk => {
    size += chunk.length;
    if (size > MAX_BODY) {
      send(res, 413, { error: 'payload_too_large', message: 'حجم البيانات أكبر من المسموح' });
      req.destroy();
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => {
    try { callback(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
    catch { send(res, 400, { error: 'invalid_json', message: 'صيغة البيانات غير صحيحة' }); }
  });
}

function mergeManagerOrders(incomingOrders) {
  const docs = readSellerDocs();
  const byOwner = new Map(docs.map(doc => [String(doc.userId), doc]));
  const MANAGER_FIELDS = [
    'status', 'approvedBy', 'approvedAt', 'note', 'actedBy', 'actedAt',
    'returned', 'returnReason', 'returnAt', 'returnBy',
  ];
  for (const incoming of (Array.isArray(incomingOrders) ? incomingOrders : [])) {
    let doc = byOwner.get(String(incoming.createdBy));
    if (!doc) {
      const owner = admin.users.find(item => String(item.id) === String(incoming.createdBy));
      if (!owner || owner.role !== 'sales') continue;
      doc = { userId: owner.id, username: owner.username, orders: [] };
      byOwner.set(String(owner.id), doc);
    }
    let current = doc.orders.find(order => String(order.id) === String(incoming.id));
    if (!current) {
      // Supports a one-time manager import from a legacy local database.
      current = { ...incoming, createdBy: doc.userId };
      doc.orders.push(current);
      saveSellerDoc(doc);
      continue;
    }
    // Only apply a manager decision that is newer than the decision already stored.
    // This prevents a stale/offline manager device from undoing a later approval or rejection.
    const incomingStamp = Number(incoming._managerUpdatedAt) || 0;
    const currentStamp = Number(current._managerUpdatedAt) || 0;
    if (incomingStamp <= currentStamp) continue;

    const wasReserved = current.deducted !== false;
    const becomesUnreserved = wasReserved && (incoming.status === 'rejected' || incoming.returned === true);
    if (becomesUnreserved) {
      const item = admin.stock.find(stock => stock.name === current.product && !stock.deleted);
      if (item) item.qty = Math.max(0, (Number(item.qty) || 0) + (Number(current.qty) || 1));
      current.deducted = false;
    }
    for (const key of MANAGER_FIELDS) {
      if (Object.prototype.hasOwnProperty.call(incoming, key)) current[key] = incoming[key];
    }
    current._managerUpdatedAt = incomingStamp;
    if (incoming.status === 'rejected' || incoming.returned === true) current.deducted = false;
    if (incoming.status === 'approved' && !incoming.returned && wasReserved) current.deducted = true;
    saveSellerDoc(doc);
  }
}

const SELLER_FIELDS = [
  'date', 'customer', 'phone1', 'phone2', 'governorate', 'city', 'address',
  'product', 'qty', 'unitCost', 'shipCost', 'amount',
];

function adjustReservation(oldOrder, nextOrder, newOrder, stockDraft) {
  const findStock = name => stockDraft.find(item => item.name === name && !item.deleted);
  if (newOrder) {
    const item = findStock(nextOrder.product);
    const qty = Math.max(1, Number(nextOrder.qty) || 1);
    if (!item || (Number(item.qty) || 0) < qty) {
      const error = new Error(`الكمية المتاحة من ${nextOrder.product} غير كافية`);
      error.statusCode = 409;
      throw error;
    }
    item.qty = (Number(item.qty) || 0) - qty;
    nextOrder.deducted = true;
    return;
  }
  const resubmitting = oldOrder.status === 'on_hold' && nextOrder.status === 'pending';
  if (!resubmitting) return;
  const oldQty = oldOrder.deducted === false ? 0 : Math.max(1, Number(oldOrder.qty) || 1);
  const oldItem = findStock(oldOrder.product);
  if (oldQty && oldItem) oldItem.qty = (Number(oldItem.qty) || 0) + oldQty;
  const newItem = findStock(nextOrder.product);
  const newQty = Math.max(1, Number(nextOrder.qty) || 1);
  if (!newItem || (Number(newItem.qty) || 0) < newQty) {
    const error = new Error(`الكمية المتاحة من ${nextOrder.product} غير كافية`);
    error.statusCode = 409;
    throw error;
  }
  newItem.qty = (Number(newItem.qty) || 0) - newQty;
  nextOrder.deducted = true;
  nextOrder.status = 'pending';
  nextOrder.approvedBy = '';
  nextOrder.approvedAt = '';
  nextOrder.note = '';
  nextOrder.actedBy = '';
  nextOrder.actedAt = '';
}

function mergeSalesOrders(user, incomingOrders) {
  const target = userFile(user);
  const doc = readJson(target, { userId: user.id, username: user.username, orders: [] });
  const orders = Array.isArray(doc.orders) ? doc.orders : [];
  const stockDraft = admin.stock.map(item => ({ ...item }));
  const byId = new Map(orders.map(order => [String(order.id), order]));
  const seen = new Set();

  for (const raw of (Array.isArray(incomingOrders) ? incomingOrders : [])) {
    if (String(raw.createdBy) !== String(user.id)) continue;
    if (raw.id === undefined || raw.id === null) continue;
    const key = String(raw.id);
    if (seen.has(key)) continue;
    seen.add(key);
    const existing = byId.get(key);
    if (!existing) {
      if (!user.perms?.create) {
        const error = new Error('ليس لديك صلاحية إنشاء أوردرات'); error.statusCode = 403; throw error;
      }
      const next = { id: raw.id, createdBy: user.id };
      for (const field of SELLER_FIELDS) if (Object.prototype.hasOwnProperty.call(raw, field)) next[field] = raw[field];
      next.date = next.date || new Date().toISOString().slice(0, 10);
      next.status = 'pending';
      next.approvedBy = ''; next.approvedAt = ''; next.note = '';
      next.actedBy = ''; next.actedAt = ''; next.returned = false;
      next.deducted = true;
      adjustReservation(null, next, true, stockDraft);
      orders.push(next);
      byId.set(key, next);
    } else {
      const next = { ...existing };
      for (const field of SELLER_FIELDS) if (Object.prototype.hasOwnProperty.call(raw, field)) next[field] = raw[field];
      const changed = SELLER_FIELDS.some(field => JSON.stringify(existing[field]) !== JSON.stringify(next[field]));
      const resubmittingHeldOrder = existing.status === 'on_hold' && raw.status === 'pending';
      if (!changed && !resubmittingHeldOrder) continue;
      if (resubmittingHeldOrder) next.status = 'pending';
      if (existing.status !== 'on_hold' || !user.perms?.editHeld) {
        const error = new Error('لا يمكن تعديل هذا الأوردر بعد إرساله إلا إذا علّقه المدير'); error.statusCode = 403; throw error;
      }
      adjustReservation(existing, next, false, stockDraft);
      Object.assign(existing, next);
    }
  }

  admin.stock = stockDraft;
  doc.username = user.username;
  doc.orders = orders;
  saveSellerDoc(doc);
}

function mergeManagerData(user, incoming) {
  if (user.role !== 'manager') {
    const error = new Error('ليس لديك صلاحية تعديل بيانات الإدارة');
    error.statusCode = 403;
    throw error;
  }
  const incomingUsers = Array.isArray(incoming.users) ? incoming.users : [];
  const existingById = new Map(admin.users.map(item => [String(item.id), item]));
  const updatedUsers = [...admin.users];

  for (const raw of incomingUsers) {
    const existing = existingById.get(String(raw.id));
    if (existing) {
      if (existing.role === 'manager' && String(existing.id) !== String(user.id)) continue;
      // Employee records carry a change stamp so stale manager snapshots cannot
      // restore an old username, permission set, password, or restriction state.
      const incomingStamp = Number(raw._adminUpdatedAt) || 0;
      const currentStamp = Number(existing._adminUpdatedAt) || 0;
      if (incomingStamp <= currentStamp) continue;
      const merged = { ...existing };
      for (const field of ['name', 'username', 'base', 'commission', 'perms', 'status', 'deleted', 'deletedAt', 'restrictedUntil', 'restrictionReason']) {
        if (Object.prototype.hasOwnProperty.call(raw, field)) merged[field] = raw[field];
      }
      if (raw.password && String(raw.password).length >= 4) merged.passwordHash = passwordHash(raw.password);
      if (merged.deleted) merged.status = 'deleted';
      merged._adminUpdatedAt = incomingStamp;
      Object.assign(existing, merged);
    } else if (raw.role === 'sales' && raw.name && raw.username && raw.password && String(raw.password).length >= 4) {
      const username = String(raw.username).trim();
      if (admin.users.some(item => item.username.toLowerCase() === username.toLowerCase())) continue;
      const fresh = normalizeUser({ ...raw, username, passwordHash: passwordHash(raw.password), status: 'active', _adminUpdatedAt: Number(raw._adminUpdatedAt) || Date.now() * 1000 });
      delete fresh.password;
      updatedUsers.push(fresh);
    }
  }
  admin.users = updatedUsers;
  // Keep exactly one persistent JSON file per sales account; username changes rename it.
  for (const salesUser of admin.users.filter(item => item.role === 'sales')) {
    const existingDoc = findSellerDoc(salesUser.id);
    saveSellerDoc(existingDoc || { userId: salesUser.id, username: salesUser.username, orders: [] });
  }

  // Inventory has stable tombstones and independent quantity/cost stamps. A stale
  // manager snapshot cannot resurrect a deleted item or reset a reservation.
  const deletedStockIds = new Set([...(admin.stockDeleted || []).map(String), ...(Array.isArray(incoming.stockDeleted) ? incoming.stockDeleted.map(String) : [])]);
  admin.stockDeleted = [...deletedStockIds];
  const currentStock = new Map(admin.stock.map(item => [String(item.id), item]));
  for (const raw of (Array.isArray(incoming.stock) ? incoming.stock : [])) {
    const id = String(raw.id);
    if (deletedStockIds.has(id)) continue;
    const current = currentStock.get(id);
    if (!current) {
      const created = { ...raw, _qtyUpdatedAt: Number(raw._qtyUpdatedAt) || Date.now(), _costUpdatedAt: Number(raw._costUpdatedAt) || Date.now(), deleted: false };
      admin.stock.push(created);
      currentStock.set(id, created);
      continue;
    }
    const qtyStamp = Number(raw._qtyUpdatedAt) || 0;
    const costStamp = Number(raw._costUpdatedAt) || 0;
    if (qtyStamp > (Number(current._qtyUpdatedAt) || 0)) {
      current.qty = Math.max(0, Number(raw.qty) || 0);
      current._qtyUpdatedAt = qtyStamp;
    }
    if (costStamp > (Number(current._costUpdatedAt) || 0)) {
      current.cost = Math.max(0, Number(raw.cost) || 0);
      current._costUpdatedAt = costStamp;
    }
    current.name = raw.name || current.name;
  }
  admin.stock = admin.stock.filter(item => !deletedStockIds.has(String(item.id)));

  // Company profile is updated only by a newer explicit edit.
  const companyStamp = Number(incoming.company?._updatedAt) || 0;
  if (companyStamp > (Number(admin.company?._updatedAt) || 0)) admin.company = { ...incoming.company };

  // Shipping prices are merged per governorate, not by replacing the whole map.
  admin.shippingMeta = admin.shippingMeta || {};
  for (const [governorate, value] of Object.entries(incoming.shipping || {})) {
    const stamp = Number(incoming.shippingMeta?.[governorate]) || 0;
    if (stamp > (Number(admin.shippingMeta[governorate]) || 0)) {
      admin.shipping[governorate] = Math.max(0, Number(value) || 0);
      admin.shippingMeta[governorate] = stamp;
    }
  }

  // Expenses are merged by ID. Persistent deletion tombstones stop old devices
  // from reintroducing an expense that the manager has already deleted.
  const deletedExpenseIds = new Set([...(admin.expensesDeleted || []).map(String), ...(Array.isArray(incoming.expensesDeleted) ? incoming.expensesDeleted.map(String) : [])]);
  admin.expensesDeleted = [...deletedExpenseIds];
  const expensesById = new Map(admin.expenses.map(item => [String(item.id), item]));
  for (const raw of (Array.isArray(incoming.expenses) ? incoming.expenses : [])) {
    const id = String(raw.id);
    if (deletedExpenseIds.has(id)) continue;
    if (!expensesById.has(id)) {
      const item = { ...raw };
      admin.expenses.push(item);
      expensesById.set(id, item);
    } else {
      const current = expensesById.get(id);
      if ((Number(raw._updatedAt) || 0) > (Number(current._updatedAt) || 0)) Object.assign(current, raw);
    }
  }
  admin.expenses = admin.expenses.filter(item => !deletedExpenseIds.has(String(item.id)));

  // Attendance is merged by record ID. Check-out is one-way, so an old empty
  // check-out value cannot erase a later check-out from another device.
  const attendanceById = new Map(admin.attendance.map(item => [String(item.id), item]));
  for (const raw of (Array.isArray(incoming.attendance) ? incoming.attendance : [])) {
    const id = String(raw.id);
    if (!attendanceById.has(id)) {
      const item = { ...raw };
      admin.attendance.push(item);
      attendanceById.set(id, item);
    } else {
      const current = attendanceById.get(id);
      if (raw.out && !current.out) current.out = raw.out;
    }
  }

  // Merge manager decisions after the shared records are reconciled.
  mergeManagerOrders(incoming.orders);
  writeJsonAtomic(ADMIN_FILE, admin);
}

function handleLogin(body, res) {
  const username = String(body.username || '').trim().toLowerCase();
  const user = admin.users.find(item => String(item.username || '').toLowerCase() === username);
  if (!user || !passwordMatches(body.password || '', user.passwordHash)) {
    return send(res, 401, { error: 'invalid_credentials', message: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
  }
  if (isRestricted(user)) {
    const until = user.restrictedUntil ? new Date(user.restrictedUntil).toLocaleString('ar-EG') : '';
    return send(res, 403, { error: 'account_disabled', message: user.deleted || user.status === 'deleted' ? 'هذا الحساب تم حذفه' : `الحساب مقيّد حتى ${until || 'إشعار آخر'}` });
  }
  const token = createSession(user);
  return send(res, 200, { ok: true, token, user: cleanUser(user), data: composeDatabase(user) });
}

function updateAccount(user, body, res, token) {
  if (!passwordMatches(body.currentPassword || '', user.passwordHash)) {
    return send(res, 401, { error: 'wrong_password', message: 'كلمة المرور الحالية غير صحيحة' });
  }
  const name = String(body.name || '').trim();
  const username = String(body.username || '').trim();
  if (!name || !username) return send(res, 400, { error: 'invalid_profile', message: 'الاسم واسم المستخدم مطلوبان' });
  if (admin.users.some(item => String(item.id) !== String(user.id) && item.username.toLowerCase() === username.toLowerCase())) {
    return send(res, 409, { error: 'username_exists', message: 'اسم المستخدم مستخدم بالفعل' });
  }
  if (body.newPassword && String(body.newPassword).length < 4) {
    return send(res, 400, { error: 'weak_password', message: 'كلمة المرور الجديدة يجب ألا تقل عن 4 أحرف' });
  }
  user.name = name;
  user.username = username;
  user._adminUpdatedAt = Math.max(Date.now() * 1000 + crypto.randomInt(1000), (Number(user._adminUpdatedAt) || 0) + 1);
  if (body.newPassword) user.passwordHash = passwordHash(body.newPassword);
  writeJsonAtomic(ADMIN_FILE, admin);
  const docs = readSellerDocs();
  const ownDoc = findSellerDoc(user.id, docs);
  if (ownDoc) { ownDoc.username = user.username; saveSellerDoc(ownDoc); }
  return send(res, 200, { ok: true, user: cleanUser(user), data: composeDatabase(user), token });
}

initializeStorage();
for (const saved of readJson(SESSION_FILE, [])) {
  if (saved && saved.key && saved.expiresAt > Date.now()) SESSIONS.set(saved.key, { userId: saved.userId, expiresAt: saved.expiresAt });
}
saveSessions();

const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, CORS);
    return res.end();
  }
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname === '/' || url.pathname === '/health') {
    return send(res, 200, { ok: true, name: 'omega-sales', schemaVersion: SCHEMA_VERSION, storage: 'per-user-json' });
  }

  if (url.pathname === '/api/login' && req.method === 'POST') {
    if (KEY && req.headers['x-key'] !== KEY) return send(res, 401, { error: 'wrong_key', message: 'مفتاح السيرفر غير صحيح' });
    return parseBody(req, res, body => handleLogin(body, res));
  }

  const auth = authenticated(req, res);
  if (!auth) return;

  if (url.pathname === '/api/data' && req.method === 'GET') {
    return send(res, 200, composeDatabase(auth.user));
  }

  if (url.pathname === '/api/account' && req.method === 'POST') {
    return parseBody(req, res, body => updateAccount(auth.user, body, res, auth.token));
  }

  if (url.pathname === '/api/data' && req.method === 'PUT') {
    return parseBody(req, res, body => {
      try {
        if (!body || !Array.isArray(body.users) || !Array.isArray(body.orders)) {
          return send(res, 400, { error: 'bad_data', message: 'بيانات قاعدة البيانات غير مكتملة' });
        }
        if (auth.user.role === 'manager') mergeManagerData(auth.user, body);
        else mergeSalesOrders(auth.user, body.orders);
        writeJsonAtomic(ADMIN_FILE, admin);
        return send(res, 200, { ok: true, savedAt: new Date().toISOString(), data: composeDatabase(auth.user) });
      } catch (error) {
        return send(res, error.statusCode || 500, {
          error: error.statusCode === 409 ? 'insufficient_stock' : 'save_failed',
          message: error.message || 'تعذّر حفظ البيانات',
        });
      }
    });
  }

  return send(res, 404, { error: 'not_found', message: 'المسار غير موجود' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Omega Sales sync server v${SCHEMA_VERSION} running on port ${PORT}`);
  console.log(`Persistent data directory: ${DATA_DIR}`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));
