const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const root = __dirname;
loadEnv();
const dataDir = process.env.DATA_DIR || root;
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, {recursive: true});
const salesFile = path.join(dataDir, "sales.json");
const businessFile = path.join(dataDir, "business.json");
const sessionsFile = path.join(dataDir, "sessions.json");
const port = Number(process.env.PORT || 4173);
const host = process.env.HOST || "127.0.0.1";
// Set both TLS_KEY_FILE and TLS_CERT_FILE to enable HTTPS (for example, with locally trusted certificates).
const tlsKeyFile = process.env.TLS_KEY_FILE;
const tlsCertFile = process.env.TLS_CERT_FILE;
if (!!tlsKeyFile !== !!tlsCertFile) throw new Error("TLS_KEY_FILE va TLS_CERT_FILE birgalikda sozlanishi kerak");
const secureTransport = !!tlsKeyFile;
const cookieName = "prosant_session";
const allowedOrigins = new Set(["http://127.0.0.1:5500", "http://localhost:5500"]);

// Faqat shu fayllar saytdan ochiladi (business.json, sales.json, .env yopiq)
const PUBLIC_FILES = new Set(["index.html", "style.css", "icon.svg", "manifest.webmanifest", "sw.js", "auth.js"]);
const TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".webmanifest": "application/manifest+json"};

function loadEnv() {
  const envFile = path.join(root, ".env");
  if (!fs.existsSync(envFile)) return;
  fs.readFileSync(envFile, "utf8").split(/\r?\n/).forEach(line => {
    const match = line.match(/^([^#=]+)=(.*)$/);
    if (match && process.env[match[1].trim()] === undefined) {
      process.env[match[1].trim()] = match[2].trim();
    }
  });
}

function readJsonFile(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return fallback; }
}
function writeJsonFile(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2), "utf8");
}

const readSales = () => { const s = readJsonFile(salesFile, []); return Array.isArray(s) ? s : []; };
const writeSales = sales => writeJsonFile(salesFile, sales);

function readBusiness() {
  const b = readJsonFile(businessFile, {});
  return {
    name: String(b.name || "").trim(),
    users: Array.isArray(b.users) ? b.users : [],
    devices: Array.isArray(b.devices) ? b.devices : [],
    invites: Array.isArray(b.invites) ? b.invites : [],
    requests: Array.isArray(b.requests) ? b.requests : []
  };
}
const writeBusiness = business => writeJsonFile(businessFile, business);

// ---------- Parollar ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return "s:" + salt + ":" + hash;
}
function verifyPassword(password, stored) {
  if (typeof stored !== "string" || !stored || String(password).length > 256) return false;
  if (stored.startsWith("s:")) {
    const [, salt, hash] = stored.split(":");
    const test = crypto.scryptSync(String(password), salt, 64);
    const real = Buffer.from(hash, "hex");
    return real.length === test.length && crypto.timingSafeEqual(real, test);
  }
  // eski versiyadagi SHA-256 hash
  const legacy = crypto.createHash("sha256").update(String(password)).digest("hex");
  return legacy.length === stored.length && crypto.timingSafeEqual(Buffer.from(legacy), Buffer.from(stored));
}
function strongPassword(password) {
  return password.length >= 8 && password.length <= 256 &&
    /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password);
}
function verifyLegacyStaffPassword(password, stored) {
  const digest = crypto.createHash("sha256").update(String(password)).digest("hex");
  return verifyPassword(digest, stored);
}

// ---------- Sessiyalar ----------
const SESSION_DAYS = 30;
function readSessions() { return readJsonFile(sessionsFile, {}); }
function createSession(userId) {
  const sessions = readSessions();
  const now = Date.now();
  for (const t of Object.keys(sessions)) {
    if (now - sessions[t].createdAt > SESSION_DAYS * 86400000) delete sessions[t];
  }
  const token = crypto.randomBytes(32).toString("hex");
  sessions[token] = {userId, createdAt: now};
  writeJsonFile(sessionsFile, sessions);
  return token;
}
function cookieHeader(token, clear = false) {
  return cookieName + "=" + (clear ? "" : encodeURIComponent(token)) +
    "; Path=/; HttpOnly; SameSite=Strict" + (secureTransport ? "; Secure" : "") +
    (clear ? "; Max-Age=0" : "; Max-Age=" + SESSION_DAYS * 86400);
}
function requestToken(request) {
  const cookies = String(request.headers.cookie || "").split(";");
  for (const cookie of cookies) {
    const [name, ...parts] = cookie.trim().split("=");
    if (name === cookieName) {
      try { return decodeURIComponent(parts.join("=")); } catch { return ""; }
    }
  }
  const header = request.headers["authorization"] || "";
  return header.startsWith("Bearer ") ? header.slice(7) : "";
}
function authUser(request) {
  const token = requestToken(request);
  if (!token) return null;
  const session = readSessions()[token];
  if (!session || Date.now() - session.createdAt > SESSION_DAYS * 86400000) return null;
  return readBusiness().users.find(u => u.id === session.userId && u.active !== false) || null;
}
const publicUser = u => ({id: u.id, firstName: u.firstName, lastName: u.lastName, phone: u.phone, role: u.role});

// ---------- Cheklov (brute-force himoyasi) ----------
const attempts = new Map();
function limited(request) {
  const ip = String(request.headers["x-forwarded-for"] || request.socket.remoteAddress || "").split(",")[0].trim();
  const now = Date.now();
  const entry = attempts.get(ip);
  if (!entry || now > entry.reset) { attempts.set(ip, {count: 1, reset: now + 10 * 60000}); return false; }
  entry.count++;
  return entry.count > 20;
}

// ---------- Eskiz SMS ----------
async function eskizToken() {
  if (process.env.ESKIZ_TOKEN) return process.env.ESKIZ_TOKEN;
  if (!process.env.ESKIZ_EMAIL || !process.env.ESKIZ_PASSWORD) return null;
  const response = await fetch("https://notify.eskiz.uz/api/auth/login", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({email: process.env.ESKIZ_EMAIL, password: process.env.ESKIZ_PASSWORD})
  });
  const data = await response.json();
  return data?.data?.token || null;
}

async function sendSms(sale) {
  const token = await eskizToken();
  if (!token) throw new Error("Eskiz API kalitlari sozlanmagan");
  const dueDate = new Date(sale.dueDate + "T00:00:00").toLocaleDateString("uz-UZ");
  const message = `Hurmatli ${sale.customer || "mijoz"}, nasiya muddati ${dueDate} kuni tugagan. Iltimos, to'lovni amalga oshiring. PROSANT`;
  const body = new URLSearchParams({
    mobile: sale.phone.replace(/\D/g, ""),
    message,
    from: process.env.ESKIZ_FROM || "4546"
  });
  const response = await fetch("https://notify.eskiz.uz/api/message/sms/send", {
    method: "POST",
    headers: {"Authorization": "Bearer " + token, "Content-Type": "application/x-www-form-urlencoded"},
    body
  });
  if (!response.ok) throw new Error("Eskiz SMS xatosi: " + response.status);
}

async function sendOverdueSms() {
  const sales = readSales();
  const now = new Date();
  let changed = false;
  for (const sale of sales) {
    if (!sale.dueDate || sale.payment !== "Nasiya" || sale.paid || sale.smsSentAt) continue;
    const due = new Date(sale.dueDate + "T23:59:59");
    if (due >= now || !sale.phone) continue;
    try {
      await sendSms(sale);
      sale.smsSentAt = new Date().toISOString();
      changed = true;
      console.log("SMS yuborildi:", sale.phone, sale.id);
    } catch (error) {
      console.error(error.message);
    }
  }
  if (changed) writeSales(sales);
}

// ---------- Yordamchilar ----------
async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 5 * 1024 * 1024) throw new Error("So'rov juda katta");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}
function send(response, status, data) {
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
  });
  response.end(JSON.stringify(data));
}
const digits = v => String(v || "").replace(/\D/g, "");
function validateSale(sale) {
  const fail = message => { throw new Error(message); };
  if (!sale || typeof sale !== "object" || Array.isArray(sale)) fail("Sotuv ma'lumotlari noto'g'ri.");
  const id = String(sale.id || "");
  const date = new Date(sale.date);
  if (!/^[\w-]{1,80}$/.test(id) || typeof sale.date !== "string" ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(sale.date) ||
      !Number.isFinite(date.getTime())) fail("Chek raqami yoki sana noto'g'ri.");
  const payments = ["Naqd", "Karta", "O'tkazma", "Nasiya"];
  if (!payments.includes(sale.payment) || !Array.isArray(sale.items) || !sale.items.length || sale.items.length > 100) {
    fail("To'lov turi yoki mahsulotlar noto'g'ri.");
  }
  const items = sale.items.map(item => {
    if (!item || typeof item !== "object" || typeof item.id !== "string" || typeof item.name !== "string") fail("Mahsulot ma'lumoti noto'g'ri.");
    const qty = Number(item.qty), price = Number(item.price), cost = Number(item.cost);
    if (!String(item.id || "").trim() || String(item.name || "").trim().length < 1 ||
        String(item.name).length > 120 || !Number.isSafeInteger(qty) || qty < 1 || qty > 100000 ||
        !Number.isFinite(price) || price < 0 || price > 1e12 ||
        !Number.isFinite(cost) || cost < 0 || cost > 1e12) fail("Mahsulot miqdori yoki narxi noto'g'ri.");
    return {
      id: String(item.id).slice(0, 100), name: String(item.name).trim().slice(0, 120),
      category: String(item.category || "").slice(0, 80), unit: String(item.unit || "").slice(0, 30),
      qty, price, cost
    };
  });
  const total = items.reduce((sum, item) => sum + item.price * item.qty, 0);
  const profit = items.reduce((sum, item) => sum + (item.price - item.cost) * item.qty, 0);
  const suppliedTotal = Number(sale.total), suppliedProfit = Number(sale.profit);
  if (!Number.isSafeInteger(Math.round(total)) || !Number.isSafeInteger(suppliedTotal) ||
      Math.round(total) !== suppliedTotal || !Number.isSafeInteger(suppliedProfit) ||
      Math.round(profit) !== suppliedProfit) fail("Sotuv summasi mahsulotlar qiymatiga mos emas.");
  const credit = sale.payment === "Nasiya";
  const paidAmount = credit ? Number(sale.paidAmount || 0) : 0;
  const dueDate = String(sale.dueDate || "");
  const dueDateParsed = credit ? new Date(dueDate + "T00:00:00Z") : null;
  if (!Number.isFinite(paidAmount) || paidAmount < 0 || paidAmount > suppliedTotal ||
      (credit && (!digits(sale.phone) || digits(sale.phone).length < 9 ||
        !/^\d{4}-\d{2}-\d{2}$/.test(dueDate) || !Number.isFinite(dueDateParsed.getTime()) ||
        dueDateParsed.toISOString().slice(0, 10) !== dueDate)) ||
      (!credit && (sale.phone || sale.dueDate))) fail("Nasiya ma'lumotlari noto'g'ri.");
  if (sale.customer !== undefined && typeof sale.customer !== "string") fail("Mijoz ma'lumoti noto'g'ri.");
  if (sale.phone !== undefined && typeof sale.phone !== "string") fail("Telefon raqami noto'g'ri.");
  return {
    id, date: date.toISOString(), customer: String(sale.customer || "").trim().slice(0, 120),
    phone: credit ? digits(sale.phone).slice(0, 20) : "",
    dueDate: credit ? dueDate : "", payment: sale.payment,
    paidAmount, paid: credit ? paidAmount >= suppliedTotal : true,
    total: suppliedTotal, profit: suppliedProfit, items
  };
}
function validateSales(sales) {
  if (!Array.isArray(sales) || sales.length > 100000) throw new Error("Sotuvlar formati noto'g'ri.");
  const validated = sales.map(validateSale);
  const ids = new Set();
  for (const sale of validated) {
    if (ids.has(sale.id)) throw new Error("Takrorlangan chek raqami: " + sale.id);
    ids.add(sale.id);
  }
  return validated;
}

// ---------- API ----------
async function handleApi(request, response, url) {
  const p = url.pathname;
  const m = request.method;

  try {
    if (m === "OPTIONS") return send(response, 204, {});
    if (p === "/api/status" && m === "GET") {
      const business = readBusiness();
      return send(response, 200, {hasOwner: business.users.some(u => u.role === "owner")});
    }

    if (p === "/api/register" && m === "POST") {
      if (limited(request)) return send(response, 429, {error: "Juda ko'p urinish. Keyinroq qayta urinib ko'ring."});
      const b = await readJson(request);
      const firstName = String(b.firstName || "").trim().slice(0, 40);
      const lastName = String(b.lastName || "").trim().slice(0, 40);
      const phone = digits(b.phone);
      const storeName = String(b.storeName || "").trim().slice(0, 80);
      const password = String(b.password || "");
      if (!firstName || !lastName || !storeName || phone.length < 9) {
        return send(response, 400, {error: "Barcha maydonlarni to'g'ri kiriting."});
      }
      if (!strongPassword(password)) {
        return send(response, 400, {error: "Parol kamida 8 ta belgi, katta va kichik harf hamda raqamni o'z ichiga olishi kerak."});
      }
      const business = readBusiness();
      if (business.users.some(u => u.phone === phone)) {
        return send(response, 409, {error: "Bu telefon raqami allaqachon ro'yxatdan o'tgan. Kirish bo'limidan foydalaning."});
      }
      const hasOwner = business.users.some(u => u.role === "owner");
      if (!hasOwner) {
        business.name = storeName;
        const user = {id: "owner-" + Date.now(), firstName, lastName, phone, passwordHash: hashPassword(password), role: "owner", active: true, passwordChangeRequired: false, createdAt: new Date().toISOString()};
        business.users.unshift(user);
        writeBusiness(business);
        response.setHeader("Set-Cookie", cookieHeader(createSession(user.id)));
        return send(response, 200, {user: publicUser(user), mustChangePassword: false});
      }
      // Egasi bor: so'rov yuboriladi, egasi tasdiqlashi kerak
      business.requests = business.requests.filter(r => r.phone !== phone);
      business.requests.push({id: "req-" + Date.now() + "-" + crypto.randomBytes(3).toString("hex"), firstName, lastName, phone, storeName, passwordHash: hashPassword(password), status: "pending", createdAt: new Date().toISOString()});
      writeBusiness(business);
      return send(response, 200, {status: "pending"});
    }

    if (p === "/api/login" && m === "POST") {
      if (limited(request)) return send(response, 429, {error: "Juda ko'p urinish. Keyinroq qayta urinib ko'ring."});
      const b = await readJson(request);
      const phone = digits(b.phone);
      const password = String(b.password || "");
      if (password.length > 256) return send(response, 401, {error: "Telefon raqam yoki parol noto'g'ri."});
      const business = readBusiness();
      const user = business.users.find(u => u.phone === phone && u.active !== false);
      const directPasswordMatch = user && verifyPassword(password, user.passwordHash);
      const legacyStaffMatch = user && user.role !== "owner" && !directPasswordMatch &&
        typeof user.passwordHash === "string" && user.passwordHash.startsWith("s:") &&
        verifyLegacyStaffPassword(password, user.passwordHash);
      if (user && (directPasswordMatch || legacyStaffMatch)) {
        if (legacyStaffMatch) user.passwordEncoding = "client-sha256";
        else if (!user.passwordHash.startsWith("s:")) user.passwordHash = hashPassword(password);
        user.passwordChangeRequired = legacyStaffMatch || !strongPassword(password);
        writeBusiness(business);
        response.setHeader("Set-Cookie", cookieHeader(createSession(user.id)));
        return send(response, 200, {user: publicUser(user), mustChangePassword: user.passwordChangeRequired});
      }
      const reqItem = business.requests.find(r => r.phone === phone);
      if (reqItem && verifyPassword(password, reqItem.passwordHash)) {
        return send(response, 200, {status: reqItem.status});
      }
      return send(response, 401, {error: "Telefon raqam yoki parol noto'g'ri."});
    }

    if (p === "/api/logout" && m === "POST") {
      const token = requestToken(request);
      const sessions = readSessions();
      if (token && sessions[token]) {
        delete sessions[token];
        writeJsonFile(sessionsFile, sessions);
      }
      response.setHeader("Set-Cookie", cookieHeader("", true));
      return send(response, 200, {ok: true});
    }

    // ---- Quyidagilar uchun kirish shart ----
    const user = authUser(request);
    if (!user) return send(response, 401, {error: "Kirish talab qilinadi"});

    if (p === "/api/me" && m === "GET") {
      return send(response, 200, {user: publicUser(user), mustChangePassword: user.passwordChangeRequired === true});
    }
    if (p === "/api/password/change" && m === "POST") {
      const b = await readJson(request);
      const currentPassword = String(b.currentPassword || "");
      const newPassword = String(b.newPassword || "");
      const currentPasswordMatches = user.passwordEncoding === "client-sha256"
        ? verifyLegacyStaffPassword(currentPassword, user.passwordHash)
        : verifyPassword(currentPassword, user.passwordHash);
      if (!currentPasswordMatches) return send(response, 400, {error: "Joriy parol noto'g'ri."});
      if (!strongPassword(newPassword)) return send(response, 400, {error: "Yangi parol kamida 8 ta belgidan iborat bo‘lib, katta-kichik harf va raqamni o‘z ichiga olishi kerak."});
      if (currentPassword === newPassword) return send(response, 400, {error: "Yangi parol joriy paroldan farq qilishi kerak."});
      const business = readBusiness();
      const storedUser = business.users.find(u => u.id === user.id);
      if (!storedUser) return send(response, 401, {error: "Kirish talab qilinadi"});
      storedUser.passwordHash = hashPassword(newPassword);
      storedUser.passwordChangeRequired = false;
      delete storedUser.passwordEncoding;
      writeBusiness(business);
      return send(response, 200, {ok: true, user: publicUser(storedUser)});
    }
    if (user.passwordChangeRequired === true) {
      return send(response, 403, {error: "Davom etish uchun parolingizni yangilang.", code: "PASSWORD_CHANGE_REQUIRED"});
    }
    if (p === "/api/sales" && m === "GET") return send(response, 200, readSales());
    if (p === "/api/sales" && m === "POST") {
      if (user.role !== "owner") return send(response, 403, {error: "Sotuvlar tarixini almashtirish faqat egasiga ruxsat etilgan."});
      const currentSales = readSales();
      const incomingSales = validateSales(await readJson(request));
      const sales = incomingSales.map(sale => {
        const previous = currentSales.find(item => String(item.id) === sale.id);
        return previous && previous.payment === sale.payment && previous.phone === sale.phone &&
          previous.dueDate === sale.dueDate && previous.smsSentAt
          ? {...sale, smsSentAt: previous.smsSentAt} : sale;
      });
      writeSales(sales);
      send(response, 200, {ok: true});
      sendOverdueSms();
      return;
    }
    if (p === "/api/sales/append" && m === "POST") {
      const sale = validateSale(await readJson(request));
      const sales = readSales();
      if (sales.some(existing => String(existing.id) === sale.id)) {
        return send(response, 409, {error: "Bu chek raqami allaqachon mavjud."});
      }
      sales.push(sale);
      writeSales(sales);
      send(response, 201, {ok: true});
      sendOverdueSms();
      return;
    }

    // ---- Faqat ega ----
    if (user.role !== "owner") return send(response, 403, {error: "Ruxsat yo'q"});

    if (p === "/api/requests" && m === "GET") {
      const list = readBusiness().requests.filter(r => r.status === "pending")
        .map(r => ({id: r.id, firstName: r.firstName, lastName: r.lastName, phone: r.phone, storeName: r.storeName, createdAt: r.createdAt}));
      return send(response, 200, list);
    }

    if (p === "/api/requests/decision" && m === "POST") {
      const b = await readJson(request);
      const business = readBusiness();
      const item = business.requests.find(r => r.id === b.id && r.status === "pending");
      if (!item) return send(response, 404, {error: "So'rov topilmadi"});
      if (b.action === "approve") {
        const role = b.role === "manager" ? "manager" : "employee";
        business.users.push({id: "user-" + Date.now(), firstName: item.firstName, lastName: item.lastName, phone: item.phone, passwordHash: item.passwordHash, role, active: true, createdAt: new Date().toISOString(), approvedBy: user.id});
        business.requests = business.requests.filter(r => r.id !== item.id);
      } else if (b.action === "reject") {
        item.status = "rejected";
      } else {
        return send(response, 400, {error: "Noto'g'ri amal"});
      }
      writeBusiness(business);
      return send(response, 200, {ok: true});
    }

    if (p === "/api/business" && m === "GET") {
      const b = readBusiness();
      return send(response, 200, {
        users: b.users.map(u => ({...u, passwordHash: undefined})),
        devices: b.devices,
        invites: b.invites
      });
    }
    if (p === "/api/business" && m === "POST") {
      const incoming = await readJson(request);
      if (!Array.isArray(incoming.users) || !Array.isArray(incoming.devices)) throw new Error("Business formati noto'g'ri");
      const current = readBusiness();
      const owners = current.users.filter(u => u.role === "owner");
      const users = incoming.users.filter(u => u.role !== "owner").map(u => {
        const old = current.users.find(x => x.id === u.id);
        if (old) return {...u, passwordHash: old.passwordHash};
        const password = String(u.password || "");
        if (!strongPassword(password)) throw new Error("Xodim paroli kamida 8 ta belgidan iborat bo‘lib, katta-kichik harf va raqamni o‘z ichiga olishi kerak.");
        const {password: _password, passwordHash: _oldHash, ...safeUser} = u;
        return {...safeUser, passwordHash: hashPassword(password), passwordChangeRequired: false};
      });
      writeBusiness({name: incoming.name || current.name, users: [...owners, ...users], devices: incoming.devices, invites: incoming.invites || [], requests: current.requests});
      return send(response, 200, {ok: true});
    }

    return send(response, 404, {error: "Topilmadi"});
  } catch (error) {
    return send(response, 400, {ok: false, error: error.message});
  }
}

function applyCors(request, response) {
  const origin = request.headers.origin;
  if (!origin) return true;
  const protocol = request.socket.encrypted ? "https:" : "http:";
  let sameOrigin = false;
  try {
    const parsed = new URL(origin);
    sameOrigin = parsed.protocol === protocol && parsed.host === request.headers.host;
  } catch {}
  if (!allowedOrigins.has(origin) && !sameOrigin) return false;
  response.setHeader("Access-Control-Allow-Origin", origin);
  response.setHeader("Access-Control-Allow-Credentials", "true");
  response.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  response.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  response.setHeader("Vary", "Origin");
  return true;
}

const requestHandler = async (request, response) => {
  if (secureTransport) response.setHeader("Strict-Transport-Security", "max-age=31536000");
  if (!applyCors(request, response)) return send(response, 403, {error: "Origin ruxsat etilmagan."});
  const url = new URL(request.url, "http://localhost");
  if (url.pathname.startsWith("/api/")) return handleApi(request, response, url);

  const name = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
  if (!PUBLIC_FILES.has(name)) {
    response.writeHead(404);
    return response.end("Not found");
  }
  fs.readFile(path.join(root, name), (error, content) => {
    if (error) {
      response.writeHead(404);
      return response.end("Not found");
    }
    const nonce = crypto.randomBytes(18).toString("base64");
    const csp = "default-src 'self'; script-src 'self' 'nonce-" + nonce +
      "'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://localhost:4173 http://127.0.0.1:4173 https://localhost:4173 https://127.0.0.1:4173; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
    let output = content;
    if (name === "index.html") {
      output = Buffer.from(content.toString("utf8").replace(/<script(?![^>]*\bsrc=)([^>]*)>/gi, '<script nonce="' + nonce + '"$1>'));
    }
    response.writeHead(200, {
      "Content-Type": TYPES[path.extname(name)] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
      "Content-Security-Policy": csp
    });
    response.end(output);
  });
};
const server = secureTransport
  ? https.createServer({key: fs.readFileSync(tlsKeyFile), cert: fs.readFileSync(tlsCertFile)}, requestHandler)
  : http.createServer(requestHandler);

server.listen(port, host, () => {
  console.log("ProSant: " + (secureTransport ? "https://" : "http://") + host + ":" + port);
  if (host !== "127.0.0.1" && host !== "::1" && host !== "localhost") {
    console.warn("Diqqat: server loopback manzilidan tashqariga bog‘langan.");
  }
  sendOverdueSms();
});
setInterval(sendOverdueSms, 60 * 60 * 1000);