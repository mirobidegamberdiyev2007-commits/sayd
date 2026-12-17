const http = require("http");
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
const host = process.env.HOST || "0.0.0.0";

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
  if (!stored) return false;
  if (stored.startsWith("s:")) {
    const [, salt, hash] = stored.split(":");
    const test = crypto.scryptSync(String(password), salt, 64);
    const real = Buffer.from(hash, "hex");
    return real.length === test.length && crypto.timingSafeEqual(real, test);
  }
  // eski versiyadagi SHA-256 hash
  const legacy = crypto.createHash("sha256").update(String(password)).digest("hex");
  return legacy === stored;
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
function authUser(request) {
  const header = request.headers["authorization"] || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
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
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  });
  response.end(JSON.stringify(data));
}
const digits = v => String(v || "").replace(/\D/g, "");

// ---------- API ----------
async function handleApi(request, response, url) {
  const p = url.pathname;
  const m = request.method;

  try {
    if (m === "OPTIONS") return send(response, 204, {});
    if (p === "/api/status" && m === "GET") {
      const business = readBusiness();
      return send(response, 200, {hasOwner: business.users.some(u => u.role === "owner"), storeName: business.name});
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
      if (password !== "mirobid2007") {
        return send(response, 400, {error: "Parol mirobid2007 bo'lishi kerak."});
      }
      const business = readBusiness();
      if (business.users.some(u => u.phone === phone)) {
        return send(response, 409, {error: "Bu telefon raqami allaqachon ro'yxatdan o'tgan. Kirish bo'limidan foydalaning."});
      }
      const hasOwner = business.users.some(u => u.role === "owner");
      if (!hasOwner) {
        business.name = storeName;
        const user = {id: "owner-" + Date.now(), firstName, lastName, phone, passwordHash: hashPassword(password), role: "owner", active: true, createdAt: new Date().toISOString()};
        business.users.unshift(user);
        writeBusiness(business);
        return send(response, 200, {token: createSession(user.id), user: publicUser(user)});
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
      const business = readBusiness();
      const user = business.users.find(u => u.phone === phone && u.active !== false);
      if (user && verifyPassword(password, user.passwordHash)) {
        if (!user.passwordHash.startsWith("s:")) { user.passwordHash = hashPassword(password); writeBusiness(business); }
        return send(response, 200, {token: createSession(user.id), user: publicUser(user)});
      }
      const reqItem = business.requests.find(r => r.phone === phone);
      if (reqItem && verifyPassword(password, reqItem.passwordHash)) {
        return send(response, 200, {status: reqItem.status});
      }
      return send(response, 401, {error: "Telefon raqam yoki parol noto'g'ri."});
    }

    // ---- Quyidagilar uchun kirish shart ----
    const user = authUser(request);
    if (!user) return send(response, 401, {error: "Kirish talab qilinadi"});

    if (p === "/api/sales" && m === "GET") return send(response, 200, readSales());
    if (p === "/api/sales" && m === "POST") {
      const sales = await readJson(request);
      if (!Array.isArray(sales)) throw new Error("Sales formati noto'g'ri");
      writeSales(sales);
      send(response, 200, {ok: true});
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
        return {...u, passwordHash: hashPassword(u.passwordHash || "")};
      });
      writeBusiness({name: incoming.name || current.name, users: [...owners, ...users], devices: incoming.devices, invites: incoming.invites || [], requests: current.requests});
      return send(response, 200, {ok: true});
    }

    return send(response, 404, {error: "Topilmadi"});
  } catch (error) {
    return send(response, 400, {ok: false, error: error.message});
  }
}

const server = http.createServer(async (request, response) => {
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
    response.writeHead(200, {
      "Content-Type": TYPES[path.extname(name)] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff"
    });
    response.end(content);
  });
});

server.listen(port, host, () => {
  console.log("ProSant: http://" + (host === "0.0.0.0" ? "localhost" : host) + ":" + port);
  sendOverdueSms();
});
setInterval(sendOverdueSms, 60 * 60 * 1000);