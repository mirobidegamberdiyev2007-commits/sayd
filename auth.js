(() => {
  "use strict";
  const DEVICE_KEY = "prosant-device-account-v1";
  const authScreen = document.getElementById("authScreen");
  const card = authScreen.querySelector(".auth-card");
  const nativeFetch = window.fetch.bind(window);
  const apiScheme = new URLSearchParams(window.location.search).get("apiScheme") === "https" ? "https:" : window.location.protocol;
  const API_BASE = window.location.port === "5500" ? apiScheme + "//" + window.location.hostname + ":4173" : "";
  const apiUrl = url => url.startsWith("/api/") ? API_BASE + url : url;

  const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
  async function logout() {
    localStorage.removeItem(DEVICE_KEY);
    try { await nativeFetch(apiUrl("/api/logout"), {method: "POST", credentials: "include"}); } catch {}
    location.reload();
  }

  function notify(message, error = false) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = message;
    el.classList.toggle("error", error);
    el.classList.add("show");
    clearTimeout(notify.t);
    notify.t = setTimeout(() => el.classList.remove("show"), 3200);
  }

  // API requests use the HttpOnly session cookie; bearer tokens are not stored by the client.
  window.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    const requestUrl = apiUrl(url);
    if (url.startsWith("/api/")) init = {...init, credentials: "include"};
    return typeof input === "string"
      ? nativeFetch(requestUrl, init)
      : nativeFetch(new Request(requestUrl, input), init);
  };

  async function post(path, body) {
    try {
      const r = await window.fetch(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
      let data = {};
      try { data = await r.json(); } catch {}
      return {ok: r.ok, data};
    } catch {
      return {ok: false, data: {error: "Serverga ulanib bo‘lmadi. Ilovani qayta oching."}};
    }
  }

  // ---------- Kirish oynalari ----------
  const brand = '<div class="auth-brand"><div class="logo">PS</div><div><b>PROSANT</b><small>XAVFSIZ KIRISH</small></div></div>';
  const errorBox = '<div class="auth-error" id="authError" role="alert"></div>';
  const showError = m => { const e = document.getElementById("authError"); if (e) e.textContent = m; };
  const link = (id, text) => '<p style="text-align:center;margin-top:14px"><a href="#" id="' + id + '" style="color:#7cc4ff">' + text + '</a></p>';

  function viewLogin() {
    card.innerHTML = brand + '<form class="auth-form" id="loginForm"><h1>Kirish</h1><p>Telefon raqam va parolingizni kiriting.</p>' +
      '<div class="field"><label for="lPhone">Telefon raqami</label><input id="lPhone" type="tel" inputmode="tel" autocomplete="tel" placeholder="+998 90 123 45 67" required></div>' +
      '<div class="field"><label for="lPass">Parol</label><input id="lPass" type="password" autocomplete="current-password" required></div>' +
      '<button class="primary auth-submit" type="submit">Kirish</button>' + link("toReg", "Ro‘yxatdan o‘tish (egasidan ruxsat so‘raladi)") + '</form>' + errorBox;
    document.getElementById("toReg").onclick = e => { e.preventDefault(); viewRegister(false); };
    document.getElementById("loginForm").onsubmit = async e => {
      e.preventDefault();
      showError("");
      const phone = document.getElementById("lPhone").value, password = document.getElementById("lPass").value;
      const {data} = await post("/api/login", {phone, password});
      handleLogin(data, phone, password);
    };
  }

  function viewRegister(first) {
    card.innerHTML = brand + '<form class="auth-form" id="registerForm"><h1>Ro‘yxatdan o‘tish</h1>' +
      '<p>' + (first ? "Birinchi kirish: siz do‘kon egasi bo‘lasiz." : "So‘rovingiz do‘kon egasiga yuboriladi. U tasdiqlagandan keyin kira olasiz.") + '</p>' +
      '<div class="auth-grid"><div class="field"><label for="rFirst">Ism *</label><input id="rFirst" autocomplete="given-name" required maxlength="40"></div>' +
      '<div class="field"><label for="rLast">Familiyasi *</label><input id="rLast" autocomplete="family-name" required maxlength="40"></div></div>' +
      '<div class="field"><label for="rPhone">Telefon raqami *</label><input id="rPhone" type="tel" inputmode="tel" autocomplete="tel" placeholder="+998 90 123 45 67" required></div>' +
      '<div class="field"><label for="rStore">Dukon nomi *</label><input id="rStore" autocomplete="organization" placeholder="Masalan: PROSANT" required maxlength="80"></div>' +
      '<div class="field"><label for="rPass">Parol *</label><input id="rPass" type="password" autocomplete="new-password" minlength="8" pattern="(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9]).{8,}" title="Kamida 8 belgi, katta-kichik harf va raqam kiriting." required><small>Kamida 8 belgi, katta-kichik harf va raqam.</small></div>' +
      '<button class="primary auth-submit" type="submit">' + (first ? "Ro‘yxatdan o‘tish" : "So‘rov yuborish") + '</button>' +
      (first ? "" : link("toLogin", "Hisobim bor — kirish")) + '</form>' + errorBox;
    const back = document.getElementById("toLogin");
    if (back) back.onclick = e => { e.preventDefault(); viewLogin(); };
    document.getElementById("registerForm").onsubmit = async e => {
      e.preventDefault();
      showError("");
      const body = {
        firstName: document.getElementById("rFirst").value, lastName: document.getElementById("rLast").value,
        phone: document.getElementById("rPhone").value, storeName: document.getElementById("rStore").value,
        password: document.getElementById("rPass").value
      };
      const {ok, data} = await post("/api/register", body);
      if (!ok) return showError(data.error || "Xatolik yuz berdi.");
      handleLogin(data, body.phone, body.password);
    };
  }

  let pollTimer;
  function viewPending(phone, password) {
    card.innerHTML = brand + '<div class="auth-form"><h1>So‘rov yuborildi</h1><p>Do‘kon egasi so‘rovingizni ko‘rib chiqmoqda. Tasdiqlansa, bu oyna o‘zi ochiladi.</p></div>' + link("cancelWait", "Orqaga");
    document.getElementById("cancelWait").onclick = e => { e.preventDefault(); clearInterval(pollTimer); viewLogin(); };
    clearInterval(pollTimer);
    pollTimer = setInterval(async () => {
      const {data} = await post("/api/login", {phone, password});
      if (data.user || data.status === "rejected") { clearInterval(pollTimer); handleLogin(data, phone, password); }
    }, 5000);
  }

  function viewPasswordChange() {
    card.innerHTML = brand + '<form class="auth-form" id="passwordChangeForm"><h1>Parolni yangilang</h1><p>Davom etish uchun yangi, kuchli parol tanlang.</p>' +
      '<div class="field"><label for="currentPassword">Joriy parol</label><input id="currentPassword" type="password" autocomplete="current-password" required></div>' +
      '<div class="field"><label for="newPassword">Yangi parol</label><input id="newPassword" type="password" autocomplete="new-password" minlength="8" pattern="(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9]).{8,}" title="Kamida 8 belgi, katta-kichik harf va raqam kiriting." required></div>' +
      '<div class="field"><label for="confirmPassword">Yangi parolni tasdiqlang</label><input id="confirmPassword" type="password" autocomplete="new-password" required></div>' +
      '<button class="primary auth-submit" type="submit">Parolni saqlash</button></form>' + errorBox;
    document.getElementById("passwordChangeForm").onsubmit = async e => {
      e.preventDefault();
      showError("");
      const newPassword = document.getElementById("newPassword").value;
      if (newPassword !== document.getElementById("confirmPassword").value) return showError("Yangi parollar mos emas.");
      const {ok, data} = await post("/api/password/change", {
        currentPassword: document.getElementById("currentPassword").value,
        newPassword
      });
      if (!ok) return showError(data.error || "Xatolik yuz berdi.");
      openApp(data.user);
    };
  }

  function viewRejected() {
    card.innerHTML = brand + '<div class="auth-form"><h1>Rad etildi</h1><p>Do‘kon egasi qo‘shilish so‘rovingizni rad etdi.</p></div>' + link("toLogin2", "Orqaga");
    document.getElementById("toLogin2").onclick = e => { e.preventDefault(); viewLogin(); };
  }

  function handleLogin(data, phone, password) {
    if (data.user) {
      localStorage.removeItem(DEVICE_KEY);
      if (data.mustChangePassword) viewPasswordChange();
      else openApp(data.user);
    } else if (data.status === "pending") viewPending(phone, password);
    else if (data.status === "rejected") viewRejected();
    else showError(data.error || "Xatolik yuz berdi.");
  }

  // ---------- Ilova ochilgandan keyin ----------
  function openApp(account) {
    window.prosantAccount = account;
    window.dispatchEvent(new CustomEvent("prosant-authenticated", {detail: account}));
    document.body.classList.remove("body-locked");
    authScreen.classList.add("hidden");
    if (account.role === "employee") {
      document.querySelectorAll(".nav button").forEach(b => { if (b.dataset.page !== "kassa") b.hidden = true; });
      document.getElementById("settings").hidden = true;
    } else if (account.role === "manager") {
      document.querySelectorAll(".nav button").forEach(b => { if (b.dataset.page === "tovarlar") b.hidden = true; });
    }
    const oldLogout = document.querySelector(".tools [aria-label='Chiqish']");
    if (oldLogout) oldLogout.remove();
    const out = document.createElement("button");
    out.className = "icon";
    out.title = "Chiqish";
    out.setAttribute("aria-label", "Chiqish");
    out.textContent = "⎋";
    out.onclick = () => { if (confirm("Hisobdan chiqasizmi?")) logout(); };
    document.querySelector(".tools").appendChild(out);
    if (account.role === "owner") setupOwner();
  }

  // ---------- Egasi: qo'shilish so'rovlari ----------
  let pendingCount = 0, knownIds = new Set(), firstLoad = true;

  function setupOwner() {
    const firstAdmin = document.querySelector(".settings-admin");
    firstAdmin.insertAdjacentHTML("beforebegin",
      '<div class="settings-admin field full" id="joinRequests"><div class="settings-history-head"><div><b>Qo‘shilish so‘rovlari</b><span id="requestCount">0 ta so‘rov</span></div></div><div id="requestList" class="settings-list"></div></div>');
    document.getElementById("requestList").onclick = async e => {
      const btn = e.target.closest("[data-decide]");
      if (!btn) return;
      const id = btn.dataset.id;
      const role = document.querySelector('[data-role-for="' + id + '"]').value;
      btn.disabled = true;
      const {ok, data} = await post2("/api/requests/decision", {id, action: btn.dataset.decide, role});
      if (!ok) { btn.disabled = false; return notify(data.error || "Xatolik", true); }
      notify(btn.dataset.decide === "approve" ? "Hodim qo‘shildi." : "So‘rov rad etildi.");
      refreshRequests();
    };
    document.getElementById("settings").addEventListener("click", refreshRequests);
    window.addEventListener("load", () => {
      document.getElementById("notice").onclick = () => {
        if (pendingCount > 0) document.getElementById("settings").click();
        else notify("Hozircha yangi bildirishnomalar yo'q.");
      };
    });
    refreshRequests();
    setInterval(refreshRequests, 15000);
  }

  async function post2(path, body) {
    const r = await window.fetch(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    let data = {};
    try { data = await r.json(); } catch {}
    return {ok: r.ok, data};
  }

  async function refreshRequests() {
    let list = [];
    try {
      const r = await window.fetch("/api/requests");
      if (r.ok) list = await r.json();
    } catch { return; }
    pendingCount = list.length;
    const notice = document.getElementById("notice");
    notice.textContent = "➤" + (pendingCount ? " " + pendingCount : "");
    notice.title = pendingCount ? pendingCount + " ta yangi qo‘shilish so‘rovi" : "Bildirishnomalar";
    list.filter(r => !knownIds.has(r.id)).forEach(r => {
      if (!firstLoad) notify("Yangi so‘rov: " + r.firstName + " " + r.lastName + " qo‘shilmoqchi.");
    });
    if (firstLoad && list.length) notify(list.length + " ta kishi qo‘shilishni so‘ramoqda. Sozlamalardan ko‘ring.");
    knownIds = new Set(list.map(r => r.id));
    firstLoad = false;
    const count = document.getElementById("requestCount");
    if (count) count.textContent = list.length + " ta so‘rov";
    const box = document.getElementById("requestList");
    if (!box) return;
    box.innerHTML = list.length ? list.map(r =>
      '<div class="settings-list-item" style="flex-wrap:wrap"><div><b>' + esc(r.firstName + " " + r.lastName) + '</b><span>+' + esc(r.phone) + " · " + esc(r.storeName || "") + '</span></div>' +
      '<div style="flex-direction:row;align-items:center;gap:6px"><select data-role-for="' + esc(r.id) + '" style="height:34px;padding:4px;border-radius:8px;background:#0f1d33;color:inherit;border:1px solid var(--line)"><option value="employee">Ishchi hodim</option><option value="manager">Menejer</option></select>' +
      '<button type="button" class="small income" data-decide="approve" data-id="' + esc(r.id) + '">✓ Qo‘shilsin</button>' +
      '<button type="button" data-decide="reject" data-id="' + esc(r.id) + '">✕ Qo‘shilmasin</button></div></div>'
    ).join("") : '<div class="settings-history-empty">Yangi so‘rovlar yo‘q.</div>';
  }

  // ---------- Boshlash ----------
  (async () => {
    localStorage.removeItem(DEVICE_KEY);
    document.body.classList.add("body-locked");
    try {
      const me = await window.fetch("/api/me");
      if (me.ok) {
        const data = await me.json();
        if (data.mustChangePassword) viewPasswordChange();
        else openApp(data.user);
        return;
      }
    } catch {}
    let hasOwner = true;
    try {
      const r = await window.fetch("/api/status");
      if (r.ok) hasOwner = (await r.json()).hasOwner;
    } catch {}
    hasOwner ? viewLogin() : viewRegister(true);
  })();
})();