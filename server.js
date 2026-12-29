'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT = parseInt(process.env.PORT || '8080', 10) || 8080;
const HOST = process.env.HOST || '0.0.0.0';
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '123');
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 15 * 1024 * 1024; // 15MB (支持 Base64 图片/Logo)

// 登录防爆破配置：同一 IP 连续输错 5 次锁定 15 分钟
const MAX_LOGIN_FAILS = 5;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const loginAttempts = new Map(); // ip -> { count, lockUntil }

const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public')) ? path.join(__dirname, 'public') : __dirname;
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const CONFIG_FILE = path.join(DATA_DIR, 'store_config.json');
const VAULT_FILE = path.join(DATA_DIR, 'cardkeys_vault.json');
const ORDERS_FILE = path.join(DATA_DIR, 'orders.json');
const NOTIFY_FILE = path.join(DATA_DIR, 'notify_config.json');
const MAX_ORDERS = 500;

// 签名密钥：建议在 Railway Variables 配置 TOKEN_SECRET
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto
  .createHash('sha256')
  .update(`prism_lite_secret::${ADMIN_PASSWORD}::${process.env.RAILWAY_PROJECT_ID || 'local'}`)
  .digest('hex');

// 卡密库 AES-256-GCM 加密密钥（32 字节）
// 建议在 Railway Variables 单独配置 VAULT_KEY（修改后请勿丢失，否则旧密文无法解密）
const VAULT_ENC_KEY = crypto
  .createHash('sha256')
  .update(String(process.env.VAULT_KEY || process.env.TOKEN_SECRET || `prism_vault_key::${ADMIN_PASSWORD}::${process.env.RAILWAY_PROJECT_ID || 'local'}`))
  .digest();

fs.mkdirSync(DATA_DIR, { recursive: true });

function safeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function checkLoginLock(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return { locked: false, remainMin: 0 };
  if (rec.lockUntil && Date.now() < rec.lockUntil) {
    const remainMin = Math.max(1, Math.ceil((rec.lockUntil - Date.now()) / 60000));
    return { locked: true, remainMin };
  }
  if (rec.lockUntil && Date.now() >= rec.lockUntil) {
    loginAttempts.delete(ip);
  }
  return { locked: false, remainMin: 0 };
}

function recordLoginFail(ip) {
  const rec = loginAttempts.get(ip) || { count: 0, lockUntil: 0 };
  rec.count += 1;
  if (rec.count >= MAX_LOGIN_FAILS) {
    rec.lockUntil = Date.now() + LOGIN_LOCK_MS;
    rec.count = 0;
  }
  loginAttempts.set(ip, rec);
  return rec;
}

function clearLoginFail(ip) {
  loginAttempts.delete(ip);
}

function encryptVault(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', VAULT_ENC_KEY, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    enc: 'aes-256-gcm',
    v: 1,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
}

function decryptVault(envelope) {
  if (!envelope || typeof envelope !== 'object') return {};
  // 兼容旧版明文 JSON（下次保存会自动升级为密文）
  if (envelope.enc !== 'aes-256-gcm' || !envelope.iv || !envelope.tag || !envelope.data) {
    return envelope;
  }
  const iv = Buffer.from(envelope.iv, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const ciphertext = Buffer.from(envelope.data, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', VAULT_ENC_KEY, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

function isVaultFileEncrypted() {
  try {
    if (!fs.existsSync(VAULT_FILE)) return true;
    const raw = JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8'));
    return raw && raw.enc === 'aes-256-gcm';
  } catch {
    return false;
  }
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  if (!safeEqualStr(sig, expected)) return null;
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!data || typeof data.exp !== 'number' || Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function readJsonFile(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    console.warn(`[WARN] Failed reading ${filePath}:`, err.message);
    return fallback;
  }
}

function writeJsonAtomic(filePath, data) {
  const tmpPath = `${filePath}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, filePath);
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function sendJson(res, status, obj) {
  setSecurityHeaders(res);
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Invalid JSON'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function extractBearer(req) {
  const auth = req.headers['authorization'] || '';
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  return '';
}

function requireAdmin(req, res) {
  const token = extractBearer(req);
  const session = verifyToken(token);
  if (!session) {
    sendJson(res, 401, { ok: false, error: '未授权或登录已过期，请重新输入管理密码' });
    return null;
  }
  return session;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
};

function serveStaticFile(res, filePath) {
  const base = path.basename(filePath);
  const blocked = PUBLIC_DIR === __dirname && (base === 'server.js' || base === 'package.json' || base.startsWith('.') || filePath.startsWith(DATA_DIR));
  if (blocked || !filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return;
  }
  setSecurityHeaders(res);
  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600',
  });
  fs.createReadStream(filePath).pipe(res);
}


function loadOrders() {
  const data = readJsonFile(ORDERS_FILE, []);
  return Array.isArray(data) ? data : [];
}

function saveOrders(list) {
  const safeList = Array.isArray(list) ? list.slice(0, MAX_ORDERS) : [];
  writeJsonAtomic(ORDERS_FILE, safeList);
  return safeList;
}

function sanitizeOrderInput(body) {
  const orderNo = String(body.orderNo || '').trim().slice(0, 64);
  if (!orderNo) return null;
  const qty = Math.max(1, Math.min(9999, parseInt(body.qty, 10) || 1));
  const amountNum = Number(body.amountCny);
  const amountCny = Number.isFinite(amountNum) && amountNum >= 0 ? Number(amountNum.toFixed(2)) : 0;
  return {
    orderNo,
    productId: String(body.productId || '').trim().slice(0, 120),
    productName: String(body.productName || '未命名商品').trim().slice(0, 200),
    specName: String(body.specName || '').trim().slice(0, 120),
    qty,
    amountCny,
    contact: String(body.contact || '').trim().slice(0, 200),
    note: String(body.note || '').trim().slice(0, 500),
    channel: String(body.channel || '').trim().slice(0, 64),
    status: String(body.status || '待支付').trim().slice(0, 32),
    mode: String(body.mode || 'demo').trim().slice(0, 32),
    cardKeys: String(body.cardKeys || '').slice(0, 8000),
    createdAt: String(body.createdAt || new Date().toLocaleString('zh-CN', { hour12: false })).trim().slice(0, 64),
  };
}

function summarizeOrders(orders) {
  let unreadCount = 0;
  let paidCount = 0;
  let totalAmountCny = 0;
  for (const o of orders) {
    if (!o.isRead) unreadCount++;
    if (o.status === '已发卡' || o.status === '已完成') {
      paidCount++;
      totalAmountCny += Number(o.amountCny) || 0;
    }
  }
  return {
    totalCount: orders.length,
    unreadCount,
    paidCount,
    totalAmountCny: Number(totalAmountCny.toFixed(2)),
  };
}


function loadNotifyConfig() {
  const env = {
    wecomWebhook: String(process.env.WECOM_WEBHOOK || '').trim(),
    pushplusToken: String(process.env.PUSHPLUS_TOKEN || '').trim(),
    serverchanSendKey: String(process.env.SERVERCHAN_SENDKEY || '').trim(),
    tgBotToken: String(process.env.TG_BOT_TOKEN || '').trim(),
    tgChatId: String(process.env.TG_CHAT_ID || '').trim(),
    customWebhookUrl: String(process.env.CUSTOM_WEBHOOK_URL || '').trim(),
  };
  const raw = readJsonFile(NOTIFY_FILE, null);
  const src = (raw && typeof raw === 'object') ? raw : {};
  const pick = (k) => {
    const v = String(src[k] || '').trim();
    return v || env[k] || '';
  };
  return {
    enabled: src.enabled !== false,
    wecomWebhook: pick('wecomWebhook'),
    pushplusToken: pick('pushplusToken'),
    serverchanSendKey: pick('serverchanSendKey'),
    tgBotToken: pick('tgBotToken'),
    tgChatId: pick('tgChatId'),
    customWebhookUrl: pick('customWebhookUrl'),
  };
}

function saveNotifyConfig(input) {
  const clean = {
    enabled: input.enabled !== false,
    wecomWebhook: String(input.wecomWebhook || '').trim().slice(0, 500),
    pushplusToken: String(input.pushplusToken || '').trim().slice(0, 200),
    serverchanSendKey: String(input.serverchanSendKey || '').trim().slice(0, 200),
    tgBotToken: String(input.tgBotToken || '').trim().slice(0, 200),
    tgChatId: String(input.tgChatId || '').trim().slice(0, 100),
    customWebhookUrl: String(input.customWebhookUrl || '').trim().slice(0, 500),
  };
  writeJsonAtomic(NOTIFY_FILE, clean);
  return clean;
}

function formatOrderNotifyText(order, isPaidUpdate) {
  const head = isPaidUpdate ? '【订单已发卡/完成】' : '【收到新订单/预约】';
  const lines = [
    head,
    `订单号：${order.orderNo}`,
    `商品：${order.productName}`,
    order.specName ? `规格：${order.specName}` : '',
    `数量/金额：${order.qty} 件 / ¥${Number(order.amountCny || 0).toFixed(2)}`,
    `状态：${order.status}${order.mode === 'live' ? '' : '（虚拟测试）'}`,
    `联系方式：${order.contact || '未填写'}`,
    order.note ? `备注：${order.note}` : '',
    `时间：${order.createdAt || new Date().toLocaleString('zh-CN', { hour12: false })}`,
  ].filter(Boolean);
  return lines.join('\n');
}

async function postJsonWithTimeout(url, payload, timeoutMs = 6000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: ctrl.signal,
    });
    const text = await resp.text().catch(() => '');
    return { ok: resp.ok, status: resp.status, detail: text.slice(0, 160) };
  } catch (err) {
    return { ok: false, status: 0, detail: err.message || 'network error' };
  } finally {
    clearTimeout(timer);
  }
}

async function dispatchOrderNotifications(title, text, orderObj) {
  const cfg = loadNotifyConfig();
  if (!cfg.enabled) return [];
  const tasks = [];

  if (/^https?:\/\//i.test(cfg.wecomWebhook)) {
    tasks.push(
      postJsonWithTimeout(cfg.wecomWebhook, { msgtype: 'text', text: { content: text } })
        .then((r) => ({ channel: '企业微信机器人', ...r }))
    );
  }
  if (cfg.pushplusToken) {
    tasks.push(
      postJsonWithTimeout('https://www.pushplus.plus/send', {
        token: cfg.pushplusToken,
        title,
        content: text.replace(/\n/g, '<br/>'),
        template: 'html',
      }).then((r) => ({ channel: 'PushPlus 微信推送', ...r }))
    );
  }
  if (cfg.serverchanSendKey) {
    const scUrl = `https://sctapi.ftqq.com/${encodeURIComponent(cfg.serverchanSendKey)}.send`;
    tasks.push(
      postJsonWithTimeout(scUrl, { title, desp: text })
        .then((r) => ({ channel: 'Server酱', ...r }))
    );
  }
  if (cfg.tgBotToken && cfg.tgChatId) {
    const tgUrl = `https://api.telegram.org/bot${encodeURIComponent(cfg.tgBotToken)}/sendMessage`;
    tasks.push(
      postJsonWithTimeout(tgUrl, { chat_id: cfg.tgChatId, text })
        .then((r) => ({ channel: 'Telegram 机器人', ...r }))
    );
  }
  if (/^https?:\/\//i.test(cfg.customWebhookUrl)) {
    tasks.push(
      postJsonWithTimeout(cfg.customWebhookUrl, { title, text, order: orderObj || null })
        .then((r) => ({ channel: '自定义 Webhook', ...r }))
    );
  }

  if (!tasks.length) return [];
  return Promise.all(tasks);
}


// ===== 首屏提速：配置瘦身 + 图片外链 + gzip（2026-12-28） =====
// 配置里的大图以 base64 内嵌时 /api/config 可达数 MB，前台先渲染默认版再等配置替换，
// 首屏会闪旧版。改为：前台读取时把大图换成 /api/img/<hash> 链接（带长期缓存），
// 配置只剩几十 KB；后台（Referer 含 /admin 或带登录令牌）仍读原始配置，保存不受影响。
const IMG_CACHE = new Map(); // hash -> { mime, buf }
const DATA_IMG_RE = /^data:(image\/[a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=]+)$/;

function registerImage(mime, b64) {
  const hash = crypto.createHash('sha256').update(b64).digest('hex').slice(0, 24);
  if (!IMG_CACHE.has(hash)) {
    try { IMG_CACHE.set(hash, { mime, buf: Buffer.from(b64, 'base64') }); } catch { return null; }
  }
  const ext = mime === 'image/png' ? 'png' : mime === 'image/webp' ? 'webp' : mime === 'image/svg+xml' ? 'svg' : 'jpg';
  return `/api/img/${hash}.${ext}`;
}

function slimConfigImages(value) {
  if (typeof value === 'string') {
    if (value.length > 8192) {
      const m = DATA_IMG_RE.exec(value);
      if (m) return registerImage(m[1], m[2]) || value;
    }
    return value;
  }
  if (Array.isArray(value)) return value.map(slimConfigImages);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = slimConfigImages(v);
    return out;
  }
  return value;
}


// 保存配置时把 /api/img 外链还原成原始图片数据，防止瘦身版配置被后台保存后丢图
function expandConfigImages(value) {
  if (typeof value === 'string') {
    const m = /^\/api\/img\/([a-f0-9]{24})\.[a-z]+$/.exec(value);
    if (m) {
      if (!IMG_CACHE.has(m[1])) rebuildImageCacheFromConfig();
      const img = IMG_CACHE.get(m[1]);
      if (img) return `data:${img.mime};base64,${img.buf.toString('base64')}`;
    }
    return value;
  }
  if (Array.isArray(value)) return value.map(expandConfigImages);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = expandConfigImages(v);
    return out;
  }
  return value;
}

function rebuildImageCacheFromConfig() {
  const config = readJsonFile(CONFIG_FILE, null);
  if (config) slimConfigImages(config);
}

function sendBuffer(req, res, status, buf, contentType, cacheControl) {
  setSecurityHeaders(res);
  const headers = { 'Content-Type': contentType, 'Cache-Control': cacheControl };
  const accept = String(req.headers['accept-encoding'] || '');
  if (buf.length > 1024 && /\bgzip\b/.test(accept) && /text|json|javascript/.test(contentType)) {
    const gz = zlib.gzipSync(buf, { level: 6 });
    headers['Content-Encoding'] = 'gzip';
    headers['Content-Length'] = gz.length;
    res.writeHead(status, headers);
    return res.end(gz);
  }
  headers['Content-Length'] = buf.length;
  res.writeHead(status, headers);
  return res.end(buf);
}

// 首屏遮罩：真实配置到达前不露出默认版，配置一到立即揭开（最长 5 秒兜底）
const FIRST_PAINT_GUARD = `<style id="fp-guard-style">body{visibility:hidden!important}#fp-guard{visibility:visible!important;position:fixed;inset:0;z-index:99999;display:flex;align-items:center;justify-content:center;background:linear-gradient(160deg,#f3efff,#e9f4ff);color:#7c3aed;font:600 16px/1.5 system-ui,sans-serif}</style><div id="fp-guard">✦ 加载中…</div><script>(function(){var done=false;function reveal(){if(done)return;done=true;var g=document.getElementById('fp-guard');if(g)g.remove();var st=document.getElementById('fp-guard-style');if(st)st.remove();}function ready(){var t=document.title||'';var b=(document.body&&document.body.innerText)||'';return t.indexOf('\\u661f\\u5f8b\\u6676\\u9009')===-1&&b.indexOf('\\u661f\\u5f8b\\u6676\\u9009')===-1&&b.length>50;}var iv=setInterval(function(){if(ready()){clearInterval(iv);reveal();}},100);setTimeout(function(){clearInterval(iv);reveal();},8000);})();</script>`;

const MOBILE_FIX = `<style>@media (max-width:640px){#macAddonGrid{grid-template-columns:1fr!important}#macAddonGrid button{width:100%;padding:14px!important}#macAddonGrid .truncate{white-space:normal!important;overflow:visible!important;text-overflow:clip!important;word-break:break-word}}</style>`;

// 轻量统计：浏览量 + 点击量（只存总数，不记个人信息）
const STATS_FILE = path.join(DATA_DIR, 'stats.json');
function loadStats() { return readJsonFile(STATS_FILE, { views: 0, clicks: 0, since: new Date().toISOString() }); }
function bumpStat(key) { try { const st = loadStats(); st[key] = (st[key] || 0) + 1; st.updatedAt = new Date().toISOString(); writeJsonAtomic(STATS_FILE, st); } catch {} }
const CLICK_BEACON = `<script>document.addEventListener('click',function(){try{navigator.sendBeacon('/api/track/click');}catch(e){fetch('/api/track/click',{method:'POST',keepalive:true}).catch(function(){});}},true);</script>`;

let indexCache = { key: '', buf: null };
function serveIndex(req, res) {
  bumpStat('views');
  const filePath = path.join(PUBLIC_DIR, 'index.html');
  try {
    const stat = fs.statSync(filePath);
    const cfgStat = fs.existsSync(CONFIG_FILE) ? fs.statSync(CONFIG_FILE) : { mtimeMs: 0 };
    const cacheKey = stat.mtimeMs + ':' + cfgStat.mtimeMs;
    if (!indexCache.buf || indexCache.key !== cacheKey) {
      let html = fs.readFileSync(filePath, 'utf8');
      // 页面内嵌的大图全部换成外链图片，首屏 HTML 从 2MB 瘦下来
      html = html.replace(/data:(image\/[a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=]{8192,})/g, (m, mime, b64) => registerImage(mime, b64) || m);
      // 旧版默认品牌文案全部换成现行品牌，页面源码里不再出现旧版
      html = html.split('\u661f\u5f8b\u6676\u9009').join('星联发卡');
      // 把后台真实配置直接注入首屏：第一次渲染就是现行版本，不闪旧版、不等接口
      const config = readJsonFile(CONFIG_FILE, null);
      if (config) {
        const slim = JSON.stringify(slimConfigImages(config)).replace(/</g, '\\u003c');
        const inject = `<script>try{localStorage.setItem('qinglan_ai_store_config_ssr_v4', JSON.stringify(${slim}));}catch(e){}</script>`;
        html = html.replace(/<body([^>]*)>/i, (m) => m + inject);
      }
      if (!html.includes('fp-guard')) {
        html = html.replace(/<body([^>]*)>/i, (m) => m + MOBILE_FIX + CLICK_BEACON);
      }
      indexCache = { key: cacheKey, buf: Buffer.from(html, 'utf8') };
    }
    return sendBuffer(req, res, 200, indexCache.buf, 'text/html; charset=utf-8', 'public, max-age=60, stale-while-revalidate=300');
  } catch {
    return serveStaticFile(res, filePath);
  }
}

const server = http.createServer(async (req, res) => {
  try {
    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = decodeURIComponent(parsedUrl.pathname);
    const method = (req.method || 'GET').toUpperCase();

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // 健康检查
    if (pathname === '/api/health' && method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        port: PORT,
        dataDir: path.basename(DATA_DIR),
        uptimeSec: Math.round(process.uptime()),
        hasSavedConfig: fs.existsSync(CONFIG_FILE),
        vaultEncrypted: isVaultFileEncrypted(),
        bruteForceGuard: true,
        ordersEnabled: true,
        notifyEnabled: true,
      });
    }

    // 公开读取前台配置（前台自动瘦身大图，后台读原始配置）
    if (pathname === '/api/config' && method === 'GET') {
      const config = readJsonFile(CONFIG_FILE, null);
      const referer = String(req.headers.referer || '');
      const isAdminRead = referer.includes('/admin') || Boolean(extractBearer(req));
      const outConfig = (!isAdminRead && config) ? slimConfigImages(config) : config;
      return sendBuffer(req, res, 200, Buffer.from(JSON.stringify({ ok: true, config: outConfig }), 'utf8'), 'application/json; charset=utf-8', 'no-store');
    }

    // 配置内嵌大图的外链地址（内容哈希命名，可长期缓存）
    if (pathname.startsWith('/api/img/') && method === 'GET') {
      const hash = pathname.slice('/api/img/'.length).split('.')[0];
      if (!IMG_CACHE.has(hash)) rebuildImageCacheFromConfig();
      const img = IMG_CACHE.get(hash);
      if (!img) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('404 Not Found');
      }
      return sendBuffer(req, res, 200, img.buf, img.mime, 'public, max-age=31536000, immutable');
    }

    // 管理员登录（含防爆破限流：连续输错 5 次锁定 15 分钟）
    if (pathname === '/api/auth/login' && method === 'POST') {
      const ip = getClientIp(req);
      const lock = checkLoginLock(ip);
      if (lock.locked) {
        return sendJson(res, 429, {
          ok: false,
          error: `连续输错次数过多，已临时锁定，请约 ${lock.remainMin} 分钟后再试`,
        });
      }
      const body = await readBody(req);
      if (!safeEqualStr(body.password, ADMIN_PASSWORD)) {
        const rec = recordLoginFail(ip);
        if (rec.lockUntil && Date.now() < rec.lockUntil) {
          return sendJson(res, 429, {
            ok: false,
            error: '连续输错已达 5 次，已临时锁定 15 分钟',
          });
        }
        const left = Math.max(0, MAX_LOGIN_FAILS - rec.count);
        return sendJson(res, 401, { ok: false, error: `管理密码错误（还可尝试 ${left} 次）` });
      }
      clearLoginFail(ip);
      const token = signToken({ role: 'admin', exp: Date.now() + TOKEN_TTL_MS });
      return sendJson(res, 200, { ok: true, token, expiresInMs: TOKEN_TTL_MS });
    }

    if (pathname === '/api/auth/check' && method === 'GET') {
      const session = verifyToken(extractBearer(req));
      if (!session) return sendJson(res, 401, { ok: false });
      return sendJson(res, 200, { ok: true, role: session.role });
    }

    if (pathname === '/api/auth/logout' && method === 'POST') {
      return sendJson(res, 200, { ok: true });
    }

    // 管理员保存前台配置（全网访客即时同步）
    if (pathname === '/api/config' && (method === 'PUT' || method === 'POST')) {
      if (!requireAdmin(req, res)) return;
      const body = await readBody(req);
      const nextConfig = body && typeof body.config === 'object' && body.config !== null ? body.config : body;
      if (!nextConfig || typeof nextConfig !== 'object' || Array.isArray(nextConfig)) {
        return sendJson(res, 400, { ok: false, error: '无效的配置对象' });
      }
      writeJsonAtomic(CONFIG_FILE, expandConfigImages(nextConfig));
      return sendJson(res, 200, { ok: true, savedAt: new Date().toISOString() });
    }

    // 隔离卡密库读写（必须鉴权 + AES-256-GCM 加密落盘）
    if (pathname === '/api/vault' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      const envelope = readJsonFile(VAULT_FILE, null);
      if (!envelope) return sendJson(res, 200, { ok: true, vault: {} });
      try {
        const vault = decryptVault(envelope);
        return sendJson(res, 200, { ok: true, vault });
      } catch (err) {
        console.error('[ERROR] Vault decrypt failed:', err.message);
        return sendJson(res, 500, { ok: false, error: '卡密库解密失败，请确认 VAULT_KEY / TOKEN_SECRET 未变动' });
      }
    }

    if (pathname === '/api/vault' && (method === 'PUT' || method === 'POST')) {
      if (!requireAdmin(req, res)) return;
      const body = await readBody(req);
      const nextVault = body && typeof body.vault === 'object' && body.vault !== null ? body.vault : body;
      if (!nextVault || typeof nextVault !== 'object' || Array.isArray(nextVault)) {
        return sendJson(res, 400, { ok: false, error: '无效的卡密库数据' });
      }
      writeJsonAtomic(VAULT_FILE, encryptVault(nextVault));
      return sendJson(res, 200, { ok: true, encrypted: true, savedAt: new Date().toISOString() });
    }


    // 前台提交/更新订单记录（支持虚拟交易与真实交易）
    if (pathname === '/api/orders' && method === 'POST') {
      const body = await readBody(req);
      const item = sanitizeOrderInput(body || {});
      if (!item) {
        return sendJson(res, 400, { ok: false, error: '缺少有效的订单号 orderNo' });
      }
      const orders = loadOrders();
      const idx = orders.findIndex((o) => o && o.orderNo === item.orderNo);
      const nowIso = new Date().toISOString();
      if (idx >= 0) {
        const prev = orders[idx];
        const statusChangedToPaid = prev.status !== item.status && (item.status === '已发卡' || item.status === '已完成');
        const updated = {
          ...prev,
          ...item,
          cardKeys: item.cardKeys || prev.cardKeys || '',
          isRead: statusChangedToPaid ? false : Boolean(prev.isRead),
          serverCreatedAt: prev.serverCreatedAt || nowIso,
          serverUpdatedAt: nowIso,
        };
        orders.splice(idx, 1);
        orders.unshift(updated);
      } else {
        orders.unshift({
          ...item,
          isRead: false,
          serverCreatedAt: nowIso,
          serverUpdatedAt: nowIso,
        });
      }
      saveOrders(orders);
      const shouldPush = idx < 0 || (orders[0] && orders[0].status !== undefined && idx >= 0 && (item.status === '已发卡' || item.status === '已完成'));
      if (shouldPush) {
        const pushText = formatOrderNotifyText(orders[0] || item, idx >= 0);
        const pushTitle = idx >= 0 ? `订单完成：${item.productName}` : `新订单：${item.productName}`;
        dispatchOrderNotifications(pushTitle, pushText, orders[0] || item).catch(() => {});
      }
      return sendJson(res, 200, { ok: true, orderNo: item.orderNo, status: item.status });
    }



    if (pathname === '/api/track/click' && method === 'POST') { bumpStat('clicks'); return sendJson(res, 200, { ok: true }); }
    if (pathname === '/api/stats' && method === 'GET') { const st = loadStats(); return sendJson(res, 200, { ok: true, views: st.views || 0, clicks: st.clicks || 0, since: st.since, updatedAt: st.updatedAt || null }); }

    // 隐私查单：凭下单联系方式只返回本人订单，绝不返回全平台订单
    if (pathname === '/api/orders/query' && method === 'POST') {
      const body = await readBody(req).catch(() => ({}));
      const contact = String((body && body.contact) || '').trim().toLowerCase();
      if (!contact || contact.length < 3) {
        return sendJson(res, 400, { ok: false, error: '请输入下单时预留的手机号 / 邮箱 / 微信号' });
      }
      const mine = loadOrders().filter((o) => String(o.contact || '').trim().toLowerCase() === contact);
      return sendJson(res, 200, { ok: true, orders: mine });
    }

    // 管理员查看订单列表（必须鉴权）
    if (pathname === '/api/orders' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      const orders = loadOrders();
      return sendJson(res, 200, { ok: true, orders, ...summarizeOrders(orders) });
    }

    // 管理员标记订单已读（全部或单条）
    if (pathname === '/api/orders/read' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await readBody(req).catch(() => ({}));
      const targetNo = body && body.orderNo ? String(body.orderNo).trim() : '';
      const orders = loadOrders().map((o) => {
        if (!targetNo || o.orderNo === targetNo) {
          return { ...o, isRead: true };
        }
        return o;
      });
      saveOrders(orders);
      return sendJson(res, 200, { ok: true, ...summarizeOrders(orders) });
    }

    // 管理员清空全部订单
    if (pathname === '/api/orders/clear' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      saveOrders([]);
      return sendJson(res, 200, { ok: true, totalCount: 0, unreadCount: 0, paidCount: 0, totalAmountCny: 0 });
    }

    // 管理员删除单条订单
    if (pathname.startsWith('/api/orders/') && method === 'DELETE') {
      if (!requireAdmin(req, res)) return;
      const orderNo = decodeURIComponent(pathname.slice('/api/orders/'.length)).trim();
      if (!orderNo) {
        return sendJson(res, 400, { ok: false, error: '无效的订单号' });
      }
      const orders = loadOrders().filter((o) => o && o.orderNo !== orderNo);
      saveOrders(orders);
      return sendJson(res, 200, { ok: true, ...summarizeOrders(orders) });
    }


    // 管理员推送通知配置（密钥仅服务端保存，绝不通过 /api/config 暴露）
    if (pathname === '/api/notify/config' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      const envKeys = ['WECOM_WEBHOOK', 'PUSHPLUS_TOKEN', 'SERVERCHAN_SENDKEY', 'TG_BOT_TOKEN', 'TG_CHAT_ID', 'CUSTOM_WEBHOOK_URL'].filter((k) => Boolean(String(process.env[k] || '').trim()));
      return sendJson(res, 200, { ok: true, config: loadNotifyConfig(), envKeys, hasSavedFile: fs.existsSync(NOTIFY_FILE) });
    }

    if (pathname === '/api/notify/config' && (method === 'PUT' || method === 'POST')) {
      if (!requireAdmin(req, res)) return;
      const body = await readBody(req);
      const next = body && typeof body.config === 'object' && body.config !== null ? body.config : body;
      const saved = saveNotifyConfig(next || {});
      return sendJson(res, 200, { ok: true, config: saved });
    }

    if (pathname === '/api/notify/test' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const text = [
        '【测试推送成功】星律晶选新订单提醒已连通',
        `时间：${new Date().toLocaleString('zh-CN', { hour12: false })}`,
        '后续前台下单或预约实体机出租时，将实时向您推送消息。',
      ].join('\n');
      const results = await dispatchOrderNotifications('星律晶选 · 推送测试', text, { test: true });
      return sendJson(res, 200, { ok: true, results });
    }

    // 静态页面路由
    if (pathname === '/' || pathname === '/index.html') {
      return serveIndex(req, res);
    }
    if (pathname === '/admin' || pathname === '/admin/' || pathname === '/admin.html') {
      const adminPath = path.join(PUBLIC_DIR, 'admin.html');
      try {
        let adminHtml = fs.readFileSync(adminPath, 'utf8');
        adminHtml = adminHtml.replace(/data:(image\/[a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=]{8192,})/g, (m, mime, b64) => registerImage(mime, b64) || m);
        return sendBuffer(req, res, 200, Buffer.from(adminHtml, 'utf8'), 'text/html; charset=utf-8', 'no-cache');
      } catch {
        return serveStaticFile(res, adminPath);
      }
    }

    // 其他静态资源（防路径穿越）
    const safeRel = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
    const target = path.join(PUBLIC_DIR, safeRel);
    return serveStaticFile(res, target);
  } catch (err) {
    const status = err && err.status ? err.status : 500;
    console.error('[ERROR]', err);
    return sendJson(res, status, { ok: false, error: status === 413 ? '上传数据超过 15MB 上限' : '服务器内部错误' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`星律晶选轻量后端已启动: http://${HOST}:${PORT}`);
  console.log(`  前台官网: http://localhost:${PORT}/`);
  console.log(`  独立后台: http://localhost:${PORT}/admin`);
  console.log(`  数据目录: ${DATA_DIR}`);
  console.log('  安全防护: 登录防爆破(5次/15分钟) + 卡密库 AES-256-GCM 加密落盘');
  if (ADMIN_PASSWORD === '123') {
    console.log('  [安全提醒] 当前使用默认临时密码 123，正式上线请在 Railway Variables 设置强密码 ADMIN_PASSWORD');
  }
});
