'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '8080', 10) || 8080;
const HOST = process.env.HOST || '0.0.0.0';
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '123');
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 15 * 1024 * 1024; // 15MB (支持 Base64 图片/Logo)

const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public')) ? path.join(__dirname, 'public') : __dirname;
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const CONFIG_FILE = path.join(DATA_DIR, 'store_config.json');
const VAULT_FILE = path.join(DATA_DIR, 'cardkeys_vault.json');

// 签名密钥：建议在 Railway Variables 配置 TOKEN_SECRET；未配置时自动基于随机值 + 密码派生
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto
  .createHash('sha256')
  .update(`prism_lite_secret::${ADMIN_PASSWORD}::${process.env.RAILWAY_PROJECT_ID || 'local'}`)
  .digest('hex');

fs.mkdirSync(DATA_DIR, { recursive: true });

function safeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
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

const server = http.createServer(async (req, res) => {
  try {
    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = decodeURIComponent(parsedUrl.pathname);
    const method = (req.method || 'GET').toUpperCase();

    // CORS 预检（同域部署时无需跨域，仅保留安全默认）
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
      });
    }

    // 公开读取前台配置
    if (pathname === '/api/config' && method === 'GET') {
      const config = readJsonFile(CONFIG_FILE, null);
      return sendJson(res, 200, { ok: true, config });
    }

    // 管理员登录
    if (pathname === '/api/auth/login' && method === 'POST') {
      const body = await readBody(req);
      if (!safeEqualStr(body.password, ADMIN_PASSWORD)) {
        return sendJson(res, 401, { ok: false, error: '管理密码错误' });
      }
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
      writeJsonAtomic(CONFIG_FILE, nextConfig);
      return sendJson(res, 200, { ok: true, savedAt: new Date().toISOString() });
    }

    // 隔离卡密库读写（必须鉴权，前台永远不可访问）
    if (pathname === '/api/vault' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      const vault = readJsonFile(VAULT_FILE, {});
      return sendJson(res, 200, { ok: true, vault });
    }

    if (pathname === '/api/vault' && (method === 'PUT' || method === 'POST')) {
      if (!requireAdmin(req, res)) return;
      const body = await readBody(req);
      const nextVault = body && typeof body.vault === 'object' && body.vault !== null ? body.vault : body;
      if (!nextVault || typeof nextVault !== 'object' || Array.isArray(nextVault)) {
        return sendJson(res, 400, { ok: false, error: '无效的卡密库数据' });
      }
      writeJsonAtomic(VAULT_FILE, nextVault);
      return sendJson(res, 200, { ok: true, savedAt: new Date().toISOString() });
    }

    // 静态页面路由
    if (pathname === '/' || pathname === '/index.html') {
      return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
    }
    if (pathname === '/admin' || pathname === '/admin/' || pathname === '/admin.html') {
      return serveStaticFile(res, path.join(PUBLIC_DIR, 'admin.html'));
    }

    // 其他 public 静态资源（防路径穿越）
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
  if (ADMIN_PASSWORD === '123') {
    console.log('  [安全提醒] 当前使用默认临时密码 123，正式部署到 Railway 时请在 Variables 设置强密码 ADMIN_PASSWORD');
  }
});
