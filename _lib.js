const crypto = require('crypto');

const SESSION_COOKIE_NAME = 'lms_session';
const SESSION_MAX_AGE_SEC = 60 * 60 * 24 * 7; // 7 hari

function getConfig() {
    const fbUrl = (process.env.FB_URL || '').trim().replace(/\/+$/, '');
    const fbSecret = (process.env.FB_SECRET || '').trim();
    const sessionSecret = (process.env.SESSION_SECRET || '').trim() ||
        (fbSecret ? crypto.createHash('sha256').update('lms-session::' + fbSecret).digest('hex') : '');

    if (!fbUrl || !fbSecret) {
        const err = new Error('Server belum dikonfigurasi: atur Environment Variable FB_URL dan FB_SECRET di Vercel.');
        err.statusCode = 500;
        throw err;
    }
    return { fbUrl, fbSecret, sessionSecret };
}

function buildFbUrl(path = '') {
    const { fbUrl, fbSecret } = getConfig();
    const clean = String(path || '').replace(/^\/+/, '').replace(/\/+$/, '');
    return `${fbUrl}/${clean}.json?auth=${encodeURIComponent(fbSecret)}`;
}

async function fbRequest(method, path = '', body = undefined) {
    const opts = { method, headers: {} };
    if (body !== undefined) {
        opts.headers['Content-Type'] = 'application/json';
        opts.body = JSON.stringify(body);
    }
    const res = await fetch(buildFbUrl(path), opts);
    if (!res.ok) {
        const txt = await res.text().catch(() => '');
        const err = new Error(`Firebase HTTP ${res.status}${txt ? ': ' + txt.slice(0, 120) : ''}`);
        err.statusCode = res.status >= 500 ? 502 : res.status;
        throw err;
    }
    if (method === 'DELETE') return true;
    return await res.json();
}

// =================================================================
// PASSWORD HASHING (PBKDF2-SHA256 + Backward Compatibility Plaintext)
// =================================================================
function hashPassword(plainPassword) {
    const salt = crypto.randomBytes(16).toString('hex');
    const iterations = 100000;
    const derived = crypto.pbkdf2Sync(String(plainPassword), salt, iterations, 32, 'sha256').toString('hex');
    return `pbkdf2$${iterations}$${salt}$${derived}`;
}

function isHashedPassword(stored) {
    return typeof stored === 'string' && stored.startsWith('pbkdf2$');
}

function verifyPassword(plainPassword, storedPassword) {
    if (storedPassword === undefined || storedPassword === null) return false;
    const stored = String(storedPassword);
    const plain = String(plainPassword);
    if (isHashedPassword(stored)) {
        const parts = stored.split('$');
        if (parts.length !== 4) return false;
        const iterations = Number(parts[1]);
        const salt = parts[2];
        const expectedHex = parts[3];
        if (!iterations || !salt || !expectedHex) return false;
        const derivedHex = crypto.pbkdf2Sync(plain, salt, iterations, 32, 'sha256').toString('hex');
        const a = Buffer.from(derivedHex, 'hex');
        const b = Buffer.from(expectedHex, 'hex');
        if (a.length !== b.length) return false;
        return crypto.timingSafeEqual(a, b);
    }
    // Kompatibilitas mundur untuk password lama yang belum di-hash
    const a = Buffer.from(plain);
    const b = Buffer.from(stored);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
}

// =================================================================
// SESSION TOKEN (HMAC-SHA256 Signed Cookie)
// =================================================================
function base64UrlEncode(str) {
    return Buffer.from(str, 'utf8').toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(str) {
    let b64 = String(str).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    return Buffer.from(b64, 'base64').toString('utf8');
}

function signSession(payload) {
    const { sessionSecret } = getConfig();
    const data = {
        ...payload,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + SESSION_MAX_AGE_SEC
    };
    const encoded = base64UrlEncode(JSON.stringify(data));
    const sig = crypto.createHmac('sha256', sessionSecret).update(encoded).digest('base64')
        .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    return `${encoded}.${sig}`;
}

function verifySessionToken(token) {
    if (!token || typeof token !== 'string' || !token.includes('.')) return null;
    const { sessionSecret } = getConfig();
    const [encoded, sig] = token.split('.');
    if (!encoded || !sig) return null;
    const expectedSig = crypto.createHmac('sha256', sessionSecret).update(encoded).digest('base64')
        .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    const a = Buffer.from(sig);
    const b = Buffer.from(expectedSig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    try {
        const data = JSON.parse(base64UrlDecode(encoded));
        if (!data || !data.userId || !data.exp || data.exp < Math.floor(Date.now() / 1000)) {
            return null;
        }
        return data;
    } catch {
        return null;
    }
}

function parseCookies(req) {
    const header = req.headers.cookie || '';
    const out = {};
    header.split(';').forEach(part => {
        const idx = part.indexOf('=');
        if (idx > -1) {
            const k = part.slice(0, idx).trim();
            const v = part.slice(idx + 1).trim();
            out[k] = decodeURIComponent(v);
        }
    });
    return out;
}

function getSessionFromReq(req) {
    const cookies = parseCookies(req);
    return verifySessionToken(cookies[SESSION_COOKIE_NAME]);
}

function isSecureReq(req) {
    const proto = req.headers['x-forwarded-proto'] || '';
    return proto === 'https' || process.env.VERCEL === '1';
}

function setSessionCookie(req, res, payload) {
    const token = signSession(payload);
    const parts = [
        `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
        'Path=/',
        'HttpOnly',
        'SameSite=Lax',
        `Max-Age=${SESSION_MAX_AGE_SEC}`
    ];
    if (isSecureReq(req)) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req, res) {
    const parts = [
        `${SESSION_COOKIE_NAME}=`,
        'Path=/',
        'HttpOnly',
        'SameSite=Lax',
        'Max-Age=0'
    ];
    if (isSecureReq(req)) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
}

// =================================================================
// REQUEST / RESPONSE & SANITIZATION HELPERS
// =================================================================
async function readJsonBody(req) {
    if (req.body && typeof req.body === 'object') return req.body;
    if (typeof req.body === 'string' && req.body.trim()) {
        return JSON.parse(req.body);
    }
    return await new Promise((resolve, reject) => {
        let raw = '';
        req.on('data', chunk => {
            raw += chunk;
            if (raw.length > 6 * 1024 * 1024) {
                reject(Object.assign(new Error('Payload terlalu besar (maks 6MB).'), { statusCode: 413 }));
            }
        });
        req.on('end', () => {
            if (!raw.trim()) return resolve({});
            try { resolve(JSON.parse(raw)); } catch { reject(Object.assign(new Error('Body JSON tidak valid.'), { statusCode: 400 })); }
        });
        req.on('error', reject);
    });
}

function sendJson(res, statusCode, payload) {
    res.statusCode = statusCode;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify(payload));
}

function sanitizeUser(u, viewerRole) {
    if (!u || typeof u !== 'object') return null;
    const base = {
        id: u.id,
        nama: u.nama || '',
        role: u.role || 'Siswa',
        info: u.info || '',
        status: u.status || 'Aktif'
    };
    if (viewerRole === 'admin' || viewerRole === 'guru') {
        base.username = u.username || '';
    }
    return base;
}

function normalizeKelasArray(kelasTarget) {
    if (!kelasTarget) return ['SEMUA'];
    if (Array.isArray(kelasTarget)) {
        const arr = kelasTarget.map(s => String(s).trim().toUpperCase()).filter(Boolean);
        return arr.length ? arr : ['SEMUA'];
    }
    const arr = String(kelasTarget).split(',').map(s => s.trim().toUpperCase()).filter(Boolean);
    return arr.length ? arr : ['SEMUA'];
}

function isKelasMatch(targetStr, studentKelas) {
    const arr = normalizeKelasArray(targetStr);
    if (arr.includes('SEMUA')) return true;
    const sKelas = String(studentKelas || '').trim().toUpperCase();
    return Boolean(sKelas) && arr.includes(sKelas);
}

function extractFbFileIds(value, found = new Set()) {
    if (!value) return found;
    if (typeof value === 'string') {
        const regex = /fbfile:\/\/([A-Za-z0-9_-]+)/g;
        let m;
        while ((m = regex.exec(value)) !== null) {
            found.add(m[1]);
        }
        return found;
    }
    if (Array.isArray(value)) {
        value.forEach(v => extractFbFileIds(v, found));
    } else if (typeof value === 'object') {
        Object.values(value).forEach(v => extractFbFileIds(v, found));
    }
    return found;
}

async function cleanupOrphanFiles(recordObj) {
    const ids = Array.from(extractFbFileIds(recordObj));
    if (!ids.length) return;
    const patch = {};
    ids.forEach(id => { patch[id] = null; });
    try {
        await fbRequest('PATCH', 'Files', patch);
    } catch (e) {
        console.warn('Gagal membersihkan file yatim piatu:', e.message);
    }
}

module.exports = {
    fbRequest,
    hashPassword,
    isHashedPassword,
    verifyPassword,
    getSessionFromReq,
    setSessionCookie,
    clearSessionCookie,
    readJsonBody,
    sendJson,
    sanitizeUser,
    normalizeKelasArray,
    isKelasMatch,
    cleanupOrphanFiles
};
