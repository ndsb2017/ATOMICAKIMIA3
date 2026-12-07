const {
    fbRequest,
    hashPassword,
    isHashedPassword,
    verifyPassword,
    getSessionFromReq,
    setSessionCookie,
    clearSessionCookie,
    readJsonBody,
    sendJson
} = require('./_lib');

module.exports = async function handler(req, res) {
    try {
        // GET /api/auth -> Cek sesi aktif (persistent login)
        if (req.method === 'GET') {
            const session = getSessionFromReq(req);
            if (!session) {
                return sendJson(res, 200, { authenticated: false });
            }
            const user = await fbRequest('GET', `Pengguna/${encodeURIComponent(session.userId)}`);
            if (!user || String(user.status || '').trim().toLowerCase() !== 'aktif') {
                clearSessionCookie(req, res);
                return sendJson(res, 200, { authenticated: false });
            }
            return sendJson(res, 200, {
                authenticated: true,
                user: {
                    id: user.id,
                    username: user.username,
                    nama: user.nama,
                    role: String(user.role || 'siswa').toLowerCase(),
                    info: user.info || '',
                    status: user.status
                }
            });
        }

        // DELETE /api/auth -> Logout
        if (req.method === 'DELETE') {
            clearSessionCookie(req, res);
            return sendJson(res, 200, { success: true });
        }

        // POST /api/auth -> Login atau Ganti Password
        if (req.method === 'POST') {
            const body = await readJsonBody(req);
            const action = body.action || 'login';

            if (action === 'change_password') {
                const session = getSessionFromReq(req);
                if (!session) return sendJson(res, 401, { error: 'Sesi tidak valid. Silakan login ulang.' });

                const oldPass = String(body.passwordLama || '');
                const newPass = String(body.passwordBaru || '');
                if (newPass.length < 6) {
                    return sendJson(res, 400, { error: 'Password baru minimal 6 karakter.' });
                }

                const user = await fbRequest('GET', `Pengguna/${encodeURIComponent(session.userId)}`);
                if (!user) return sendJson(res, 404, { error: 'Pengguna tidak ditemukan.' });

                if (oldPass && !verifyPassword(oldPass, user.password)) {
                    return sendJson(res, 400, { error: 'Password lama tidak sesuai.' });
                }

                const hashed = hashPassword(newPass);
                await fbRequest('PATCH', `Pengguna/${encodeURIComponent(session.userId)}`, { password: hashed });
                return sendJson(res, 200, { success: true });
            }

            if (action === 'login') {
                const uname = String(body.username || '').trim().toLowerCase();
                const pwd = String(body.password || '');
                if (!uname || !pwd) {
                    return sendJson(res, 400, { error: 'Username dan password wajib diisi.' });
                }

                let usersObj = await fbRequest('GET', 'Pengguna');
                if (!usersObj) {
                    const defaultAdmin = {
                        id: 'U-001',
                        username: 'admin',
                        password: hashPassword('admin123'),
                        nama: 'Admin Utama',
                        role: 'Admin',
                        info: 'Sistem',
                        status: 'Aktif'
                    };
                    await fbRequest('PUT', 'Pengguna/U-001', defaultAdmin);
                    usersObj = { 'U-001': defaultAdmin };
                }

                const users = Object.values(usersObj || {}).filter(Boolean);
                const user = users.find(u => String(u.username || '').trim().toLowerCase() === uname);

                if (!user || !verifyPassword(pwd, user.password)) {
                    return sendJson(res, 401, { error: 'Username atau Password salah.' });
                }
                if (String(user.status || '').trim().toLowerCase() !== 'aktif') {
                    return sendJson(res, 403, { error: 'Akun Anda sedang nonaktif. Hubungi Admin.' });
                }

                // Auto-upgrade password lama (plain-text) ke salted PBKDF2 hash saat login sukses
                if (!isHashedPassword(user.password)) {
                    try {
                        await fbRequest('PATCH', `Pengguna/${encodeURIComponent(user.id)}`, {
                            password: hashPassword(pwd)
                        });
                    } catch (e) {
                        console.warn('Gagal migrasi hash password:', e.message);
                    }
                }

                const role = String(user.role || 'siswa').toLowerCase();
                setSessionCookie(req, res, {
                    userId: String(user.id),
                    role,
                    nama: user.nama || '',
                    username: user.username || '',
                    info: user.info || ''
                });

                return sendJson(res, 200, {
                    authenticated: true,
                    user: {
                        id: user.id,
                        username: user.username,
                        nama: user.nama,
                        role,
                        info: user.info || '',
                        status: user.status
                    }
                });
            }

            return sendJson(res, 400, { error: 'Action tidak dikenal.' });
        }

        return sendJson(res, 405, { error: 'Method tidak diizinkan.' });
    } catch (err) {
        return sendJson(res, err.statusCode || 500, { error: err.message || 'Terjadi kesalahan server.' });
    }
};
