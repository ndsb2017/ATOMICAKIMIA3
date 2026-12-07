const {
    fbRequest,
    hashPassword,
    isHashedPassword,
    getSessionFromReq,
    readJsonBody,
    sendJson,
    sanitizeUser,
    isKelasMatch,
    cleanupOrphanFiles
} = require('./_lib');

const ALLOWED_COLLECTIONS = new Set([
    'Pengguna', 'Materi', 'Tugas', 'Kelas', 'Jadwal', 'Informasi', 'Pesan', 'BerkasGuru', 'Pengaturan', 'Files'
]);

function isSafeKey(key) {
    return typeof key === 'string' && /^[A-Za-z0-9._-]+$/.test(key);
}

function getPublicSettings(raw) {
    const s = raw && typeof raw === 'object' ? raw : {};
    return {
        namaInstitusi: s.namaInstitusi || 'Sistem Akademik Terpadu',
        tahunAjaran: s.tahunAjaran || '2025/2026',
        semester: s.semester || 'Genap',
        linkWebKimia: s.linkWebKimia || 'https://www.kimiadb2.com',
        logoUrl: s.logoUrl || '',
        showLogo: s.showLogo === true || String(s.showLogo || '').trim().toLowerCase() === 'true',
        daftarMapel: Array.isArray(s.daftarMapel) ? s.daftarMapel : null
    };
}

function getAuthenticatedSettings(raw) {
    const s = raw && typeof raw === 'object' ? raw : {};
    return {
        ...getPublicSettings(s),
        cloudinaryCloudName: s.cloudinaryCloudName || '',
        cloudinaryUploadPreset: s.cloudinaryUploadPreset || ''
    };
}

function parseJsonMap(val) {
    if (!val) return {};
    if (typeof val === 'object' && !Array.isArray(val)) return { ...val };
    if (typeof val === 'string') {
        try {
            const parsed = JSON.parse(val);
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
        } catch {}
    }
    return {};
}

function getMergedTaskGrades(tugas) {
    return {
        ...parseJsonMap(tugas?.nilai),
        ...parseJsonMap(tugas?.nilaiMap)
    };
}

function getMergedTaskSubmissions(tugas) {
    return {
        ...parseJsonMap(tugas?.pengumpulan),
        ...parseJsonMap(tugas?.pengumpulanMap)
    };
}

function sanitizeTaskForStudent(tugas, myId) {
    const grades = getMergedTaskGrades(tugas);
    const subs = getMergedTaskSubmissions(tugas);
    const out = { ...tugas };
    delete out.nilai;
    delete out.pengumpulan;
    out.nilaiMap = grades[myId] !== undefined ? { [myId]: grades[myId] } : {};
    out.pengumpulanMap = subs[myId] ? { [myId]: subs[myId] } : {};
    return out;
}

function isOwner(item, user) {
    if (user.role === 'admin') return true;
    if (!item) return false;
    const myName = String(user.nama || '').trim().toLowerCase();
    const myUname = String(user.username || '').trim().toLowerCase();
    const fields = [item.guru, item.penulis, item.siswa].map(v => String(v || '').trim().toLowerCase());
    return fields.includes(myName) || (myUname && fields.includes(myUname));
}

function getTodayWibYmd() {
    try {
        // Format YYYY-MM-DD sesuai waktu Indonesia (WIB / UTC+7)
        const parts = new Intl.DateTimeFormat('en-CA', {
            timeZone: 'Asia/Jakarta',
            year: 'numeric',
            month: '2-digit',
            day: '2-digit'
        }).formatToParts(new Date());
        const y = parts.find(p => p.type === 'year')?.value;
        const m = parts.find(p => p.type === 'month')?.value;
        const d = parts.find(p => p.type === 'day')?.value;
        if (y && m && d) return `${y}-${m}-${d}`;
    } catch {}
    const wib = new Date(Date.now() + 7 * 60 * 60 * 1000);
    return wib.toISOString().slice(0, 10);
}

function isDeadlineExpiredWib(deadlineStr) {
    if (!deadlineStr) return false;
    const raw = String(deadlineStr).trim();
    const ymdMatch = raw.match(/^(\d{4})-(\d{2})-(\d{2})/);
    if (ymdMatch) {
        const deadlineYmd = `${ymdMatch[1]}-${ymdMatch[2]}-${ymdMatch[3]}`;
        return getTodayWibYmd() > deadlineYmd;
    }
    const parsed = new Date(raw);
    if (isNaN(parsed.getTime())) return false;
    const deadlineYmd = new Date(parsed.getTime() + 7 * 60 * 60 * 1000).toISOString().slice(0, 10);
    return getTodayWibYmd() > deadlineYmd;
}

async function getActiveUser(req) {
    const session = getSessionFromReq(req);
    if (!session) return null;
    const user = await fbRequest('GET', `Pengguna/${encodeURIComponent(session.userId)}`);
    if (!user || String(user.status || '').trim().toLowerCase() !== 'aktif') return null;
    return {
        id: String(user.id),
        username: String(user.username || ''),
        nama: String(user.nama || ''),
        role: String(user.role || 'siswa').toLowerCase(),
        info: String(user.info || '')
    };
}

module.exports = async function handler(req, res) {
    try {
        const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        const action = urlObj.searchParams.get('action') || '';

        // =================================================================
        // PUBLIC ENDPOINT: Pengaturan tampilan awal (Login Screen)
        // =================================================================
        if (req.method === 'GET' && action === 'public_settings') {
            const raw = await fbRequest('GET', 'Pengaturan');
            return sendJson(res, 200, getPublicSettings(raw));
        }

        // Semua aksi lainnya wajib login
        const user = await getActiveUser(req);
        if (!user) {
            return sendJson(res, 401, { error: 'Sesi berakhir atau tidak valid. Silakan login kembali.' });
        }

        // =================================================================
        // GET ACTIONS
        // =================================================================
        if (req.method === 'GET') {
            // 1. Load semua data awal sesuai hak akses role
            if (action === 'bootstrap') {
                const [
                    dbPengguna, dbMateri, dbTugas, dbKelas,
                    dbJadwal, dbInformasi, dbPesan, dbBerkasGuru, dbPengaturan
                ] = await Promise.all([
                    fbRequest('GET', 'Pengguna'),
                    fbRequest('GET', 'Materi'),
                    fbRequest('GET', 'Tugas'),
                    fbRequest('GET', 'Kelas'),
                    fbRequest('GET', 'Jadwal'),
                    fbRequest('GET', 'Informasi'),
                    fbRequest('GET', 'Pesan'),
                    fbRequest('GET', 'BerkasGuru'),
                    fbRequest('GET', 'Pengaturan')
                ]);

                const toArray = (obj) => obj ? Object.values(obj).filter(Boolean) : [];
                const users = toArray(dbPengguna).map(u => sanitizeUser(u, user.role)).filter(Boolean);
                let materi = toArray(dbMateri);
                let tugas = toArray(dbTugas);
                const kelas = toArray(dbKelas);
                let jadwal = toArray(dbJadwal);
                let informasi = toArray(dbInformasi).sort((a, b) => (Number(a.orderIndex) || 0) - (Number(b.orderIndex) || 0));
                const berkasGuru = user.role === 'siswa' ? [] : toArray(dbBerkasGuru);

                // Filter pesan: user HANYA menerima pesan miliknya sendiri!
                const myId = user.id;
                const pesan = toArray(dbPesan).filter(p =>
                    String(p.pengirimId) === myId || String(p.penerimaId) === myId
                );

                // Untuk siswa: filter materi, tugas, jadwal, informasi sesuai kelas dan sembunyikan nilai siswa lain
                if (user.role === 'siswa') {
                    materi = materi.filter(m => isKelasMatch(m.kelasTarget, user.info));
                    tugas = tugas
                        .filter(t => isKelasMatch(t.kelasTarget, user.info))
                        .map(t => sanitizeTaskForStudent(t, myId));
                    jadwal = jadwal.filter(j => isKelasMatch(j.kelasTarget, user.info));
                    informasi = informasi.filter(i => isKelasMatch(i.kelasTarget, user.info));
                } else {
                    // Normalisasi tugas untuk guru/admin agar nilaiMap & pengumpulanMap selalu siap pakai
                    tugas = tugas.map(t => ({
                        ...t,
                        nilaiMap: getMergedTaskGrades(t),
                        pengumpulanMap: getMergedTaskSubmissions(t)
                    }));
                }

                return sendJson(res, 200, {
                    users,
                    materi,
                    tugas,
                    kelas,
                    jadwal,
                    informasi,
                    pesan,
                    berkasGuru,
                    settings: getAuthenticatedSettings(dbPengaturan)
                });
            }

            // 2. Polling pesan ringan (hanya milik user login)
            if (action === 'messages') {
                const dbPesan = await fbRequest('GET', 'Pesan');
                const myId = user.id;
                const pesan = (dbPesan ? Object.values(dbPesan).filter(Boolean) : []).filter(p =>
                    String(p.pengirimId) === myId || String(p.penerimaId) === myId
                );
                return sendJson(res, 200, { pesan });
            }

            // 3. Ambil file yang tersimpan di Firebase Files/{fileId}
            if (action === 'file') {
                const fileId = urlObj.searchParams.get('id') || '';
                if (!isSafeKey(fileId)) return sendJson(res, 400, { error: 'ID file tidak valid.' });
                const fileRec = await fbRequest('GET', `Files/${encodeURIComponent(fileId)}`);
                if (!fileRec) return sendJson(res, 404, { error: 'File tidak ditemukan.' });
                return sendJson(res, 200, fileRec);
            }

            // 4. Backup JSON penuh (Khusus Admin)
            if (action === 'backup') {
                if (user.role !== 'admin') {
                    return sendJson(res, 403, { error: 'Hanya Admin yang dapat mengunduh backup database.' });
                }
                const allData = await fbRequest('GET', '');
                return sendJson(res, 200, allData || {});
            }

            return sendJson(res, 400, { error: 'Action GET tidak dikenal.' });
        }

        // =================================================================
        // POST / PUT / PATCH / DELETE ACTIONS
        // =================================================================
        const body = await readJsonBody(req);

        // --- ATOMIC: Siswa upload jawaban tugas (tanpa menimpa siswa lain / nilai) ---
        if (action === 'submit_task' && req.method === 'POST') {
            const tugasId = String(body.tugasId || '');
            if (!isSafeKey(tugasId)) return sendJson(res, 400, { error: 'ID tugas tidak valid.' });

            const tugas = await fbRequest('GET', `Tugas/${encodeURIComponent(tugasId)}`);
            if (!tugas) return sendJson(res, 404, { error: 'Tugas tidak ditemukan.' });

            if (user.role === 'siswa') {
                if (!isKelasMatch(tugas.kelasTarget, user.info)) {
                    return sendJson(res, 403, { error: 'Tugas ini bukan untuk kelas Anda.' });
                }
                if (tugas.deadline && isDeadlineExpiredWib(tugas.deadline)) {
                    return sendJson(res, 400, { error: `Batas waktu pengumpulan tugas (${tugas.deadline}) sudah habis.` });
                }
                const grades = getMergedTaskGrades(tugas);
                const myScore = grades[user.id];
                const kkm = Number(tugas.kkm || 75);
                if (myScore !== undefined && myScore !== '' && Number(myScore) >= kkm) {
                    return sendJson(res, 400, { error: 'Nilai Anda sudah mencapai KKM sehingga tugas sudah terkunci.' });
                }
            }

            const prevSubs = getMergedTaskSubmissions(tugas);
            const prevSub = prevSubs[user.id];

            const submission = {
                url: String(body.url || ''),
                name: String(body.name || 'jawaban'),
                date: new Date().toLocaleDateString('id-ID'),
                submittedAt: new Date().toISOString()
            };
            if (!submission.url) return sendJson(res, 400, { error: 'Tautan file jawaban kosong.' });

            // Atomic PUT hanya pada sub-node siswa ini!
            await fbRequest('PUT', `Tugas/${encodeURIComponent(tugasId)}/pengumpulanMap/${encodeURIComponent(user.id)}`, submission);

            // Bersihkan file lama siswa jika diganti dengan file baru
            if (prevSub && prevSub.url && prevSub.url !== submission.url) {
                await cleanupOrphanFiles(prevSub);
            }

            return sendJson(res, 200, { success: true, submission });
        }

        // --- ATOMIC: Guru/Admin simpan nilai siswa (tanpa menimpa pengumpulan tugas) ---
        if (action === 'save_grades' && req.method === 'POST') {
            if (!['admin', 'guru'].includes(user.role)) {
                return sendJson(res, 403, { error: 'Tidak memiliki akses penilaian.' });
            }
            const tugasId = String(body.tugasId || '');
            if (!isSafeKey(tugasId)) return sendJson(res, 400, { error: 'ID tugas tidak valid.' });

            const tugas = await fbRequest('GET', `Tugas/${encodeURIComponent(tugasId)}`);
            if (!tugas) return sendJson(res, 404, { error: 'Tugas tidak ditemukan.' });
            if (!isOwner(tugas, user)) {
                return sendJson(res, 403, { error: 'Anda hanya dapat menilai tugas milik Anda sendiri.' });
            }

            const incoming = body.grades && typeof body.grades === 'object' ? body.grades : {};
            const cleaned = {};
            for (const [sid, rawVal] of Object.entries(incoming)) {
                if (!isSafeKey(sid)) continue;
                if (rawVal === '' || rawVal === null || rawVal === undefined) {
                    cleaned[sid] = null; // hapus nilai jika dikosongkan
                } else {
                    const normalized = String(rawVal).trim().replace(',', '.');
                    if (normalized !== '' && !isNaN(normalized)) {
                        const num = Number(normalized);
                        if (num >= 0 && num <= 100) cleaned[sid] = num;
                    }
                }
            }

            // Atomic PATCH hanya pada sub-node nilaiMap & hapus field legacy nilai agar tidak konflik
            const merged = { ...getMergedTaskGrades(tugas) };
            for (const [sid, val] of Object.entries(cleaned)) {
                if (val === null) delete merged[sid];
                else merged[sid] = val;
            }
            await fbRequest('PATCH', `Tugas/${encodeURIComponent(tugasId)}`, {
                nilaiMap: merged,
                nilai: null
            });

            return sendJson(res, 200, { success: true, nilaiMap: merged });
        }

        // --- Upload file fallback ke Firebase Files/ (<= 3MB biner / ~4.2MB Base64, aman batas 4.5MB Vercel) ---
        if (action === 'upload_file' && req.method === 'POST') {
            const dataUrl = String(body.data || '');
            const fileName = String(body.name || 'dokumen').slice(0, 180);
            const mimeType = String(body.mimeType || 'application/octet-stream').slice(0, 100);
            if (!dataUrl || !dataUrl.startsWith('data:')) {
                return sendJson(res, 400, { error: 'Data file tidak valid atau gagal dibaca dari perangkat.' });
            }
            if (dataUrl.length > 4.2 * 1024 * 1024) {
                return sendJson(res, 413, { error: 'Ukuran file melebihi batas 3MB untuk penyimpanan langsung. Kompres file atau aktifkan Cloudinary di Pengaturan Sistem.' });
            }
            const fileId = 'F' + Date.now() + Math.floor(Math.random() * 1000);
            await fbRequest('PUT', `Files/${fileId}`, {
                id: fileId,
                name: fileName,
                mimeType,
                data: dataUrl,
                uploadedBy: user.id,
                uploadedAt: new Date().toISOString()
            });
            return sendJson(res, 200, { success: true, url: `fbfile://${fileId}`, id: fileId });
        }

        // --- Pesan Chat: Kirim, Tandai Baca, Hapus Riwayat ---
        if (action === 'chat_send' && req.method === 'POST') {
            const penerimaId = String(body.penerimaId || '');
            const pesanText = String(body.pesan || '').trim();
            if (!isSafeKey(penerimaId) || !pesanText) {
                return sendJson(res, 400, { error: 'Penerima dan isi pesan wajib diisi.' });
            }
            const newMsg = {
                id: 'P' + Date.now() + Math.floor(Math.random() * 1000),
                pengirimId: user.id,
                penerimaId,
                pesan: pesanText,
                waktu: new Date().toISOString(),
                isRead: 'false'
            };
            await fbRequest('PUT', `Pesan/${newMsg.id}`, newMsg);
            return sendJson(res, 200, { success: true, message: newMsg });
        }

        if (action === 'chat_mark_read' && req.method === 'POST') {
            const senderId = String(body.senderId || '');
            if (!isSafeKey(senderId)) return sendJson(res, 400, { error: 'ID pengirim tidak valid.' });
            const dbPesan = await fbRequest('GET', 'Pesan');
            const patchData = {};
            Object.values(dbPesan || {}).filter(Boolean).forEach(p => {
                if (String(p.pengirimId) === senderId && String(p.penerimaId) === user.id && p.isRead !== 'true') {
                    patchData[`${p.id}/isRead`] = 'true';
                }
            });
            if (Object.keys(patchData).length > 0) {
                await fbRequest('PATCH', 'Pesan', patchData);
            }
            return sendJson(res, 200, { success: true });
        }

        if (action === 'chat_clear' && req.method === 'POST') {
            const otherId = String(body.otherId || '');
            if (!isSafeKey(otherId)) return sendJson(res, 400, { error: 'ID kontak tidak valid.' });
            const dbPesan = await fbRequest('GET', 'Pesan');
            const patchData = {};
            const removedMsgs = [];
            Object.values(dbPesan || {}).filter(Boolean).forEach(p => {
                const s = String(p.pengirimId);
                const r = String(p.penerimaId);
                if ((s === user.id && r === otherId) || (s === otherId && r === user.id)) {
                    if (p.id) {
                        patchData[p.id] = null;
                        removedMsgs.push(p);
                    }
                }
            });
            if (Object.keys(patchData).length > 0) {
                await fbRequest('PATCH', 'Pesan', patchData);
                await cleanupOrphanFiles(removedMsgs);
            }
            return sendJson(res, 200, { success: true, deleted: removedMsgs.length });
        }

        // --- Reorder Pengumuman (Guru/Admin) ---
        if (action === 'reorder_info' && req.method === 'POST') {
            if (!['admin', 'guru'].includes(user.role)) {
                return sendJson(res, 403, { error: 'Akses ditolak.' });
            }
            const items = Array.isArray(body.items) ? body.items : [];
            const patchData = {};
            items.forEach((it, idx) => {
                if (it && isSafeKey(String(it.id))) {
                    patchData[`${it.id}/orderIndex`] = idx;
                }
            });
            if (Object.keys(patchData).length > 0) {
                await fbRequest('PATCH', 'Informasi', patchData);
            }
            return sendJson(res, 200, { success: true });
        }

        // --- Impor Pengguna Massal (Admin) ---
        if (action === 'import_users' && req.method === 'POST') {
            if (user.role !== 'admin') return sendJson(res, 403, { error: 'Hanya Admin yang boleh impor pengguna.' });
            const list = Array.isArray(body.users) ? body.users : [];
            if (!list.length) return sendJson(res, 400, { error: 'Data impor kosong.' });

            const existingObj = await fbRequest('GET', 'Pengguna');
            const existingUsernames = new Set(
                Object.values(existingObj || {}).filter(Boolean).map(u => String(u.username || '').trim().toLowerCase())
            );

            const patchData = {};
            const ts = Date.now();
            let imported = 0;
            let skipped = 0;

            list.forEach((u, i) => {
                const uname = String(u.username || '').trim();
                const nama = String(u.nama || '').trim();
                if (!uname || !nama) { skipped++; return; }
                if (existingUsernames.has(uname.toLowerCase())) { skipped++; return; }
                existingUsernames.add(uname.toLowerCase());
                const id = 'U' + ts + '_' + i;
                const rawPwd = String(u.password || 'siswa123');
                patchData[id] = {
                    id,
                    username: uname,
                    password: isHashedPassword(rawPwd) ? rawPwd : hashPassword(rawPwd),
                    nama,
                    role: String(u.role || 'Siswa'),
                    info: String(u.info || ''),
                    status: String(u.status || 'Aktif')
                };
                imported++;
            });

            if (imported > 0) {
                await fbRequest('PATCH', 'Pengguna', patchData);
            }
            return sendJson(res, 200, { success: true, imported, skipped });
        }

        // --- Simpan Pengaturan Sistem (Admin) ---
        if (action === 'save_settings' && req.method === 'POST') {
            if (user.role !== 'admin') return sendJson(res, 403, { error: 'Hanya Admin yang dapat mengubah pengaturan.' });
            const s = body.settings || {};
            const daftarMapel = Array.isArray(s.daftarMapel)
                ? s.daftarMapel.map(m => String(m).trim()).filter(Boolean)
                : [];
            const payload = {
                namaInstitusi: String(s.namaInstitusi || 'Sistem Akademik Terpadu').trim(),
                tahunAjaran: String(s.tahunAjaran || '2025/2026').trim(),
                semester: String(s.semester || 'Genap').trim(),
                linkWebKimia: String(s.linkWebKimia || '').trim(),
                logoUrl: String(s.logoUrl || ''),
                showLogo: s.showLogo ? 'true' : 'false',
                cloudinaryCloudName: String(s.cloudinaryCloudName || '').trim(),
                cloudinaryUploadPreset: String(s.cloudinaryUploadPreset || '').trim(),
                daftarMapel
            };
            await fbRequest('PUT', 'Pengaturan', payload);
            return sendJson(res, 200, { success: true });
        }

        // --- Restore Backup JSON (Admin) ---
        if (action === 'restore_backup' && req.method === 'POST') {
            if (user.role !== 'admin') return sendJson(res, 403, { error: 'Hanya Admin yang dapat merestore database.' });
            const dump = body.backup;
            if (!dump || typeof dump !== 'object' || Array.isArray(dump)) {
                return sendJson(res, 400, { error: 'Format file backup JSON tidak valid.' });
            }
            // Hanya izinkan node koleksi resmi agar tidak merusak struktur
            const cleanDump = {};
            let countNodes = 0;
            for (const key of ALLOWED_COLLECTIONS) {
                if (dump[key] !== undefined) {
                    cleanDump[key] = dump[key];
                    countNodes++;
                }
            }
            if (countNodes === 0) {
                return sendJson(res, 400, { error: 'File JSON tidak mengandung koleksi LMS yang dikenali.' });
            }
            // Pastikan minimal ada 1 akun Admin aktif agar admin tidak terkunci keluar
            if (cleanDump.Pengguna) {
                const admins = Object.values(cleanDump.Pengguna || {}).filter(
                    u => u && String(u.role).toLowerCase() === 'admin' && String(u.status).toLowerCase() === 'aktif'
                );
                if (!admins.length) {
                    return sendJson(res, 400, { error: 'Restore dibatalkan: data Pengguna harus memiliki minimal 1 akun Admin aktif.' });
                }
            }
            await fbRequest('PATCH', '', cleanDump);
            return sendJson(res, 200, { success: true, restoredNodes: Object.keys(cleanDump) });
        }

        // --- Hapus Kelas Beserta Siswa (Admin) ---
        if (action === 'delete_kelas' && (req.method === 'DELETE' || req.method === 'POST')) {
            if (user.role !== 'admin') return sendJson(res, 403, { error: 'Hanya Admin yang dapat menghapus kelas.' });
            const id = String(body.id || '');
            const namaKelas = String(body.namaKelas || '').trim().toLowerCase();
            if (!isSafeKey(id)) return sendJson(res, 400, { error: 'ID kelas tidak valid.' });

            await fbRequest('DELETE', `Kelas/${encodeURIComponent(id)}`);
            const dbUsers = await fbRequest('GET', 'Pengguna');
            const fbUpdates = {};
            Object.values(dbUsers || {}).filter(Boolean).forEach(u => {
                if (String(u.role).toLowerCase() === 'siswa' && String(u.info || '').trim().toLowerCase() === namaKelas) {
                    fbUpdates[u.id] = null;
                }
            });
            if (Object.keys(fbUpdates).length > 0) {
                await fbRequest('PATCH', 'Pengguna', fbUpdates);
            }
            return sendJson(res, 200, { success: true, deletedStudents: Object.keys(fbUpdates).length });
        }

        // --- CRUD RECORD UMUM (Simpan / Hapus dengan RBAC & Orphan File Cleanup) ---
        if (action === 'save_record' && req.method === 'POST') {
            const collection = String(body.collection || '');
            const record = body.record;
            if (!ALLOWED_COLLECTIONS.has(collection) || collection === 'Files' || collection === 'Pengaturan' || collection === 'Pesan') {
                return sendJson(res, 400, { error: 'Koleksi tidak valid untuk operasi ini.' });
            }
            if (!record || typeof record !== 'object' || !isSafeKey(String(record.id || ''))) {
                return sendJson(res, 400, { error: 'ID record tidak valid.' });
            }

            // Cek hak akses per koleksi
            if (['Pengguna', 'Kelas'].includes(collection) && user.role !== 'admin') {
                return sendJson(res, 403, { error: 'Hanya Admin yang dapat mengelola data ini.' });
            }
            if (['Materi', 'Tugas', 'Jadwal', 'Informasi', 'BerkasGuru'].includes(collection) && !['admin', 'guru'].includes(user.role)) {
                return sendJson(res, 403, { error: 'Hanya Guru atau Admin yang dapat mengelola data ini.' });
            }

            const existing = await fbRequest('GET', `${collection}/${encodeURIComponent(record.id)}`);

            // Untuk Guru: cek kepemilikan saat edit
            if (user.role === 'guru' && existing && !isOwner(existing, user)) {
                return sendJson(res, 403, { error: 'Anda tidak dapat mengubah data milik guru lain.' });
            }

            const clean = { ...record };
            delete clean.isEdit;
            delete clean.isManual;

            if (collection === 'Pengguna') {
                // Cek duplikasi username
                const allUsers = await fbRequest('GET', 'Pengguna');
                const targetUname = String(clean.username || '').trim().toLowerCase();
                if (!targetUname) return sendJson(res, 400, { error: 'Username wajib diisi.' });
                const dup = Object.values(allUsers || {}).filter(Boolean).find(u =>
                    String(u.username || '').trim().toLowerCase() === targetUname && String(u.id) !== String(clean.id)
                );
                if (dup) return sendJson(res, 400, { error: `Username "${clean.username}" sudah digunakan.` });

                if (clean.password && String(clean.password).trim() !== '') {
                    clean.password = isHashedPassword(clean.password) ? clean.password : hashPassword(clean.password);
                } else if (existing && existing.password) {
                    clean.password = existing.password;
                } else {
                    return sendJson(res, 400, { error: 'Password wajib diisi untuk akun baru.' });
                }
            }

            if (collection === 'Tugas' && existing) {
                // Jangan pernah menimpa nilaiMap / pengumpulanMap ketika guru hanya mengedit metadata tugas!
                if (existing.nilaiMap) clean.nilaiMap = existing.nilaiMap;
                if (existing.pengumpulanMap) clean.pengumpulanMap = existing.pengumpulanMap;
                if (existing.nilai && !clean.nilaiMap) clean.nilai = existing.nilai;
                if (existing.pengumpulan && !clean.pengumpulanMap) clean.pengumpulan = existing.pengumpulan;
            }

            if (user.role === 'guru') {
                if (collection === 'Materi' || collection === 'Tugas' || collection === 'BerkasGuru') {
                    clean.guru = user.nama;
                }
                if (collection === 'Informasi') {
                    clean.penulis = user.nama;
                }
                if (collection === 'Jadwal' && !clean.guru) {
                    clean.guru = user.nama;
                }
            }

            await fbRequest('PUT', `${collection}/${encodeURIComponent(clean.id)}`, clean);
            return sendJson(res, 200, { success: true });
        }

        if (action === 'delete_record' && (req.method === 'DELETE' || req.method === 'POST')) {
            const collection = String(body.collection || '');
            const id = String(body.id || '');
            if (!ALLOWED_COLLECTIONS.has(collection) || collection === 'Files' || collection === 'Pengaturan') {
                return sendJson(res, 400, { error: 'Koleksi tidak valid.' });
            }
            if (!isSafeKey(id)) return sendJson(res, 400, { error: 'ID tidak valid.' });

            const existing = await fbRequest('GET', `${collection}/${encodeURIComponent(id)}`);
            if (!existing) return sendJson(res, 200, { success: true });

            if (collection === 'Pesan') {
                const isParticipant = String(existing.pengirimId) === user.id || String(existing.penerimaId) === user.id;
                if (!isParticipant && user.role !== 'admin') {
                    return sendJson(res, 403, { error: 'Anda tidak berhak menghapus pesan ini.' });
                }
            } else if (['Pengguna', 'Kelas'].includes(collection)) {
                if (user.role !== 'admin') return sendJson(res, 403, { error: 'Hanya Admin yang dapat menghapus data ini.' });
                if (collection === 'Pengguna' && String(id) === user.id) {
                    return sendJson(res, 400, { error: 'Anda tidak dapat menghapus akun sendiri yang sedang login.' });
                }
            } else {
                if (!['admin', 'guru'].includes(user.role)) return sendJson(res, 403, { error: 'Akses ditolak.' });
                if (user.role === 'guru' && !isOwner(existing, user)) {
                    return sendJson(res, 403, { error: 'Anda hanya dapat menghapus data milik Anda sendiri.' });
                }
            }

            await fbRequest('DELETE', `${collection}/${encodeURIComponent(id)}`);
            // Bersihkan file base64 terkait di node Files/ agar storage Firebase tidak penuh
            await cleanupOrphanFiles(existing);

            return sendJson(res, 200, { success: true });
        }

        return sendJson(res, 400, { error: 'Permintaan API tidak dikenal.' });
    } catch (err) {
        return sendJson(res, err.statusCode || 500, { error: err.message || 'Terjadi kesalahan server.' });
    }
};
