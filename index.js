require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const mysql = require('mysql2/promise');
const axios = require('axios');
const { GoogleGenerativeAI } = require("@google/generative-ai");

const app = express();

// --- INISIALISASI GEMINI AI ---
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);
const aiModel = genAI.getGenerativeModel({ model: "gemini-2.5-flash" });

// --- KONEKSI DATABASE (1 Database, 3 Tabel) ---
const db = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    port: Number(process.env.DB_PORT),
    password: process.env.DB_PASS,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    connectTimeout: 10000, // Batas waktu 10 detik, mencegah bot hang jika jaringan internet lambat
    ssl: {
        rejectUnauthorized: false 
    }
});

// --- SISTEM KEAMANAN (RATE LIMITER & VALIDASI SIGNATURE) ---
const messageTracker = new Map(); 

app.use(express.json({
    verify: (req, res, buf) => {
        req.rawBody = buf; 
    }
}));

function verifyMetaSignature(req, res, next) {
    const signatureHeader = req.headers['x-hub-signature-256'];
    if (!signatureHeader) return res.sendStatus(403);

    const signature = signatureHeader.split('=')[1];
    const expectedSignature = crypto
        .createHmac('sha256', process.env.APP_SECRET)
        .update(req.rawBody)
        .digest('hex');

    const sigBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expectedSignature);

    if (sigBuffer.length === expectedBuffer.length && crypto.timingSafeEqual(sigBuffer, expectedBuffer)) {
        next();
    } else {
        console.error("❌ Signature palsu terdeteksi!");
        return res.sendStatus(403);
    }
}

// --- FUNGSI MENGIRIM PESAN KE WHATSAPP ---
async function sendWhatsAppMessage(to_number, message_text, phone_number_id) {
    try {
        await axios({
            method: 'POST',
            url: `https://graph.facebook.com/v25.0/${phone_number_id}/messages`,
            headers: {
                'Authorization': `Bearer ${process.env.WA_TOKEN}`,
                'Content-Type': 'application/json'
            },
            data: {
                messaging_product: 'whatsapp',
                to: to_number,
                type: 'text',
                text: { body: message_text }
            }
        });
        console.log(`✅ Balasan terkirim ke ${to_number}`);
    } catch (error) {
        console.error("❌ Gagal mengirim balasan WA:", error.response ? error.response.data : error.message);
    }
}

// --- ENDPOINT VERIFIKASI AWAL DARI META ---
app.get('/webhook', (req, res) => {
    let mode = req.query["hub.mode"];
    let token = req.query["hub.verify_token"];
    let challenge = req.query["hub.challenge"];

    if (mode === "subscribe" && token === process.env.VERIFY_TOKEN) {
        console.log("✅ Webhook berhasil diverifikasi oleh Meta!");
        res.status(200).send(challenge);
    } else {
        res.sendStatus(403);
    }
});

// --- ENDPOINT PENERIMA PESAN MASUK ---
app.post('/webhook', verifyMetaSignature, async (req, res) => {
    // Wajib balas 200 OK ke Meta secepatnya agar tidak terjadi error antrean
    res.sendStatus(200);

    let body = req.body;
    if (body.object && body.entry && body.entry[0].changes && body.entry[0].changes[0].value.messages) {
        let metadata = body.entry[0].changes[0].value.metadata;
        let messageData = body.entry[0].changes[0].value.messages[0];
        
        let from = messageData.from; // Nomor WA Pemohon
        
        // Pastikan pesan yang masuk adalah teks, hindari crash jika dikirimi gambar/stiker
        if (messageData.type !== "text" || !messageData.text) {
            console.log(`⚠️ Mengabaikan pesan non-teks dari ${from}`);
            return;
        }
        
        let msg_body = messageData.text.body; // Isi chat dari pemohon
        let phone_number_id = metadata.phone_number_id; // ID Nomor WA Bot-mu
        let currentTime = Date.now();

        // 1. CEK RATE LIMIT (Anti-Spam)
        let userStats = messageTracker.get(from) || { count: 0, firstMessageTime: currentTime };
        if (currentTime - userStats.firstMessageTime > 60000) {
            userStats = { count: 1, firstMessageTime: currentTime };
        } else {
            userStats.count += 1;
        }
        messageTracker.set(from, userStats);

        if (userStats.count > 10) {
            console.warn(`⚠️ Spam dari ${from}. Pesan diabaikan.`);
            return; 
        }

        console.log(`📩 Chat Masuk dari ${from}: ${msg_body}`);

        try {
            // 2. LANGKAH AI PERTAMA: EKSTRAKSI NOMOR TIKET
            const promptEkstraksi = `Ekstrak nomor tiket perizinan dari pesan ini: "${msg_body}".
            Hanya balas dengan nomor tiketnya saja. Jika tidak ada angka/nomor tiket sama sekali, balas "KOSONG".`;
            
            const resultEkstraksi = await aiModel.generateContent(promptEkstraksi);
            const nomorTiket = resultEkstraksi.response.text().trim();

            if (nomorTiket === "KOSONG") {
                await sendWhatsAppMessage(from, "Halo! Silakan ketikkan nomor tiket atau nomor registrasi permohonan Anda untuk mengecek status perizinan.", phone_number_id);
                return;
            }

            // 3. ROUTING & QUERY MYSQL
            let hasilPencarian = null;
            let statusSistem = "OK";
            
            try {
                // Pola 1: SiCANTIK (Format: 1234-2026, mengandung '-')
                if (nomorTiket.includes('-')) {
                    const [rows] = await db.execute('SELECT jenis_izin,nama,nama_proses,status,start_date,end_date FROM proses WHERE status="Proses" AND no_permohonan = ?', [nomorTiket]);
                    hasilPencarian = rows;
                } 
                // Pola 2: MPPD (Format: 2026.1234, mengandung '.')
                else if (nomorTiket.includes('.')) {
                    const [rows] = await db.execute('SELECT nama,profesi,keterangan FROM mppd WHERE nomor_register = ?', [nomorTiket]);
                    hasilPencarian = rows;
                } 
                // Pola 3: SIMPEL (Format token acak/hex: 6a27bfd8067fa)
                else if (/^[a-zA-Z0-9]+$/.test(nomorTiket)) {
                    const [rows] = await db.execute('SELECT pemohon,daftar,confirm,rekomendasi,review,otorisasi,tte FROM simpel WHERE token = ?', [nomorTiket]);
                    hasilPencarian = rows;
                } 
                else {
                    hasilPencarian = []; // Tidak dikenali
                }
            } catch (dbError) {
                console.error("Gagal koneksi DB/Timeout:", dbError.message);
                statusSistem = "ERROR_JARINGAN";
            }

            // 4. SIAPKAN DATA UNTUK DIBACA AI
            let dataUntukAI = "";
            if (statusSistem === "ERROR_JARINGAN") {
                dataUntukAI = "[SISTEM ERROR: JARINGAN INTERNET SEDANG LAMBAT/TERGANGGU]";
            } else if (hasilPencarian && hasilPencarian.length > 0) {
                // Menggabungkan hasil JSON agar AI mengerti strukturnya
                dataUntukAI = `Data ditemukan: ${JSON.stringify(hasilPencarian[0])}`;
            } else {
                dataUntukAI = "Nomor tiket tidak ditemukan di sistem SiCANTIK, MPPD, maupun SIMPEL.";
            }

            // 5. LANGKAH AI KEDUA: MERANGKAI BALASAN
            const promptBalasan = `Kamu adalah asisten layanan perizinan publik yang ramah.
            
            Pesan warga: "${msg_body}"
            Data dari database MySQL: "${dataUntukAI}"
            
            Tugasmu:
            1. Jika Data dari database berisi "[SISTEM ERROR: JARINGAN INTERNET SEDANG LAMBAT/TERGANGGU]", mohon maaf kepada pemohon dan jelaskan bahwa pengecekan tertunda karena adanya isu jaringan internet yang lambat, mohon coba lagi nanti.
            2. Jika data ditemukan, beritahu status perizinannya dengan bahasa yang mudah dipahami, humanis, dan informatif.
            3. Jika data tidak ditemukan, sampaikan dengan sopan.
            4. Jika status SK Diterbitkan, Survey IKM, Izin Selesai, Penyerahan Izin  beritahu dengan sopan bahwa izin telah selesai dan dokumen izin dapat didownload di dalam aplikasi atau dilink
            5. Jika ada tanggal rubah ke format bahasa indonesia, contoh 2026-06-15 menjadi 15 Juni 2026
            6. Gunakan bahasa Indonesia yang santai tapi tetap profesional (tidak kaku seperti robot).`;

            const resultBalasan = await aiModel.generateContent(promptBalasan);
            const teksBalasan = resultBalasan.response.text();

            // 6. KIRIM BALASAN KE WA PEMOHON
            await sendWhatsAppMessage(from, teksBalasan, phone_number_id);

        } catch (error) {
            console.error("❌ Terjadi kesalahan pada proses AI / Sistem:", error);
            await sendWhatsAppMessage(from, "Mohon maaf, layanan pengecekan sedang mengalami gangguan. Silakan coba beberapa saat lagi.", phone_number_id);
        }
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`🚀 Chatbot Perizinan Siap Melayani di Port ${PORT}`);
});