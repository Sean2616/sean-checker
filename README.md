# Sean Gmail Checker (Public Edition)

Website pengecek status akun Gmail & Outlook massal (**Live / Verify / Disabled / Unregistered**) bergaya Neo-Brutalist **Sean Premium**, siap dibuka untuk publik di Vercel dengan API Key tersembunyi di server.

## Environment Variables di Vercel
Tambahkan di **Vercel Dashboard → Settings → Environment Variables**:

| Nama Variabel | Wajib? | Keterangan |
| --- | --- | --- |
| `SONJJ_API_KEY` | **Wajib** | API Key dari `https://my.sonjj.com` (Bisa 1 key atau banyak key dipisah koma `key1,key2,key3` untuk rotasi kuota otomatis!) |
| `ADMIN_PASSWORD` | Opsional (Disarankan) | Password untuk membuka **🔒 Owner** di footer agar kamu bebas batas IP publik (`500` akun/cek) |
| `PUBLIC_MAX_PER_CHECK` | Opsional | Maksimal akun per sekali klik untuk pengunjung umum (default: `15`) |
| `PUBLIC_HOURLY_LIMIT` | Opsional | Maksimal kuota cek per IP per jam untuk pengunjung umum (default: `30`) |
| `GMAILCHECK_API_KEY` | Opsional | Cadangan API Key dari `https://gmailcheck.live` bila ingin fallback tambahan |
