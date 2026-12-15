# TMMIN ⇄ INTACS Monitoring

Aplikasi monitoring order delivery TMMIN ⇄ INTACS menggunakan **Supabase** dan **Vercel**.

## Struktur File
- `index.html` — Antarmuka utama aplikasi web
- `vercel.json` — Konfigurasi routing & cache Vercel
- `schema.sql` — Query SQL untuk membuat tabel & fungsi di Supabase
- `js/config.js` — Konfigurasi URL & Key Supabase (isi di sini)
- `js/supabase-api.js` — Adapter koneksi ke database Supabase

## Langkah Setup
1. Jalankan seluruh isi file `schema.sql` di **SQL Editor** Supabase.
2. Buka `js/config.js`, lalu isi `SUPABASE_URL` dan `SUPABASE_KEY` milikmu.
3. Upload seluruh folder ini ke GitHub dan hubungkan ke Vercel.
4. Login awal: username **`admin`**, password **`admin123`**.
