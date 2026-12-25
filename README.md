# Jjaptoon Save Chapter

Tampermonkey userscript untuk menyimpan semua gambar chapter Jjaptoon ke folder **Download** HP/PC dalam **satu file ZIP** (`jja_<toonId>_ch<ord>.zip`). Satu file = satu prompt download, jadi tidak terkena blokir multiple-download browser mobile.

## Install

1. Pasang [Tampermonkey](https://www.tampermonkey.net/) di browser.
2. Buka URL install:
   https://raw.githubusercontent.com/Mochiii99/jjaptoon-save-chapter/main/jjaptoon-save-chapter.user.js
3. Tampermonkey akan menampilkan dialog instalasi → klik **Install**.
4. Buka halaman reader Jjaptoon (`/reader/<toonId>/<ord>`). Chip hitam kecil muncul di pojok kanan-bawah.
5. Ketuk chip → gambar diunduh dan dikemas jadi satu `.zip`; ketuk lagi untuk menyimpan ulang ZIP yang sudah jadi; **tahan 700 ms** untuk menghentikan proses.

## Auto-update

Skrip memiliki `@updateURL` dan `@downloadURL` yang mengarah ke file di repo ini. Tampermonkey otomatis mengecek versi baru (`@version`) dan memperbarui skrip saat halaman dibuka. Update manual: **Tampermonkey → Dashboard → "Check for updates"**.

## Catatan

- Sejak **v1.1.0** hasil berupa **satu ZIP** (tanpa `@require` pustaka eksternal — writer ZIP store-only bawaan, jadi tidak bergantung pada CDN). Nama file di dalam ZIP: `001.jpg`, `002.jpg`, ... sesuai `dirPre` dan `image_number_width` situs.
- Badge `✓ bersih` / `⚠ logo bawaan` mencerminkan flag `crawlerWatermark` dari situs. Bila `⚠`, logo `"짭툰 짭툰.com"` sudah tertanam di file sumber situs — tidak bisa dihapus dari sisi klien.
- Kriptografi: RSA PKCS#1 v1.5 murni BigInt (kompatibel di mobile browser yang tidak mendukung `importKey` RSA di WebCrypto) + AES-CBC via WebCrypto. Kunci publik diambil dinamis dari halaman agar tahan rotasi domain.
- Jika download tidak muncul: cek izin download browser / mode inkognito, dan pastikan skrip dijalankan di browser tempat Tampermonkey terpasang.
