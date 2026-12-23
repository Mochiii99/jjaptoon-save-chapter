# Jjaptoon Save Chapter

Tampermonkey userscript untuk menyimpan semua gambar chapter Jjaptoon langsung ke folder **Download** HP/PC, tanpa ZIP dan tanpa prompt izin multiple-download.

## Install

1. Pasang [Tampermonkey](https://www.tampermonkey.net/) di browser.
2. Buka URL install:
   https://raw.githubusercontent.com/Mochiii99/jjaptoon-save-chapter/main/jjaptoon-save-chapter.user.js
3. Tampermonkey akan menampilkan dialog instalasi → klik **Install**.
4. Buka halaman reader Jjaptoon (`/reader/<toonId>/<ord>`). Chip hitam kecil muncul di pojok kanan-bawah.
5. Ketuk chip untuk mengunduh semua halaman; **tahan 700 ms** untuk menghentikan.

## Auto-update

Skrip memiliki `@updateURL` dan `@downloadURL` yang mengarah ke file di repo ini. Tampermonkey otomatis mengecek versi baru (`@version`) dan memperbarui skrip saat halaman dibuka. Update manual: **Tampermonkey → Dashboard → klik tombol update / "Check for updates"**.

## Catatan

- Badge `✓ bersih` / `⚠ logo bawaan` mencerminkan flag `crawlerWatermark` dari situs. Bila `⚠`, logo `"짭툰 짭툰.com"` sudah tertanam di file sumber Situs — tidak bisa dihapus dari sisi klien.
- Kriptografi: RSA PKCS#1 v1.5 murni BigInt (kompatibel di mobile browser yang tidak mendukung `importKey` RSA di WebCrypto) + AES-CBC via WebCrypto. Kunci publik diambil dinamis dari halaman agar tahan rotasi domain.
- File hasil diberi nama `jja_<toonId>_ch<ord>_<NNN>.jpg`.
