// ==UserScript==
// @name         Jjaptoon Save Chapter
// @namespace    jjaptoon.save-chapter
// @version      1.1.5
// @description  Floating one-chip saver for Jjaptoon reader pages: packs chapter images into a single ZIP file and downloads it via the browser download manager.
// @author       tamvanpr
// @include      /^https?:\/\/([a-z0-9-]+\.)*jjaptoon\d*\.com\/.*$/
// @grant        GM_xmlhttpRequest
// @grant        GM_download
// @connect      *
// @run-at       document-idle
// @noframes
// @updateURL    https://raw.githubusercontent.com/Mochiii99/jjaptoon-save-chapter/main/jjaptoon-save-chapter.user.js
// @downloadURL  https://raw.githubusercontent.com/Mochiii99/jjaptoon-save-chapter/main/jjaptoon-save-chapter.user.js
// ==/UserScript==

(function () {
  'use strict';
  if (window.__jjSaveChapter) return;
  window.__jjSaveChapter = true;

  const site = location.origin;
  const BATCH = 24;              // keys signed per visitsign request
  const CONCURRENT = 6;          // concurrent image downloads
  const IMG_TIMEOUT = 15000;     // ms, GM fetch
  const DL_TIMEOUT = 10000;      // ms, GM_download stall guard

  const log = (...a) => { try { console.info('[jjaptoon-sav]', ...a); } catch (_) {} };

  // ---------- base64 helpers ----------
  const b64ToBuf = (b64) => {
    const s = atob(b64);
    const u = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
    return u.buffer;
  };
  const bufToB64 = (buf) => {
    const u8 = buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf;
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000)
      s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  };

  // ---------- ZIP writer (store-only, no external library) ----------
  const CRC_TABLE = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    CRC_TABLE[i] = c >>> 0;
  }
  function crc32(u8) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }
  function makeZip(files) {
    const enc = new TextEncoder();
    const parts = [], central = [];
    let offset = 0;
    for (const f of files) {
      const name = enc.encode(f.name);
      const data = f.data instanceof Uint8Array ? f.data : new Uint8Array(f.data);
      const crc = crc32(data);
      const lh = new Uint8Array(30 + name.length);
      const lv = new DataView(lh.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true);
      lv.setUint16(8, 0, true);          // STORE (JPEG/PNG already compressed)
      lv.setUint16(10, 0, true);
      lv.setUint16(12, 0, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, data.length, true);
      lv.setUint32(22, data.length, true);
      lv.setUint16(26, name.length, true);
      lv.setUint16(28, 0, true);
      lh.set(name, 30);
      parts.push(lh, data);

      const ch = new Uint8Array(46 + name.length);
      const cv = new DataView(ch.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, 0, true);
      cv.setUint16(14, 0, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, data.length, true);
      cv.setUint32(24, data.length, true);
      cv.setUint16(28, name.length, true);
      cv.setUint16(30, 0, true);
      cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true);
      cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      ch.set(name, 46);
      central.push(ch);
      offset += lh.length + data.length;
    }
    let cSize = 0;
    for (const c of central) cSize += c.length;
    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, files.length, true);
    ev.setUint16(10, files.length, true);
    ev.setUint32(12, cSize, true);
    ev.setUint32(16, offset, true);
    ev.setUint16(20, 0, true);
    return new Blob([...parts, ...central, eocd], { type: 'application/zip' });
  }

  // ---------- RSA-PKCS1-v1_5 public encrypt (BigInt) ----------
  function rsaSpki(pubB64) {
    const d = new Uint8Array(b64ToBuf(pubB64));
    const rd = (i) => {
      let L = d[i]; i++;
      if (L & 0x80) { const nb = L & 0x7f; L = 0; for (let k = 0; k < nb; k++) L = L * 256 + d[i + k]; i += nb; }
      return [L, i];
    };
    const fail = () => { throw new Error('pubkey parse failed'); };
    if (d[0] !== 0x30) fail();
    let i = rd(1)[1];
    const [algLen, alg] = rd(i + 1);
    i = alg + algLen;
    if (d[i] !== 0x03) fail();
    i = rd(i + 1)[1] + 1;
    if (d[i] !== 0x30) fail();
    const rk = rd(i + 1)[1];
    if (d[rk] !== 0x02) fail();
    const [nLen, nStart] = rd(rk + 1);
    let n = d.slice(nStart, nStart + nLen);
    if (n[0] === 0x00) n = n.slice(1);
    if (n.length < 128) fail();
    let v = 0n;
    for (const b of n) v = (v << 8n) | BigInt(b);
    return { n: v, k: n.length };
  }

  function rsaPkcs1v15(msgBytes, R) {
    const k = R.k;
    if (msgBytes.length > k - 11) throw new Error('message too long');
    const psLen = k - 3 - msgBytes.length;
    const ps = crypto.getRandomValues(new Uint8Array(psLen));
    for (let i = 0; i < ps.length; i++)
      while (ps[i] === 0) ps[i] = crypto.getRandomValues(new Uint8Array(1))[0];
    const mb = new Uint8Array(k - 1);
    mb[0] = 0x02;
    mb.set(ps, 1);
    mb.set(msgBytes, 2 + psLen);
    let base = 0n;
    for (const b of mb) base = (base << 8n) | BigInt(b);
    let c = 1n, e = 65537n;
    while (e > 0n) { if (e & 1n) c = (c * base) % R.n; base = (base * base) % R.n; e >>= 1n; }
    const out = new Uint8Array(k);
    for (let i = k - 1; i >= 0; i--) { out[i] = Number(c & 0xffn); c >>= 8n; }
    return out;
  }

  async function getKeys() {
    const html = document.documentElement.innerHTML;
    const pub = (html.match(/pubkey:"(MIIBIjAN[^"]+)"/) || [])[1];
    const aesKey = (html.match(/aesKey:"([^"]+)"/) || [])[1] || 'SiaVoIyFY3XIr5y9HwL7OQ==';
    const aesIv = (html.match(/aesIv:"([^"]+)"/) || [])[1] || '1sc4B1vwVS4/OPc7PM6Qyw==';
    if (!pub) throw new Error('pubkey tidak ada di halaman (coba reload)');
    const aes = await crypto.subtle.importKey('raw', b64ToBuf(aesKey), { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']);
    return { rsa: rsaSpki(pub), aes, iv: b64ToBuf(aesIv) };
  }

  // ---------- API ----------
  async function getChapter(toonId, ord) {
    const r = await fetch(site + '/reader-start?toonId=' + toonId + '&ord=' + ord + '&client=1', { credentials: 'same-origin' });
    if (!r.ok) throw new Error('reader-start HTTP ' + r.status);
    const j = await r.json();
    if (!j || !j.chapter) throw new Error('reader-start: no chapter');
    return j.chapter;
  }

  async function signBatch(keys, K) {
    const enc = new TextEncoder();
    const sign = bufToB64(rsaPkcs1v15(enc.encode('cartoon'), K.rsa));
    const val = bufToB64(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: K.iv }, K.aes, enc.encode(JSON.stringify(keys))));
    const r = await fetch(site + '/api/file/visitsign', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json, text/plain, */*', 'os': 'pc', 'sign': sign },
      body: JSON.stringify({ val })
    });
    if (!r.ok) throw new Error('visitsign HTTP ' + r.status);
    const j = await r.json();
    if (j.code !== 200) throw new Error('visitsign code ' + j.code + ' ' + (j.message || ''));
    const dec = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: K.iv }, K.aes, b64ToBuf(j.data));
    const arr = JSON.parse(new TextDecoder().decode(dec)).data;
    if (!Array.isArray(arr) || arr.length !== keys.length) throw new Error('visitsign response mismatch');
    return arr;
  }

  // ---------- download ----------
  async function toBytes(x) {
    const r = x.response;
    if (r instanceof ArrayBuffer) return r;
    if (r instanceof Uint8Array) return r.buffer;
    if (r && typeof r.arrayBuffer === 'function') return await r.arrayBuffer(); // Blob (some TM builds)
    if (typeof r === 'string') {
      const u = new Uint8Array(r.length);
      for (let i = 0; i < r.length; i++) u[i] = r.charCodeAt(i) & 0xff;
      return u.buffer;
    }
    throw new Error('respons gambar kosong / tak dikenali');
  }

  function gmGetOnce(url, timeout) {
    return new Promise((res, rej) => {
      let done = false;
      let logged = false;
      const fin = (fn, v) => { if (done) return; done = true; clearTimeout(w); fn(v); };
      const w = setTimeout(() => fin(rej, new Error('GM_xmlhttpRequest stall (>20s)')), 20000);
      const ok = (x) => {
        if (!logged) { logged = true; log('GM response', x.status, typeof x.response, x.response && x.response.size || (x.response && x.response.byteLength) || 0); }
        if (x && x.status >= 200 && x.status < 300 && x.response != null) {
          toBytes(x).then(fin.bind(null, res), (e) => fin(rej, e));
        } else {
          fin(rej, Object.assign(new Error('HTTP ' + (x && x.status)), { status: x && x.status }));
        }
      };
      try {
        GM_xmlhttpRequest({
          method: 'GET', url, responseType: 'arraybuffer', timeout: timeout,
          onload: ok,          // Tampermonkey
          onresponse: ok,      // Violentmonkey / Greasemonkey
          onerror: (x) => fin(rej, Object.assign(new Error('network error'), { status: x && x.status })),
          ontimeout: () => fin(rej, new Error('timeout')),
          onabort: () => fin(rej, new Error('aborted'))
        });
      } catch (e) {
        fin(rej, e);
      }
    });
  }

  async function gmGet(url) {
    try {
      return await gmGetOnce(url, IMG_TIMEOUT);
    } catch (e) {
      log('retry gambar:', e.message);
      await new Promise((r) => setTimeout(r, 600));
      return await gmGetOnce(url, IMG_TIMEOUT + 10000);
    }
  }

  function saveBlob(blob, name) {
    const u = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = u; a.download = name;
    a.style.cssText = 'display:none';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 120000);
  }

  async function deliverZip(blob, name) {
    // Primary: browser's own download manager (works on Android Chrome / Samsung / Quetta).
    saveBlob(blob, name);
    log('saveBlob triggered:', name, blob.size, 'bytes');
    // Optional secondary path only if GM_download exists and blob saving was blocked.
    // Kept manual (tap chip again) to avoid double downloads.
    return 'browser';
  }

  // ---------- UI ----------
  const el = (tag, css, text) => {
    const n = document.createElement(tag);
    n.style.cssText = css;
    if (text) n.textContent = text;
    return n;
  };
  const chip = el('div', 'position:fixed;right:16px;bottom:16px;z-index:2147483646;display:none;align-items:center;gap:8px;background:#111827;color:#f9fafb;font:13px/1.4 system-ui,sans-serif;padding:10px 14px;border-radius:999px;box-shadow:0 4px 16px rgba(0,0,0,.45);cursor:pointer;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;touch-action:none');
  const label = el('span', '');
  const bar = el('div', 'width:84px;height:5px;background:#374151;border-radius:3px;overflow:hidden');
  const fill = el('div', 'width:0%;height:100%;background:#22c55e;transition:width .2s');
  const badge = el('span', 'font-size:11px;padding:2px 8px;border-radius:999px;background:#1f2937');
  bar.appendChild(fill);
  chip.append(label, bar, badge, el('span', 'font-size:10px;opacity:.55', 'v1.1.5'));
  document.body.appendChild(chip);

  const progress = (pct, color) => { fill.style.width = pct + '%'; fill.style.background = color || '#22c55e'; };

  let page = null;
  let run = null;
  let phaseText = 'siap';

  async function loadMeta(p) {
    if (p.loading) return;
    p.loading = true;
    label.textContent = 'memuat...';
    try {
      const ch = await getChapter(p.toonId, p.ord);
      if (p !== page) return;
      const sp = typeof ch.sorParams === 'string' ? JSON.parse(ch.sorParams || '{}') : (ch.sorParams || {});
      p.meta = {
        ch,
        pad: Math.max(1, +sp.image_number_width || 1),
        ext: String(ch.dirPre || 'jpg').toLowerCase()
      };
      badge.textContent = ch.crawlerWatermark ? '\u26a0 logo bawaan' : '\u2713 bersih';
      badge.style.background = ch.crawlerWatermark ? '#7f1d1d' : '#14532d';
      label.textContent = '\u2b07 unduh ZIP (' + (+ch.dirRan || 0) + ' hlm)';
    } catch (e) {
      if (p === page) label.textContent = '\u2717 ' + e.message + ' (tap = coba lagi)';
    } finally {
      p.loading = false;
    }
  }

  let lastPath = null;
  function checkNav() {
    if (location.pathname === lastPath) return;
    lastPath = location.pathname;
    const mm = lastPath.match(/\/reader\/(\d+)\/(\d+)/);
    if (page && mm && page.toonId === +mm[1] && page.ord === +mm[2]) return;
    if (run) run.abort = true;
    progress(0);
    badge.textContent = '';
    badge.style.background = '#1f2937';
    if (!mm) { page = null; chip.style.display = 'none'; return; }
    page = { toonId: +mm[1], ord: +mm[2], meta: null, loading: false, zipBlob: null };
    chip.style.display = 'flex';
    if (!hasXhr) { label.textContent = 'pasang via Tampermonkey'; return; }
    loadMeta(page);
  }
  const hasXhr = typeof GM_xmlhttpRequest === 'function';

  async function saveChapter(p) {
    const me = run = { abort: false };
    const { ch, pad, ext } = p.meta;
    const total = +ch.dirRan || 0;
    let completed = 0;
    let failed = 0;

    const say = (text, color) => {
      phaseText = text;
      if (p !== page) return;
      label.textContent = text;
      progress(total ? 100 * completed / total : 0, color);
    };
    // Make each step visible on mobile even if the next step finishes in <1 frame
    const step = async (text, fn) => {
      say(text, '#38bdf8');
      await new Promise((r) => setTimeout(r, 180));
      return await fn();
    };

    try {
      if (!total) throw new Error('jumlah halaman 0');
      say('siapkan kunci...');
      const K = await step('\u2b07 tanda tangan 1/1...', () => getKeys());
      const dir = String(ch.contentDir).trim().replace(/\/+$/, '');
      const nums = Array.from({ length: total }, (_, i) => String(i + 1).padStart(pad, '0'));
      const nBatch = Math.ceil(total / BATCH);
      const files = [];
      const urlsMap = new Array(total);

      // 1. Sign all batches (fast; label kept visible via step())
      for (let b = 0; b < total && !me.abort; b += BATCH) {
        const part = nums.slice(b, b + BATCH);
        const keys = part.map((n) => dir + '/' + n + '.' + ext);
        const urls = await step('\u2b07 tanda tangan ' + (b / BATCH + 1) + '/' + nBatch + '...', async () => {
          try {
            return await signBatch(keys, K);
          } catch (e) {
            if (e.status === 403) {
              const K2 = await getKeys();
              return await signBatch(keys, K2);
            }
            throw e;
          }
        });
        for (let i = 0; i < urls.length; i++) urlsMap[b + i] = urls[i];
      }
      if (me.abort) return;

      // 2. Download all images with concurrency limit
      say('unduh 0/' + total + '...');
      await new Promise((r) => setTimeout(r, 180));
      let index = 0;
      async function worker() {
        while (index < total && !me.abort) {
          const idx = index++;
          const n = nums[idx];
          try {
            const buf = await gmGet(urlsMap[idx]);
            files.push({ name: n + '.' + ext, data: buf });
            completed++;
          } catch (e) {
            log('gagal hlm ' + n, e.message);
            failed++;
            completed++;
          }
          say('unduh ' + completed + '/' + total + (failed ? ' (' + failed + ' gagal)' : '') + '...');
        }
      }
      const workers = [];
      for (let w = 0; w < Math.min(CONCURRENT, total); w++) workers.push(worker());
      await Promise.all(workers);
      if (me.abort) { say('\u23f9 stop di ' + completed + '/' + total, '#f59e0b'); return; }
      if (!files.length) throw new Error('tidak ada gambar berhasil diunduh');

      // 3. Build single ZIP and download once
      say('\uD83D\uDCE6 buat ZIP...');
      const zipBlob = makeZip(files);
      const zipName = 'jja_' + p.toonId + '_ch' + p.ord + '.zip';
      p.zipBlob = zipBlob;
      p.zipName = zipName;
      await deliverZip(zipBlob, zipName);
      progress(100, '#22c55e');
      say('\u2713 ' + files.length + ' hlm \u2192 ' + zipName + ' (tap = simpan ulang)', '#22c55e');
      log('ZIP siap:', zipName, zipBlob.size, 'bytes,', files.length, 'files');
    } catch (e) {
      say('\u2717 ' + e.message, '#ef4444');
      log('error:', e.message, e.stack);
    } finally {
      if (run === me) run = null;
    }
  }

  let pressT = null, held = false;
  chip.addEventListener('pointerdown', () => {
    held = false;
    clearTimeout(pressT);
    pressT = setTimeout(() => {
      held = true;
      if (run) { run.abort = true; label.textContent = 'menghentikan...'; }
    }, 700);
  });
  ['pointerup', 'pointerleave', 'pointercancel'].forEach((ev) => chip.addEventListener(ev, () => clearTimeout(pressT)));
  chip.addEventListener('contextmenu', (e) => e.preventDefault());

  chip.addEventListener('click', () => {
    if (held) { held = false; return; }
    if (!page || !hasXhr) return;
    if (run) { label.textContent = phaseText + ' (tahan = stop)'; return; }
    if (page.zipBlob) {
      saveBlob(page.zipBlob, page.zipName);
      label.textContent = '\u2713 simpan ulang ' + page.zipName;
      log('simpan ulang:', page.zipName);
      return;
    }
    if (page.meta) saveChapter(page);
    else loadMeta(page);
  });

  setInterval(checkNav, 500);
  checkNav();
  log('aktif di', location.href);
})();
