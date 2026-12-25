// ==UserScript==
// @name         Jjaptoon Save Chapter
// @namespace    jjaptoon.save-chapter
// @version      1.1.0
// @description  Floating one-chip saver for Jjaptoon reader pages: packs chapter images into a single clean ZIP file and downloads it instantly.
// @author       tamvanpr
// @include      /^https?:\/\/([a-z0-9-]+\.)*jjaptoon\d*\.com\/.*$/
// @require      https://cdn.jsdelivr.net/npm/jszip@3.10.1/dist/jszip.min.js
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
  const IMG_TIMEOUT = 30000;     // ms, GM fetch
  const DL_TIMEOUT = 60000;      // ms, GM_download stall guard

  const log = (...a) => { try { console.info('[jjaptoon-sav]', ...a); } catch (_) {} };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const hasXhr = typeof GM_xmlhttpRequest === 'function';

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
  function gmGet(url) {
    return new Promise((res, rej) => {
      let done = false;
      const fin = (fn, v) => { if (done) return; done = true; clearTimeout(w); fn(v); };
      const w = setTimeout(() => fin(rej, new Error('GM_xmlhttpRequest stall (>90s)')), 90000);
      GM_xmlhttpRequest({
        method: 'GET', url, responseType: 'arraybuffer', timeout: IMG_TIMEOUT,
        onresponse: (x) => (x.status >= 200 && x.status < 300 && x.response
          ? fin(res, x.response)
          : fin(rej, Object.assign(new Error('HTTP ' + x.status), { status: x.status }))),
        onerror: (x) => fin(rej, Object.assign(new Error('network error'), { status: x && x.status })),
        ontimeout: () => fin(rej, new Error('timeout')),
        onabort: () => fin(rej, new Error('aborted'))
      });
    });
  }

  function saveBlob(bytes, name) {
    const u = URL.createObjectURL(new Blob([bytes], { type: 'application/zip' }));
    const a = document.createElement('a');
    a.href = u; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 60000);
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
  chip.append(label, bar, badge, el('span', 'font-size:10px;opacity:.55', 'v1.1.0'));
  document.body.appendChild(chip);

  const progress = (pct, color) => { fill.style.width = pct + '%'; fill.style.background = color || '#22c55e'; };

  let page = null;
  let run = null;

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
    page = { toonId: +mm[1], ord: +mm[2], meta: null, loading: false };
    chip.style.display = 'flex';
    if (!hasXhr || typeof JSZip === 'undefined') { label.textContent = 'pasang via Tampermonkey'; return; }
    loadMeta(page);
  }

  async function saveChapter(p) {
    const me = run = { abort: false };
    const { ch, pad, ext } = p.meta;
    const total = +ch.dirRan || 0;
    let completed = 0;

    const say = (text, color) => {
      if (p !== page) return;
      label.textContent = text;
      progress(total ? 100 * completed / total : 0, color);
    };

    try {
      if (!total) throw new Error('jumlah halaman 0');
      say('siapkan kunci...');
      const K = await getKeys();
      const dir = String(ch.contentDir).trim().replace(/\/+$/, '');
      const nums = Array.from({ length: total }, (_, i) => String(i + 1).padStart(pad, '0'));
      const nBatch = Math.ceil(total / BATCH);

      const zip = new JSZip();
      const urlsMap = new Array(total);

      // 1. Sign all batches
      for (let b = 0; b < total && !me.abort; b += BATCH) {
        const part = nums.slice(b, b + BATCH);
        const keys = part.map((n) => dir + '/' + n + '.' + ext);
        say('\u2b07 tanda tangan ' + (b / BATCH + 1) + '/' + nBatch + '...');
        let urls;
        try {
          urls = await signBatch(keys, K);
        } catch (e) {
          if (e.status === 403) {
            // re-sign once
            const K2 = await getKeys();
            urls = await signBatch(keys, K2);
          } else {
            throw e;
          }
        }
        for (let i = 0; i < urls.length; i++) {
          urlsMap[b + i] = urls[i];
        }
      }
      if (me.abort) return;

      // 2. Download all images with concurrency limit
      say('unduh 0/' + total + '...');
      let index = 0;
      async function worker() {
        while (index < total && !me.abort) {
          const idx = index++;
          const n = nums[idx];
          const fname = n + '.' + ext;
          try {
            const buf = await gmGet(urlsMap[idx]);
            zip.file(fname, buf);
            completed++;
            say('unduh ' + completed + '/' + total + '...');
          } catch (e) {
            log('gagal hlm ' + n, e.message);
            completed++; // count attempted to avoid freeze
            say('unduh ' + completed + '/' + total + '...');
          }
        }
      }

      const workers = [];
      for (let w = 0; w < Math.min(CONCURRENT, total); w++) {
        workers.push(worker());
      }
      await Promise.all(workers);
      if (me.abort) {
        say('\u23f9 stop di ' + completed + '/' + total, '#f59e0b');
        return;
      }

      // 3. Generate ZIP blob
      say('\uD83D\uDCE6 buat ZIP...');
      const zipBlob = await zip.generateAsync({ type: 'blob' }, (metadata) => {
        if (p === page) {
          say('\uD83D\uDCE6 kompresi ' + Math.round(metadata.percent) + '%...');
        }
      });

      const zipName = 'jja_' + p.toonId + '_ch' + p.ord + '.zip';
      if (typeof GM_download === 'function') {
        try {
          await new Promise((res, rej) => {
            let done = false;
            const t = setTimeout(() => { if (!done) { done = true; rej(new Error('GM_download stall')); } }, DL_TIMEOUT);
            GM_download({
              url: URL.createObjectURL(zipBlob),
              name: zipName,
              filename: zipName,
              saveAs: false,
              onload: () => { if (!done) { done = true; clearTimeout(t); res(); } },
              oncomplete: () => { if (!done) { done = true; clearTimeout(t); res(); } },
              onerror: (e) => { if (!done) { done = true; clearTimeout(t); rej(new Error(e && e.message || 'error')); } },
              ontimeout: () => { if (!done) { done = true; clearTimeout(t); rej(new Error('timeout')); } }
            });
          });
          say('\u2713 ZIP ke Download/', '#22c55e');
        } catch (err) {
          log('GM_download ZIP failed, fallback saveBlob:', err.message);
          saveBlob(zipBlob, zipName);
          say('\u2713 ZIP tersimpan', '#22c55e');
        }
      } else {
        saveBlob(zipBlob, zipName);
        say('\u2713 ZIP tersimpan', '#22c55e');
      }
      log('chapter saved as ZIP');
    } catch (e) {
      say('\u2717 ' + e.message, '#ef4444');
      log('error:', e.message, e.stack);
    } finally {
      run = null;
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
    if (!page || !hasXhr || typeof JSZip === 'undefined') return;
    if (run) { label.textContent = '\u23f3 sedang jalan... (tahan = stop)'; return; }
    if (page.meta) saveChapter(page);
    else loadMeta(page);
  });

  setInterval(checkNav, 500);
  checkNav();
  log('aktif di', location.href);
})();
