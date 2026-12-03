'use strict';
/* Packet inspector: layered decode with linked hex view, connection rebuild,
   HTTP messages with JSON / XML / form viewers, and HTTPS decryption. */

const INS = {
  open: false, id: null, tab: 'packet', det: null, conv: null, err: '', convErr: '', busy: false,
  hex: localStorage.getItem('cordon.hex') !== '0', hexAll: false, trHex: false, trMore: false,
  mode: {}, sticky: null, flat: [], hexH: [], hexA: [], hl: null, keys: null,
};
const insRoot = () => document.getElementById('insp-root');
const b64 = (s) => { const bin = atob(s || ''); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; };
const utf8 = (u) => new TextDecoder('utf-8').decode(u);
const hex2 = (n) => n.toString(16).padStart(2, '0');
const ms = (t) => { const d = new Date(t); return d.toLocaleTimeString('en-GB') + '.' + String(d.getMilliseconds()).padStart(3, '0'); };
const printable = (u, keepNL) => { let s = ''; for (const c of u) s += (c >= 32 && c < 127) || (keepNL && (c === 10 || c === 9)) ? String.fromCharCode(c) : (keepNL && c === 13 ? '' : '·'); return s; };

async function inspOpen(id, tab = 'packet') {
  Object.assign(INS, { open: true, id, tab, det: null, conv: null, err: '', convErr: '', hexAll: false, trMore: false, mode: {}, sticky: null });
  renderInsp();
  document.querySelectorAll('.pk > [data-id]').forEach((r) => r.classList.toggle('sel', +r.dataset.id === id));
  const q = typeof trQ === 'function' ? trQ() : '';
  try { INS.det = await api('GET', `/api/networks/${S.netId}/packets/${id}${q}`); } catch (e) { INS.err = e.message; }
  if (INS.id !== id) return;
  renderInsp();
  if (tab === 'conn') inspLoadConv();
}

async function inspLoadConv() {
  const id = INS.id;
  INS.conv = null; INS.convErr = ''; renderInsp();
  try { INS.conv = await api('GET', `/api/networks/${S.netId}/packets/${id}/conversation${trQ()}`); } catch (e) { INS.convErr = e.message; }
  if (INS.id === id) renderInsp();
}

function inspClose() {
  INS.open = false; INS.id = null; insRoot().innerHTML = '';
  document.querySelectorAll('.pk > .sel').forEach((r) => r.classList.remove('sel'));
}

/* ---------- rendering ---------- */
function renderInsp() {
  const root = insRoot();
  if (!INS.open) { root.innerHTML = ''; return; }
  const scroll = root.querySelector('.in-body')?.scrollTop || 0;
  const d = INS.det;
  const title = d ? esc(d.dissect.info || 'Packet') : INS.err ? 'Packet unavailable' : 'Loading…';
  root.innerHTML = `<aside class="insp" role="dialog" aria-label="Packet inspector">
    <header class="in-head">
      <div class="in-title"><span class="muted">Packet #${INS.id}</span><b title="${title}">${title}</b></div>
      <button class="btn sm ghost" data-act="in-close" title="Close (Esc)">✕</button>
    </header>
    <nav class="in-tabs">
      <button class="${INS.tab === 'packet' ? 'on' : ''}" data-act="in-tab" data-v="packet">Packet</button>
      <button class="${INS.tab === 'conn' ? 'on' : ''}" data-act="in-tab" data-v="conn">Connection${INS.conv && INS.conv.http.length ? ` · ${INS.conv.http.length} HTTP` : ''}</button>
    </nav>
    <div class="in-body">${INS.tab === 'packet' ? packetView() : connView()}</div></aside>`;
  root.querySelector('.in-body').scrollTop = scroll;
  INS.flat = [...root.querySelectorAll('[data-fo]')];
  INS.hexH = [...root.querySelectorAll('.hx-h i')];
  INS.hexA = [...root.querySelectorAll('.hx-a i')];
  INS.hl = null;
  if (INS.sticky) highlight(INS.sticky[0], INS.sticky[1]);
}

function packetView() {
  if (INS.err) return `<div class="empty">${esc(INS.err)}</div>`;
  const d = INS.det;
  if (!d) return '<div class="empty">Decoding…</div>';
  const r = d.dissect;
  const meta = `<div class="in-meta">
    <span>${ms(d.t)}</span><span>${num(d.len)} bytes</span>
    <span class="dir ${d.dir}">${d.dir === 'up' ? '▲ outgoing' : '▼ incoming'}</span>
    ${d.allowed ? '<span class="pill ok">allowed</span>' : '<span class="pill bad">dropped</span>'}
    <span class="grow"></span>
    ${r.layers.some((l) => l.name === 'TCP' || l.name === 'UDP') ? `<button class="btn sm" data-act="in-tab" data-v="conn">${ic('list')}Follow connection</button>` : ''}
  </div>`;
  const layers = r.layers.map((l, i) => `<details class="layer" ${i >= r.layers.length - 3 || l.name === 'Malformed' ? 'open' : ''}>
      <summary data-fo="${l.o}" data-fl="${l.l}"><b>${esc(l.name)}</b><span>${esc(l.sum || '')}</span></summary>
      <div class="fields">${fieldRows(l.fields || [])}</div></details>`).join('');
  const raw = b64(d.raw);
  const limit = INS.hexAll ? raw.length : Math.min(raw.length, 4096);
  const hexBlock = `<section class="in-sec"><header><h4>Bytes</h4><span class="muted">${num(raw.length)} bytes${r.payloadLen ? ` · payload ${num(r.payloadLen)} at offset ${r.payloadOff}` : ''}</span><span class="grow"></span>
      <button class="btn sm ghost" data-act="in-copy" data-what="hex">Copy hex</button>
      ${r.payloadLen ? '<button class="btn sm ghost" data-act="in-copy" data-what="payload">Copy payload text</button>' : ''}
      <label class="mini-sw"><input type="checkbox" data-act="in-hex" ${INS.hex ? 'checked' : ''}>Show bytes</label></header>
      ${INS.hex ? hexDump(raw, limit, r.payloadOff, r.payloadLen) + (limit < raw.length ? `<button class="btn sm ghost" data-act="in-hexall">Show all ${num(raw.length)} bytes</button>` : '') : '<p class="muted small">Byte view is hidden. Hover a field to see its bytes once it is on.</p>'}
    </section>`;
  return meta + `<section class="in-sec layers">${layers}</section>` + hexBlock;
}

function fieldRows(fs, depth = 0) {
  return fs.map((f) => {
    const val = f.v ? `<span class="fv">${esc(f.v)}</span>` : '';
    const row = `<span class="fn">${esc(f.n)}</span>${val}`;
    if (f.c && f.c.length) {
      return `<details class="fk" ${depth === 0 && f.c.length <= 12 ? '' : ''}><summary class="fr" data-fo="${f.o}" data-fl="${f.l}">${row}</summary><div class="fields">${fieldRows(f.c, depth + 1)}</div></details>`;
    }
    return `<div class="fr" data-fo="${f.o}" data-fl="${f.l}">${row}</div>`;
  }).join('');
}

function hexDump(u, limit, po = 0, pl = 0, linked = true) {
  let out = '';
  for (let r = 0; r < limit; r += 16) {
    let h = '', a = '';
    for (let i = r; i < r + 16; i++) {
      if (i < limit) {
        const pay = pl && i >= po && i < po + pl ? ' class="p"' : '';
        h += `<i${pay}>${hex2(u[i])}</i>`;
        a += `<i${pay}>${u[i] >= 32 && u[i] < 127 ? esc(String.fromCharCode(u[i])) : '·'}</i>`;
      } else { h += '<i class="x">  </i>'; a += '<i class="x"> </i>'; }
    }
    out += `<div class="hx-row"><span class="hx-o">${r.toString(16).padStart(4, '0')}</span><span class="hx-h">${h}</span><span class="hx-a">${a}</span></div>`;
  }
  return `<div class="hex ${linked ? 'linked' : ''}">${out}</div>`;
}

function highlight(o, l) {
  if (INS.hl) for (let i = INS.hl[0]; i < INS.hl[0] + INS.hl[1]; i++) { INS.hexH[i]?.classList.remove('hl'); INS.hexA[i]?.classList.remove('hl'); }
  INS.hl = l > 0 ? [o, l] : null;
  if (!INS.hl) return;
  for (let i = o; i < o + l; i++) { INS.hexH[i]?.classList.add('hl'); INS.hexA[i]?.classList.add('hl'); }
}

/* ---------- connection ---------- */
function connView() {
  if (INS.convErr) return `<div class="empty">${esc(INS.convErr)}</div>`;
  const c = INS.conv;
  if (!c) return '<div class="empty">Rebuilding the connection…</div>';
  const k = c.conn;
  const dur = (new Date(k.last) - new Date(k.first)) / 1000;
  const facts = [
    ['Protocol', k.proto], ['Client', k.client], ['Server', k.server],
    ['Packets', num(k.packets)], ['Bytes', bytes(k.bytes)], ['Duration', dur < 1 ? Math.round(dur * 1000) + ' ms' : dur.toFixed(1) + ' s'],
  ];
  if (k.proto === 'TCP') facts.push(['Opened', k.opened ? 'captured' : 'before capture'], ['Closed', k.closed || 'still open'], ['Retransmissions', num(k.retrans)], ['Missing data', k.gaps ? `${k.gaps} hole${k.gaps > 1 ? 's' : ''}` : 'none']);
  let html = `<section class="in-sec"><div class="facts">${facts.map(([a, b]) => `<div><span>${a}</span><b>${esc(b)}</b></div>`).join('')}</div>
    ${c.truncated ? '<div class="note warn small">' + ic('alert') + '<div>The start of this connection is no longer stored; only its most recent packets are shown.</div></div>' : ''}</section>`;
  if (c.tls) html += tlsView(c.tls, c.keylog);
  if (c.http.length) html += `<section class="in-sec"><header><h4>HTTP</h4><span class="muted">${c.http.length} message${c.http.length > 1 ? 's' : ''}</span></header>${c.http.map(msgView).join('')}</section>`;
  html += transcriptView(c);
  html += `<section class="in-sec"><header><h4>Packets</h4><span class="muted">${num(c.packets.length)}${c.packets.length >= 3000 ? ' (first 3000)' : ''} · click one to decode it</span></header>
    <div class="cpk">${c.packets.map((p) => `<div class="${p.id === INS.id ? 'sel' : ''} ${p.allowed ? '' : 'dropped'}" data-act="in-goto" data-id="${p.id}">
      <time>${ms(p.t)}</time><span class="dir ${p.fromClient ? 'up' : 'down'}">${p.fromClient ? '▲' : '▼'}</span><span class="pr">${esc(p.app)}</span><span class="inf">${esc(p.info)}</span><span class="ln">${p.len}</span></div>`).join('')}</div></section>`;
  return html;
}

function tlsView(t, kl) {
  const rows = [['Version', t.version || 'unknown'], ['Cipher suite', t.cipher || 'unknown'], ['Server name (SNI)', t.sni || '—'],
    ['Application protocol', t.alpn || (t.offered.length ? 'offered: ' + t.offered.join(', ') : '—')]];
  let status;
  if (t.decrypted) status = `<div class="note ok small">${ic('unlock')}<div><b>Decrypted</b> with the browser's session keys. The messages below are the plain HTTP inside the TLS connection.</div></div>`;
  else if (!kl.enabled) status = `<div class="note info small">${ic('lock')}<div><b>Encrypted.</b> ${esc(t.note || '')}<br>
      Cordon can decrypt HTTPS made by browsers on this PC (Chrome, Edge, Firefox) by having them write their session keys to a file, the same method Wireshark uses.
      ${kl.other ? `<br>SSLKEYLOGFILE already points to <span class="mono">${esc(kl.other)}</span> (${num(kl.keys)} keys); Cordon reads it.` : ''}
      <div style="margin-top:8px"><button class="btn sm primary" data-act="in-keys" data-on="1">${ic('unlock')}Turn on HTTPS decryption…</button></div></div></div>`;
  else status = `<div class="note warn small">${ic('lock')}<div><b>Not decrypted:</b> ${esc(t.note || 'unknown reason')}.<br>
      HTTPS decryption is on (${num(kl.keys)} session keys collected). Keys only exist for connections a browser opened after it was restarted with the setting on.
      Traffic from other devices, apps that ignore SSLKEYLOGFILE, and HTTP/3 (QUIC over UDP) cannot be decrypted this way.</div></div>`;
  return `<section class="in-sec"><header><h4>TLS</h4>${t.decrypted ? '<span class="pill ok">decrypted</span>' : '<span class="pill">encrypted</span>'}</header>
    <div class="facts">${rows.map(([a, b]) => `<div><span>${a}</span><b>${esc(b)}</b></div>`).join('')}</div>${status}</section>`;
}

const KIND_MODES = { json: ['tree', 'pretty', 'raw', 'hex'], xml: ['tree', 'pretty', 'raw', 'hex'], form: ['table', 'raw', 'hex'], image: ['image', 'hex'], html: ['raw', 'hex'], text: ['raw', 'hex'], binary: ['hex'], empty: [] };
const MODE_LABEL = { tree: 'Tree', pretty: 'Pretty', raw: 'Raw', hex: 'Hex', table: 'Table', image: 'Image' };

function msgView(m, i) {
  const req = m.dir === 'request';
  const st = req ? '' : m.status >= 500 ? 'bad' : m.status >= 400 ? 'warn' : m.status >= 300 ? 'info' : 'ok';
  const modes = KIND_MODES[m.kind] || ['raw', 'hex'];
  const mode = INS.mode[i] || modes[0];
  const size = m.body ? b64(m.body).length : 0;
  const meta = [m.contentType, size ? bytes(size) + (m.encoding ? ` (${m.encoding}, ${bytes(m.wireLen)} on the wire)` : '') : 'no body', m.stream ? 'stream ' + m.stream : ''].filter(Boolean).join(' · ');
  return `<details class="msg ${req ? 'req' : 'resp'}" ${i < 6 ? 'open' : ''}>
    <summary><span class="arrow">${req ? '▲' : '▼'}</span>${req ? `<b class="method">${esc(m.method)}</b><span class="target">${esc(m.target)}</span>` : `<b class="status ${st}">${m.status}</b><span class="target">${esc(m.start.replace(/^\S+\s+\d+\s*/, '') || '')}</span>`}
      <span class="grow"></span><span class="muted small">${ms(m.t)}</span></summary>
    <div class="msg-body">
      <div class="muted small">${esc(m.version)} · ${esc(meta)}</div>
      ${m.note ? `<div class="note warn small">${ic('alert')}<div>${esc(m.note)}</div></div>` : ''}
      <details class="hdrs"><summary>Headers <span class="muted">(${m.headers.length})</span></summary>
        <table class="kv">${m.headers.map((h) => `<tr><th>${esc(h.n)}</th><td>${esc(h.v)}</td></tr>`).join('')}</table></details>
      ${modes.length ? `<div class="body-tools"><div class="seg sm">${modes.map((x) => `<button class="${x === mode ? 'on' : ''}" data-act="in-mode" data-i="${i}" data-v="${x}">${MODE_LABEL[x]}</button>`).join('')}</div>
        <span class="grow"></span><button class="btn sm ghost" data-act="in-copy" data-what="body" data-i="${i}">Copy body</button></div>
        <div class="bodyv">${bodyView(m, mode)}</div>` : ''}
    </div></details>`;
}

function bodyView(m, mode) {
  const u = b64(m.body);
  const text = () => utf8(u.length > 300000 ? u.slice(0, 300000) : u);
  const cut = u.length > 300000 ? `<p class="muted small">Showing the first 300 KB of ${bytes(u.length)}.</p>` : '';
  try {
    if (mode === 'hex') return hexDump(u, Math.min(u.length, 16384), 0, 0, false) + (u.length > 16384 ? `<p class="muted small">First 16 KB of ${bytes(u.length)}.</p>` : '');
    if (mode === 'image') return `<img class="preview" alt="response image" src="data:${esc((m.contentType || 'image/png').split(';')[0])};base64,${m.body}">`;
    if (mode === 'table') { const p = new URLSearchParams(text()); return `<table class="kv">${[...p].map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('')}</table>`; }
    if (m.kind === 'json' && mode !== 'raw') {
      const v = JSON.parse(utf8(u));
      return mode === 'tree' ? `<div class="jt">${jsonTree(v, '', 0, { n: 0 })}</div>` : `<pre class="code">${esc(JSON.stringify(v, null, 2))}</pre>`;
    }
    if (m.kind === 'xml' && mode !== 'raw') {
      const doc = new DOMParser().parseFromString(utf8(u), 'application/xml');
      if (doc.getElementsByTagName('parsererror').length) return `<p class="muted small">This XML does not parse; showing it as text.</p><pre class="code">${esc(text())}</pre>`;
      return mode === 'tree' ? `<div class="jt xml">${xmlTree(doc.documentElement, 0, { n: 0 })}</div>` : `<pre class="code">${esc(xmlPretty(doc.documentElement, ''))}</pre>`;
    }
  } catch (e) { return `<p class="muted small">Could not parse the body (${esc(e.message)}); showing it as text.</p><pre class="code">${esc(text())}</pre>`; }
  return cut + `<pre class="code">${esc(text())}</pre>`;
}

function jsonTree(v, key, depth, budget) {
  const k = key === '' ? '' : `<span class="jk">${typeof key === 'number' ? key : esc(JSON.stringify(key))}</span><span class="jp">: </span>`;
  if (++budget.n > 6000) return budget.n === 6001 ? '<div class="jr muted">… more (use Pretty or Raw)</div>' : '';
  if (v !== null && typeof v === 'object') {
    const arr = Array.isArray(v), ent = arr ? v.map((x, i) => [i, x]) : Object.entries(v);
    const [o, c] = arr ? ['[', ']'] : ['{', '}'];
    if (!ent.length) return `<div class="jr">${k}<span class="jp">${o}${c}</span></div>`;
    return `<details class="jr" ${depth < 2 ? 'open' : ''}><summary>${k}<span class="jp">${o}</span><span class="jc">${ent.length} ${arr ? 'items' : 'keys'}</span><span class="jp jend">${c}</span></summary>
      <div class="jt-in">${ent.map(([kk, vv]) => jsonTree(vv, kk, depth + 1, budget)).join('')}</div><span class="jp">${c}</span></details>`;
  }
  const cls = v === null ? 'jn' : typeof v === 'string' ? 'js' : typeof v === 'number' ? 'jnum' : 'jb';
  return `<div class="jr">${k}<span class="${cls}">${esc(typeof v === 'string' ? JSON.stringify(v) : String(v))}</span></div>`;
}

function xmlTree(n, depth, budget) {
  if (++budget.n > 6000) return budget.n === 6001 ? '<div class="jr muted">… more (use Pretty or Raw)</div>' : '';
  const attrs = [...n.attributes].map((a) => ` <span class="xa">${esc(a.name)}</span><span class="jp">=</span><span class="js">"${esc(a.value)}"</span>`).join('');
  const kids = [...n.childNodes].filter((c) => c.nodeType === 1 || ((c.nodeType === 3 || c.nodeType === 4) && c.nodeValue.trim()));
  const open = `<span class="jp">&lt;</span><span class="xt">${esc(n.nodeName)}</span>${attrs}<span class="jp">&gt;</span>`;
  const close = `<span class="jp">&lt;/</span><span class="xt">${esc(n.nodeName)}</span><span class="jp">&gt;</span>`;
  if (!kids.length) return `<div class="jr"><span class="jp">&lt;</span><span class="xt">${esc(n.nodeName)}</span>${attrs}<span class="jp"> /&gt;</span></div>`;
  if (kids.length === 1 && kids[0].nodeType !== 1 && kids[0].nodeValue.length < 160) return `<div class="jr">${open}<span class="xv">${esc(kids[0].nodeValue.trim())}</span>${close}</div>`;
  return `<details class="jr" ${depth < 3 ? 'open' : ''}><summary>${open}<span class="jc">${kids.length}</span></summary><div class="jt-in">${kids.map((c) => c.nodeType === 1 ? xmlTree(c, depth + 1, budget) : `<div class="jr xv">${esc(c.nodeValue.trim())}</div>`).join('')}</div>${close}</details>`;
}

function xmlPretty(n, ind) {
  const attrs = [...n.attributes].map((a) => ` ${a.name}="${a.value}"`).join('');
  const kids = [...n.childNodes].filter((c) => c.nodeType === 1 || ((c.nodeType === 3 || c.nodeType === 4) && c.nodeValue.trim()));
  if (!kids.length) return `${ind}<${n.nodeName}${attrs}/>`;
  if (kids.length === 1 && kids[0].nodeType !== 1) return `${ind}<${n.nodeName}${attrs}>${kids[0].nodeValue.trim()}</${n.nodeName}>`;
  return `${ind}<${n.nodeName}${attrs}>\n${kids.map((c) => c.nodeType === 1 ? xmlPretty(c, ind + '  ') : ind + '  ' + c.nodeValue.trim()).join('\n')}\n${ind}</${n.nodeName}>`;
}

function transcriptView(c) {
  if (!c.transcript.length) return '';
  const limit = INS.trMore ? 1 << 20 : 64 << 10;
  let used = 0, more = false;
  const enc = c.tls && !c.tls.decrypted;
  const parts = [];
  for (const p of c.transcript) {
    let u = b64(p.data);
    if (used + u.length > limit) { u = u.slice(0, Math.max(0, limit - used)); more = true; }
    used += u.length;
    if (u.length || p.gap) parts.push(`<div class="tp ${p.dir}">${p.gap ? '<div class="gap">… bytes missing from the capture …</div>' : ''}
      <div class="tp-h">${p.dir === 'client' ? '▲ client' : '▼ server'} · ${ms(p.t)} · ${num(u.length)} bytes</div>
      ${INS.trHex ? hexDump(u, Math.min(u.length, 8192), 0, 0, false) : `<pre>${esc(printable(u, true))}</pre>`}</div>`);
    if (more) break;
  }
  return `<section class="in-sec"><header><h4>${enc ? 'Stream (encrypted)' : c.tls ? 'Stream (decrypted)' : 'Stream'}</h4><span class="muted">both directions in time order</span><span class="grow"></span>
      <label class="mini-sw"><input type="checkbox" data-act="in-trhex" ${INS.trHex ? 'checked' : ''}>Hex</label></header>
    <details ${enc || c.http.length ? '' : 'open'}><summary class="muted small">Show the ${enc ? 'encrypted ' : ''}stream</summary><div class="transcript">${parts.join('')}</div>
    ${more || c.transcriptCut ? `<button class="btn sm ghost" data-act="in-trmore">${INS.trMore ? 'Stream is capped at 1 MB' : 'Show more'}</button>` : ''}</details></section>`;
}

/* ---------- actions ---------- */
Object.assign(ACT, {
  'tr-pkt'(ds) { inspOpen(+ds.id, INS.open ? INS.tab : 'packet'); },
  'in-close': inspClose,
  'in-tab'(ds) { INS.tab = ds.v; if (ds.v === 'conn' && !INS.conv) inspLoadConv(); else renderInsp(); },
  'in-goto'(ds) { inspOpen(+ds.id, 'packet'); },
  'in-hex'(ds, el) { INS.hex = el.checked; localStorage.setItem('cordon.hex', INS.hex ? '1' : '0'); renderInsp(); },
  'in-hexall'() { INS.hexAll = true; renderInsp(); },
  'in-trhex'(ds, el) { INS.trHex = el.checked; renderInsp(); },
  'in-trmore'() { INS.trMore = true; renderInsp(); },
  'in-mode'(ds) { INS.mode[+ds.i] = ds.v; renderInsp(); },
  async 'in-copy'(ds) {
    let s = '';
    if (ds.what === 'hex') s = [...b64(INS.det.raw)].map(hex2).join(' ');
    else if (ds.what === 'payload') { const r = INS.det.dissect; s = printable(b64(INS.det.raw).slice(r.payloadOff, r.payloadOff + r.payloadLen), true); }
    else s = utf8(b64(INS.conv.http[+ds.i].body));
    await navigator.clipboard.writeText(s);
    toast('Copied', 'ok');
  },
  async 'in-keys'(ds) {
    const on = ds.on === '1';
    const ok = on ? await modal({
      title: 'Turn on HTTPS decryption?', ok: 'Turn on', cls: 'primary',
      desc: 'Cordon sets <span class="mono">SSLKEYLOGFILE</span> for your Windows user. Browsers that honour it (Chrome, Edge, Firefox) then write the session keys of every HTTPS connection to a file in your profile, and Cordon uses them to show the decrypted requests and responses.',
      body: `<ul class="small" style="margin:0;padding-left:18px;line-height:1.7">
        <li>Restart the browser afterwards. Only connections opened after the restart can be decrypted.</li>
        <li>Anyone who gets both that file and a capture can read those sessions. Turn it off when you are done: that removes the setting and deletes the file.</li>
        <li>It covers browsers on this PC only, not other devices, and not HTTP/3 (QUIC).</li></ul>`,
    }) : await confirmBox('Turn off HTTPS decryption?', 'Removes the SSLKEYLOGFILE setting and deletes the key file. Restart browsers so they stop writing keys.', 'Turn off', 'danger');
    if (!ok) return;
    INS.keys = await api('POST', '/api/tlskeys', { on });
    toast(on ? 'HTTPS decryption is on. Restart your browser.' : 'HTTPS decryption is off and the key file was deleted.', 'ok');
    if (INS.open && INS.tab === 'conn') inspLoadConv();
    if (S.page === 'traffic') renderPage();
  },
});

document.addEventListener('keydown', (e) => {
  if (!INS.open || document.getElementById('modal-root').childElementCount) return;
  if (e.key === 'Escape') inspClose();
  if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && INS.tab === 'packet' && !e.target.closest('input,select,textarea')) {
    const rows = [...document.querySelectorAll('.pk > [data-id]')];
    const i = rows.findIndex((r) => +r.dataset.id === INS.id);
    const next = rows[i + (e.key === 'ArrowDown' ? 1 : -1)];
    if (next) { e.preventDefault(); next.scrollIntoView({ block: 'nearest' }); inspOpen(+next.dataset.id, 'packet'); }
  }
});

// Linked highlighting: field ⇄ bytes.
document.addEventListener('mouseover', (e) => {
  if (!INS.open) return;
  const f = e.target.closest && e.target.closest('#insp-root [data-fo]');
  if (f) { highlight(+f.dataset.fo, +f.dataset.fl); INS.flat.forEach((x) => x.classList.toggle('hl', x === f)); return; }
  const b = e.target.closest && e.target.closest('#insp-root .hex.linked i');
  if (b) {
    const i = INS.hexH.indexOf(b) >= 0 ? INS.hexH.indexOf(b) : INS.hexA.indexOf(b);
    if (i < 0) return;
    let best = null;
    for (const x of INS.flat) { const o = +x.dataset.fo, l = +x.dataset.fl; if (i >= o && i < o + l && x.offsetParent && (!best || l <= +best.dataset.fl)) best = x; }
    INS.flat.forEach((x) => x.classList.toggle('hl', x === best));
    if (best) highlight(+best.dataset.fo, +best.dataset.fl);
  }
});
document.addEventListener('click', (e) => {
  const f = INS.open && e.target.closest && e.target.closest('#insp-root .fr[data-fo]');
  if (f && !f.closest('summary')) { INS.sticky = [+f.dataset.fo, +f.dataset.fl]; INS.hexH[INS.sticky[0]]?.scrollIntoView({ block: 'nearest' }); }
});

async function loadKeys() { try { INS.keys = await api('GET', '/api/tlskeys'); } catch (e) { /* not important */ } }
loadKeys();
