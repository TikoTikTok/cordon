'use strict';
/* Cordon web interface. No dependencies, no build step. */

const TOKEN = document.querySelector('meta[name="cordon-token"]').content;
const app = document.getElementById('app');
const S = {
  st: null, netId: localStorage.getItem('cordon.net'), page: (location.hash || '#overview').slice(1),
  draft: null, base: '', dirty: false, fwTab: 'all', evFilter: 'all', offline: false, stopped: false,
};

/* ---------- helpers ---------- */
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = (n) => Number(n || 0).toLocaleString('en-US');
const bytes = (n) => { n = Number(n || 0); const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + ' ' + u[i]; };
const clock = (t) => new Date(t).toLocaleTimeString('en-GB');
const rel = (t) => {
  let s = Math.round((new Date(t) - Date.now()) / 1000); const past = s < 0; s = Math.abs(s);
  const v = s < 60 ? s + 's' : s < 3600 ? Math.round(s / 60) + 'm' : s < 86400 ? (s / 3600).toFixed(1) + 'h' : Math.round(s / 86400) + 'd';
  return past ? v + ' ago' : 'in ' + v;
};
const ip2n = (ip) => ip.split('.').reduce((a, o) => a * 256 + (+o), 0);
const n2ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
const validIP = (ip) => /^(\d{1,3})(\.\d{1,3}){3}$/.test(ip || '') && ip.split('.').every((o) => +o < 256);
function subnet(ip, prefix) {
  if (!validIP(ip)) return null;
  const size = 2 ** (32 - prefix), base = Math.floor(ip2n(ip) / size) * size;
  return { cidr: n2ip(base) + '/' + prefix, mask: n2ip(2 ** 32 - size), first: n2ip(base + 1), last: n2ip(base + size - 2), bcast: n2ip(base + size - 1), hosts: size - 2 };
}
const getp = (o, path) => path.split('.').reduce((a, k) => (a == null ? a : a[k]), o);
function setp(o, path, v) { const ks = path.split('.'); const last = ks.pop(); ks.reduce((a, k) => a[k], o)[last] = v; }

const P = {
  shield: 'M12 3l7.500 3v5.500c0 4.600-3.100 8-7.500 9.500-4.400-1.500-7.500-4.900-7.500-9.500V6z',
  grid: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  plug: 'M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4',
  dhcp: 'M4 6h16v5H4zM4 13h16v5H4zM7.500 8.500h.01M7.500 15.500h.01',
  dns: 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c2.500 2.700 2.500 15.300 0 18M12 3c-2.500 2.700-2.500 15.300 0 18',
  devices: 'M3 5h13v9H3zM7 18h5M9.500 14v4M18 9h3v10h-3z',
  fire: 'M12 3c1 3.500 5 5 5 10a5 5 0 01-10 0c0-2 1-3 1.500-4.500C10 10 11.500 7 12 3z',
  list: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  gear: 'M12 9a3 3 0 100 6 3 3 0 000-6zM19 12l2-1.500-2-3.500-2.300 1a7 7 0 00-1.700-1L14.500 4h-5L9 7a7 7 0 00-1.700 1L5 7 3 10.500 5 12l-2 1.500L5 17l2.300-1a7 7 0 001.700 1l.5 3h5l.5-3a7 7 0 001.700-1l2.300 1 2-3.500z',
  plus: 'M12 5v14M5 12h14', trash: 'M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13', up: 'M6 14l6-6 6 6', down: 'M6 10l6 6 6-6',
  edit: 'M4 20h4L19 9l-4-4L4 16zM13.500 6.500l4 4',
  lock: 'M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 017 0v3', unlock: 'M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 016.800-1',
  alert: 'M12 4l9 16H3zM12 10v4M12 17h.01', info: 'M12 3a9 9 0 100 18 9 9 0 000-18zM12 11v6M12 7.500h.01', check: 'M5 12.500l4.500 4.500L19 7.500',
  globe: 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c2.500 2.700 2.500 15.300 0 18M12 3c-2.500 2.700-2.500 15.300 0 18',
  server: 'M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01', monitor: 'M3 5h18v11H3zM8 20h8M12 16v4',
  refresh: 'M20 11a8 8 0 00-14.500-4.500L4 8M4 4v4h4M4 13a8 8 0 0014.500 4.500L20 16M20 20v-4h-4',
  power: 'M12 3v9M6.500 6.500a8 8 0 1011 0', download: 'M12 4v11M7 11l5 5 5-5M5 20h14', upload: 'M12 16V5M7 9l5-5 5 5M5 20h14',
  play: 'M7 5l12 7-12 7z', pulse: 'M3 12h4l3-8 4 16 3-8h4', rec: 'M12 7a5 5 0 100 10 5 5 0 000-10z', folder: 'M3 6h6l2 2h10v11H3z', pause: 'M8 5v14M16 5v14', stop: 'M6 6h12v12H6z',
};
const ic = (n) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${P[n]}"/></svg>`;

function toast(msg, kind = '') {
  const t = document.createElement('div');
  t.className = 'toast ' + kind; t.textContent = msg;
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), kind === 'error' ? 7000 : 2600);
}

async function api(method, path, body) {
  const r = await fetch(path, { method, headers: { 'X-Cordon-Token': TOKEN, 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && Date.now() - (+sessionStorage.getItem('cordon.reload') || 0) > 8000) {
    sessionStorage.setItem('cordon.reload', Date.now()); location.reload(); // Cordon restarted: pick up the new session token
  }
  if (!r.ok) throw new Error(j.error || r.statusText || 'request failed');
  return j;
}

/* ---------- state ---------- */
const cur = () => S.st && (S.st.networks.find((n) => n.config.id === S.netId) || S.st.networks[0]);
const rt = () => cur().runtime;
const live = () => cur().config; // what is actually applied
const D = () => S.draft;         // what is being edited

function ingest(st) {
  const first = !S.st;
  S.st = st;
  const c = cur();
  if (c && c.config.id !== S.netId) { S.netId = c.config.id; S.dirty = false; S.base = ''; }
  const json = c ? JSON.stringify(c.config) : '';
  let full = first;
  if (!S.dirty && json !== S.base) { S.base = json; S.draft = c ? JSON.parse(json) : null; full = true; }
  if (first) shell();
  if (full) renderPage(); else refreshLive();
}
async function refreshNow() { try { ingest(await api('GET', '/api/state')); } catch (e) { /* poll will report */ } }
async function poll() {
  if (S.stopped) return;
  try { const st = await api('GET', '/api/state'); S.offline = false; ingest(st); }
  catch (e) { S.offline = true; if (S.st) refreshLive(); else app.innerHTML = `<div class="boot">Cannot reach Cordon: ${esc(e.message)}</div>`; }
  setTimeout(poll, 1500);
}

function markDirty() { S.dirty = true; document.querySelector('.savebar')?.classList.add('show'); }
function discard() { S.dirty = false; S.base = ''; ingest(S.st); document.querySelector('.savebar')?.classList.remove('show'); }
async function save(mutate, okMsg = 'Saved and applied') {
  const d = structuredClone(S.draft);
  if (mutate) mutate(d);
  try {
    await api('PUT', '/api/networks/' + d.id, d);
    S.dirty = false; S.base = ''; S.draft = d;
    document.querySelector('.savebar')?.classList.remove('show');
    toast(okMsg, 'ok');
    await refreshNow();
    return true;
  } catch (e) { toast(e.message, 'error'); return false; }
}

/* ---------- modal ---------- */
function modal({ title, desc = '', body = '', ok = 'OK', cls = 'primary', onOk, cancel = 'Cancel' }) {
  return new Promise((resolve) => {
    const root = document.getElementById('modal-root');
    root.innerHTML = `<div class="overlay"><div class="modal" role="dialog" aria-modal="true">
      <header><h3>${esc(title)}</h3>${desc ? `<p>${desc}</p>` : ''}</header>
      ${body ? `<div class="body">${body}</div>` : '<div style="height:16px"></div>'}
      <footer>${cancel ? `<button class="btn" data-m="cancel">${esc(cancel)}</button>` : ''}<button class="btn ${cls}" data-m="ok">${esc(ok)}</button></footer></div></div>`;
    const close = (v) => { root.innerHTML = ''; document.removeEventListener('keydown', key); resolve(v); };
    const submit = () => { if (onOk) { const err = onOk(root); if (err) { toast(err, 'error'); return; } } close(true); };
    const key = (e) => { if (e.key === 'Escape') close(false); if (e.key === 'Enter' && e.target.tagName !== 'TEXTAREA') submit(); };
    document.addEventListener('keydown', key);
    root.onclick = (e) => {
      if (e.target.classList.contains('overlay') || e.target.closest('[data-m=cancel]')) close(false);
      else if (e.target.closest('[data-m=ok]')) submit();
    };
    (root.querySelector('input,select') || root.querySelector('[data-m=ok]')).focus();
  });
}
const confirmBox = (title, desc, ok, cls = 'primary') => modal({ title, desc, ok, cls });

/* ---------- form builders (bound to the draft) ---------- */
const shown = (path, type) => {
  const v = getp(D(), path);
  if (type === 'list') return (v || []).join(', ');
  if (type === 'lines') return (v || []).join('\n');
  return v ?? '';
};
const field = (label, inner, hint = '') => `<div class="field"><label>${label}</label>${inner}${hint ? `<small>${hint}</small>` : ''}</div>`;
const input = (path, o = {}) => `<input type="text" class="${o.plain ? '' : 'mono'}" data-bind="${path}" ${o.type ? `data-type="${o.type}"` : ''} ${o.rerender ? 'data-rerender' : ''} value="${esc(shown(path, o.type))}" placeholder="${esc(o.ph || '')}" spellcheck="false" autocomplete="off">`;
const area = (path, o = {}) => `<textarea class="mono" data-bind="${path}" data-type="lines" placeholder="${esc(o.ph || '')}" spellcheck="false">${esc(shown(path, 'lines'))}</textarea>`;
const sw = (path, o = {}) => `<label class="switch ${o.cls || ''}"><input type="checkbox" data-bind="${path}" data-type="bool" ${o.rerender ? 'data-rerender' : ''} ${getp(D(), path) ? 'checked' : ''}><i></i></label>`;
const select = (path, opts, o = {}) => `<select data-bind="${path}" ${o.type ? `data-type="${o.type}"` : ''} ${o.rerender ? 'data-rerender' : ''}>${opts.map(([v, l]) => `<option value="${esc(v)}" ${String(getp(D(), path)) === String(v) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
const seg = (path, opts) => `<div class="seg">${opts.map(([v, l]) => `<button type="button" class="${getp(D(), path) === v ? 'on ' + v : ''}" data-act="set" data-path="${path}" data-val="${v}">${esc(l)}</button>`).join('')}</div>`;
const opt = (title, desc, control) => `<div class="opt"><div class="grow"><b>${title}</b><span>${desc}</span></div>${control}</div>`;
const card = (title, body, o = {}) => `<section class="card">${title ? `<header><h3>${title}</h3>${o.sub ? `<p>${o.sub}</p>` : ''}<span class="grow"></span>${o.tools || ''}</header>` : ''}<div class="body ${o.tight ? 'tight' : ''}">${body}</div></section>`;
const head = (title, desc) => `<div class="page-head"><h2>${title}</h2><p>${desc}</p></div>`;
const notes = (list) => list.length ? `<div class="notes">${list.map((w) => `<div class="note ${w.level}">${ic(w.level === 'info' ? 'info' : 'alert')}<div>${esc(w.msg)}</div></div>`).join('')}</div>` : '';
const liveBox = (key, tag = 'div', cls = '') => `<${tag} class="${cls}" data-live="${key}">${LIVE[key.split(':')[0]](key.split(':')[1])}</${tag}>`;

/* ---------- shell ---------- */
const NAV = [['overview', 'Overview', 'grid'], ['traffic', 'Traffic', 'pulse'], ['network', 'Network', 'plug'], ['dhcp', 'DHCP', 'dhcp'], ['dns', 'DNS', 'dns'],
  ['devices', 'Access control', 'devices'], ['firewall', 'Firewall', 'fire'], ['activity', 'Activity', 'list'], ['settings', 'Settings', 'gear']];

function shell() {
  app.innerHTML = `<div class="shell">
    <aside class="side" data-live="side"></aside>
    <div class="main"><div class="top" data-live="top"></div><div class="page" id="page"></div></div>
  </div>
  <div class="savebar"><i></i><span>Unsaved changes</span><button class="btn" data-act="discard">Discard</button><button class="btn primary" data-act="save">Save &amp; apply</button></div>`;
}

const statusPill = (s) => ({ running: ['ok', 'Running'], degraded: ['warn', 'Degraded'], starting: ['warn', 'Applying…'], error: ['bad', 'Error'], stopped: ['off', 'Stopped'] }[s] || ['off', s]);

const LIVE = {
  side() {
    const a = S.st.app, c = cur();
    const counts = c ? { dhcp: rt().dhcp.leases.length || '', devices: live().devices.length || '', firewall: live().firewall.rules.filter((r) => r.enabled).length || '' } : {};
    return `<div class="brand"><svg viewBox="0 0 64 64"><rect width="64" height="64" rx="15" fill="#10261d"/><path d="M32 9.5l18 7v14.2c0 11.6-7.6 19.8-18 23.8-10.4-4-18-12.2-18-23.8V16.5z" fill="#34d399" fill-opacity=".08" stroke="#34d399" stroke-width="3.6" stroke-linejoin="round"/><path d="M32 23.5L24.5 36.5H39.5Z" fill="none" stroke="#34d399" stroke-opacity=".55" stroke-width="2.2" stroke-linejoin="round"/><circle cx="32" cy="23.5" r="3.8" fill="#34d399"/><circle cx="24.5" cy="36.5" r="3.8" fill="#34d399"/><circle cx="39.5" cy="36.5" r="3.8" fill="#34d399"/></svg><div><b>Cordon</b><span>isolated by default</span></div></div>
    <div class="nets"><h4>Networks</h4>${S.st.networks.map((n) => `<a class="${n.config.id === S.netId ? 'on' : ''}" data-act="pick-net" data-id="${n.config.id}"><i class="dot ${n.runtime.status}"></i><span class="nm">${esc(n.config.name)}</span></a>`).join('')}
      <a class="add" data-act="new-net">${ic('plus').replace('<svg', '<svg width="14" height="14"')}<span>New network</span></a></div>
    <nav class="nav"><h4>Configure</h4>${NAV.map(([id, label, icon]) => `<a class="${S.page === id ? 'on' : ''}" href="#${id}">${ic(icon)}${label}<span class="count">${counts[id] || ''}</span></a>`).join('')}</nav>
    <div class="foot">
      <div><i class="dot ${a.engineReady ? 'running' : 'error'}"></i>Packet engine ${a.dryRun ? 'simulated' : a.engineReady ? 'ready' : 'not installed'}</div>
      <div><i class="dot ${a.dryRun ? 'degraded' : a.elevated ? 'running' : 'error'}"></i>${a.dryRun ? 'Dry-run mode' : a.elevated ? 'Administrator' : 'Not elevated'}</div>
      <div class="faint">v${esc(a.version)}</div>
    </div>`;
  },
  top() {
    const c = cur(); if (!c) return '';
    const r = c.runtime, [cls, label] = statusPill(r.status), cfg = c.config, up = r.status !== 'stopped';
    const iso = !up ? '' : r.uplinkActive ? `<span class="pill warn">${ic('unlock')}Uplink open</span>` : `<span class="pill ok">${ic('lock')}Isolated</span>`;
    return `<h1>${esc(cfg.name)}</h1><span class="sub">${esc(cfg.adapter || 'no adapter')} · ${esc(cfg.hostIP)}/${cfg.prefix}</span>
      <span class="pill ${cls}">${label}</span>${iso}${S.offline ? '<span class="pill bad">Disconnected from Cordon</span>' : ''}<span class="grow"></span>
      ${cfg.enabled ? `<button class="btn" data-act="stop">${ic('stop')}Stop network</button>` : `<button class="btn primary" data-act="start">${ic('play')}Start network</button>`}`;
  },

  hero() {
    const r = rt(), c = live(), up = r.status !== 'stopped';
    let cls = 'idle', icon = 'power', title = 'Network is stopped', desc = 'Start the network to bring up addressing, DHCP, DNS and the firewall.';
    if (up && r.uplinkActive) { cls = 'open'; icon = 'unlock'; title = 'Uplink is open'; desc = 'Clients can reach outside networks, limited by the forward rules of the firewall.'; }
    else if (up) { cls = 'safe'; icon = 'lock'; title = 'Isolated'; desc = 'Nothing on this network can reach the internet or your other networks.'; }
    const n = r.dhcp.leases.filter((l) => l.state === 'active').length;
    return `<section class="card hero ${cls}">
      <div class="head"><div class="badge">${ic(icon)}</div><div class="grow"><h3>${title}</h3><p>${desc}</p></div>
        <div class="row"><div style="text-align:right"><b>Network out</b><div class="muted" style="font-size:12.5px">${c.uplink.enabled ? (r.uplinkHeld ? 'requested, held closed' : 'NAT to outside networks') : 'off by default'}</div></div>
        <label class="switch amber"><input type="checkbox" data-act="uplink" ${c.uplink.enabled ? 'checked' : ''}><i></i></label></div></div>
      <div class="topo">
        <div class="node">${ic('monitor')}<b>${n} client${n === 1 ? '' : 's'}</b><span>${esc(subnet(c.hostIP, c.prefix)?.cidr || '')}</span></div>
        <div class="wire ${up ? 'live' : ''}"></div>
        <div class="node host">${ic('shield')}<b>This PC</b><span title="${esc(c.adapter)}">${esc(c.hostIP)}</span></div>
        <div class="wire ${up && r.uplinkActive ? 'live amber' : 'cut'}"></div>
        <div class="node">${ic('globe')}<b>Outside</b><span>${up && r.uplinkActive ? 'reachable (filtered)' : 'unreachable'}</span></div>
      </div></section>`;
  },
  warns() { return notes([...(rt().error ? [{ level: 'error', msg: rt().error }] : []), ...rt().warnings]); },
  tiles() {
    const r = rt(), c = live(), ch = r.fw.chains || {};
    const sum = (k) => ['input', 'forward', 'output'].reduce((a, x) => a + ((ch[x] || {})[k] || 0), 0);
    const svc = (on, err) => err ? '<span class="pill bad">failed</span>' : on ? '<span class="pill ok">on</span>' : '<span class="pill off">off</span>';
    return `<div class="card tile"><label>Adapter</label><div class="v sm">${esc(c.adapter || '—')}</div><div class="d">${esc(c.hostIP)}/${c.prefix}</div></div>
      <div class="card tile"><label>DHCP ${svc(r.dhcp.running, r.dhcp.error)}</label><div class="v">${r.dhcp.leases.length}</div><div class="d">leases · ${num(r.dhcp.stats.ack)} acks</div></div>
      <div class="card tile"><label>DNS ${svc(r.dns.running, r.dns.error)}</label><div class="v">${num(r.dns.stats.queries)}</div><div class="d">${num(r.dns.stats.local)} local · ${num(r.dns.stats.refused + r.dns.stats.blocked)} refused</div></div>
      <div class="card tile"><label>Firewall ${r.fw.running ? `<span class="pill ok">${r.fw.simulated ? 'simulated' : 'enforcing'}</span>` : '<span class="pill bad">not enforcing</span>'}</label><div class="v">${num(sum('dropped'))}</div><div class="d">dropped · ${num(sum('allowed'))} allowed · ${num(r.fw.states)} flows</div></div>`;
  },
  events(limit) {
    let ev = S.st.events.filter((e) => S.evFilter === 'all' || e.level === S.evFilter || (S.evFilter === 'warn' && e.level === 'error'));
    ev = ev.slice(-(+limit || 500)).reverse();
    return ev.length ? ev.map((e) => `<div class="ev ${e.level}"><time>${clock(e.t)}</time><span class="src">${esc(e.src)}</span><span class="m">${e.net ? `<span class="faint">${esc(e.net)} · </span>` : ''}${esc(e.msg)}</span></div>`).join('') : '<div class="empty">Nothing has happened yet.</div>';
  },

  leases() {
    const ls = rt().dhcp.leases, devs = new Set(D().devices.map((d) => d.mac));
    if (!ls.length) return `<div class="empty">No leases yet. ${rt().dhcp.running ? 'Connect a client to the adapter and it will appear here.' : 'The DHCP server is not running.'}</div>`;
    return `<table><thead><tr><th>Address</th><th>MAC</th><th>Hostname</th><th>State</th><th>Expires</th><th></th></tr></thead><tbody>${ls.map((l) => `<tr>
      <td class="mono">${esc(l.ip)}</td><td class="mono">${esc(l.mac)}</td><td>${esc(l.hostname) || '<span class="faint">—</span>'}</td>
      <td>${l.static ? '<span class="pill info">reserved</span>' : l.state === 'active' ? '<span class="pill ok">active</span>' : '<span class="pill off">offered</span>'}</td><td class="muted">${rel(l.expires)}</td>
      <td class="act">${devs.has(l.mac) ? '' : `<button class="btn sm" data-act="reserve" data-mac="${esc(l.mac)}" data-ip="${esc(l.ip)}" data-name="${esc(l.hostname)}">Reserve</button>`}
      <button class="btn sm ghost" title="Forget this lease" data-act="forget" data-mac="${esc(l.mac)}">${ic('trash')}</button></td></tr>`).join('')}</tbody></table>`;
  },
  dhcpstat() {
    const r = rt().dhcp;
    return r.error ? `<span class="pill bad">${esc(r.error)}</span>` : r.running ? `<span class="pill ok">listening on ${esc(r.bind)}</span>` : '<span class="pill off">not running</span>';
  },
  dnsstat() {
    const r = rt().dns;
    return r.error ? `<span class="pill bad">${esc(r.error)}</span>` : r.running ? `<span class="pill ok">listening on ${esc(r.bind)}</span>` : '<span class="pill off">not running</span>';
  },
  queries() {
    const q = rt().dns.recent.slice(-60).reverse();
    if (!q.length) return '<div class="empty">No DNS queries yet.</div>';
    return `<div class="scroll"><table><thead><tr><th>Time</th><th>Client</th><th>Name</th><th>Type</th><th>Result</th></tr></thead><tbody>${q.map((x) => `<tr><td class="mono muted">${clock(x.t)}</td><td class="mono">${esc(x.client)}</td><td class="mono">${esc(x.name)}</td><td><span class="tag">${esc(x.type)}</span></td>
      <td>${x.result.startsWith('local') ? `<span class="pill ok">${esc(x.result)}</span>` : x.result === 'forwarded' ? '<span class="pill warn">forwarded</span>' : `<span class="pill off">${esc(x.result)}</span>`}</td></tr>`).join('')}</tbody></table></div>`;
  },
  seen() {
    const r = rt(), devs = new Map(D().devices.map((d) => [d.mac, d])), rows = new Map();
    r.dhcp.leases.forEach((l) => rows.set(l.ip, { ip: l.ip, mac: l.mac, name: l.hostname }));
    r.fw.clients.forEach((c) => rows.set(c.ip, { ...(rows.get(c.ip) || { ip: c.ip }), ...c }));
    const list = [...rows.values()].sort((a, b) => ip2n(a.ip) - ip2n(b.ip));
    if (!list.length) return '<div class="empty">No clients seen yet.</div>';
    return `<table><thead><tr><th>Address</th><th>MAC</th><th>Hostname</th><th>Last traffic</th><th class="num">Packets</th><th class="num">Dropped</th><th></th></tr></thead><tbody>${list.map((c) => {
      const d = c.mac && devs.get(c.mac);
      return `<tr><td class="mono">${esc(c.ip)}</td><td class="mono">${esc(c.mac) || '<span class="faint">no lease (static address)</span>'}</td><td>${esc(c.name) || '<span class="faint">—</span>'}</td>
        <td class="muted">${c.lastSeen ? rel(c.lastSeen) : '—'}</td><td class="num">${num(c.pkts)}</td><td class="num">${num(c.dropped)}</td>
        <td class="act">${d ? (d.blocked ? '<span class="pill bad">blocked</span>' : '<span class="pill info">known</span>') : c.mac ? `<button class="btn sm" data-act="reserve" data-mac="${esc(c.mac)}" data-ip="${esc(c.ip)}" data-name="${esc(c.name)}">Add</button><button class="btn sm danger" data-act="block-new" data-mac="${esc(c.mac)}" data-name="${esc(c.name)}">Block</button>` : ''}</td></tr>`;
    }).join('')}</tbody></table>`;
  },
  engine() {
    const r = rt(), a = S.st.app;
    if (r.fw.running && r.fw.simulated) return `<div class="note info">${ic('info')}<div><b>Dry-run: the rules judge simulated traffic.</b> Nothing is intercepted; the verdicts and counters below are what these rules would do to the made-up packets on the Traffic page. ${num(r.fw.states)} tracked flows.</div></div>`;
    if (r.fw.running) return `<div class="note info">${ic('check')}<div><b>Packet engine is enforcing.</b> Every IPv4 packet to, from or through this PC that involves ${esc(subnet(live().hostIP, live().prefix)?.cidr)} is checked against the rules below. ${num(r.fw.states)} tracked flows.</div></div>`;
    if (r.status === 'stopped') return `<div class="note info">${ic('info')}<div>The network is stopped. Rules are enforced while it runs${a.engineReady ? '.' : ', once the packet engine is installed (see Settings).'}</div></div>`;
    return `<div class="note error">${ic('alert')}<div><b>Rules are not being enforced by the packet engine.</b> ${esc(r.fw.error || '')}. Allow-rules of the input chain are mirrored into Windows Firewall so services stay reachable, and the uplink stays closed unless you explicitly waive filtering. ${a.engineReady ? '' : 'Install the engine from Settings.'}</div></div>`;
  },
  hit(id) { const c = (rt().fw.rules || {})[id]; return c ? `${num(c.pkts)}<div class="faint" style="font-size:11px">${bytes(c.bytes)}</div>` : '<span class="faint">0</span>'; },
  fwlog() {
    const log = (rt().fw.log || []).slice(-80).reverse();
    if (!log.length) return `<div class="empty">${rt().fw.running ? 'No dropped or logged packets yet.' : 'The packet engine is not running, so there is nothing to show.'}</div>`;
    return `<div class="scroll"><table><thead><tr><th>Time</th><th>Chain</th><th>Verdict</th><th>Proto</th><th>Source</th><th>Destination</th><th>Why</th><th class="num">×</th></tr></thead><tbody>${log.map((e) => `<tr><td class="mono muted">${clock(e.t)}</td><td><span class="tag ${e.chain}">${e.chain}</span></td><td><span class="tag ${e.action}">${e.action}</span></td><td class="mono">${esc(e.proto)}</td>
      <td class="mono">${esc(e.src)}</td><td class="mono">${esc(e.dst)}${e.dport ? ':' + e.dport : ''}</td><td class="muted">${esc(e.reason)}</td><td class="num">${e.count}</td></tr>`).join('')}</tbody></table></div>`;
  },
  adapters() {
    const used = new Map(S.st.networks.filter((n) => n.config.id !== S.netId && n.config.adapter).map((n) => [n.config.adapter, n.config.name]));
    const list = S.st.adapters;
    if (!list.length) return `<div class="empty">${esc(S.st.app.probeError || 'Reading adapters…')}</div>`;
    return `<div class="adapters">${list.map((a) => `<div class="adapter ${D().adapter === a.name ? 'on' : ''}" data-act="pick-adapter" data-name="${esc(a.name)}">
      <span class="radio"></span><div class="grow"><b>${esc(a.name)}</b> ${a.virtual ? '<span class="tag">virtual</span>' : ''} ${used.has(a.name) ? `<span class="tag">used by ${esc(used.get(a.name))}</span>` : ''}<div class="d">${esc(a.desc)} · ${esc(a.mac)}</div></div>
      <div class="ips">${a.ips.map(esc).join('<br>') || '<span class="faint">no IPv4</span>'}</div>
      <span class="pill ${a.status === 'Up' ? 'ok' : 'off'}">${esc(a.status)}</span></div>`).join('')}</div>`;
  },
  about() {
    const a = S.st.app;
    return `<dl class="kv"><dt>Version</dt><dd>${esc(a.version)}</dd><dt>Privileges</dt><dd>${a.dryRun ? 'dry-run (no system changes)' : a.elevated ? 'administrator' : 'NOT elevated'}</dd>
      <dt>Packet engine</dt><dd>${a.engineReady ? 'WinDivert loaded' : esc(a.engineDetail)}</dd><dt>Data folder</dt><dd>${esc(a.dataDir)}</dd></dl>`;
  },
};

function refreshLive() {
  document.querySelectorAll('[data-live]').forEach((el) => {
    if (el.contains(document.activeElement) && document.activeElement.tagName === 'INPUT' && document.activeElement.type === 'text') return;
    const [k, arg] = el.dataset.live.split(':');
    const html = cur() || k === 'side' ? LIVE[k](arg) : '';
    if (el._h !== html) { el._h = html; el.innerHTML = html; }
  });
}

/* ---------- pages ---------- */
const PAGES = {
  overview: () => `${liveBox('hero')}${liveBox('warns')}${liveBox('tiles', 'div', 'grid cols-4')}
    <section class="card"><header><h3>Recent activity</h3><span class="grow"></span><a class="btn sm ghost" href="#activity">View all</a></header>${liveBox('events:8', 'div', 'body tight')}</section>`,

  network() {
    const d = D(), sn = subnet(d.hostIP, d.prefix), ad = S.st.adapters.find((a) => a.name === d.adapter);
    const replace = d.manageIP && ad && ad.ips.filter((x) => x !== `${d.hostIP}/${d.prefix}`);
    return `${head('Network', 'Choose which adapter carries this network and which address this PC takes on it. Anything plugged into that adapter (virtual machines on a VMnet, a device on a USB Ethernet port) becomes part of the network.')}
    <div class="grid split">
      ${card('Adapter', liveBox('adapters') + (replace && replace.length ? `<div class="note warn" style="margin-top:12px">${ic('alert')}<div>Starting the network replaces this adapter's current address (${replace.map(esc).join(', ')}) with ${esc(d.hostIP)}/${d.prefix}.</div></div>` : ''),
        { tools: `${S.st.app.hyperv ? `<button class="btn sm" data-act="new-switch">${ic('plus')}Virtual switch</button>` : ''}<button class="btn sm ghost" data-act="rescan">${ic('refresh')}Rescan</button>` })}
      <div class="grid" style="align-content:start">
        ${card('Addressing', `<div class="grid">
          ${field('Network name', input('name', { plain: true }))}
          <div class="grid cols-2">${field('This PC\'s address', input('hostIP', { rerender: true, ph: '10.77.0.1' }))}
          ${field('Subnet size', select('prefix', [8, 12, 16, 20, 22, 23, 24, 25, 26, 27, 28, 29, 30].map((p) => [p, `/${p}  ·  ${n2ip(2 ** 32 - 2 ** (32 - p))}`]), { type: 'int', rerender: true }))}</div>
          ${sn ? `<dl class="kv"><dt>Subnet</dt><dd>${sn.cidr}</dd><dt>Usable range</dt><dd>${sn.first} – ${sn.last}</dd><dt>Broadcast</dt><dd>${sn.bcast}</dd><dt>Hosts</dt><dd>${num(sn.hosts)}</dd></dl>` : '<div class="note error">' + ic('alert') + '<div>Enter a valid IPv4 address.</div></div>'}
          ${opt('Set the address on the adapter', 'Cordon assigns the address above and disables the adapter\'s DHCP client. Turn off to use whatever address the adapter already has.', sw('manageIP', { rerender: true }))}
        </div>`)}
        ${card('Danger zone', `${opt('Release adapter', 'Stop the network, remove Cordon\'s address and return the adapter to automatic addressing.', `<button class="btn warn" data-act="release">Release</button>`)}
          ${opt('Delete network', 'Stop it and remove its settings, devices, rules and leases.', `<button class="btn danger" data-act="del-net">${ic('trash')}Delete</button>`)}`)}
      </div>
    </div>`;
  },

  dhcp() {
    const d = D(), sn = subnet(d.hostIP, d.prefix), g = d.dhcp.gateway, gmode = g === 'auto' || g === 'none' ? g : 'custom';
    const presets = [[600, '10 minutes'], [3600, '1 hour'], [28800, '8 hours'], [86400, '1 day'], [604800, '7 days']];
    if (!presets.some(([v]) => v === d.dhcp.leaseSeconds)) presets.push([d.dhcp.leaseSeconds, d.dhcp.leaseSeconds + ' seconds']);
    return `${head('DHCP server', 'Hands out addresses on this network only. It is bound to the adapter address, so it never answers on your other networks.')}
    <div class="grid split">
      ${card('Address pool', `<div class="grid">
        ${opt('Enable DHCP server', 'Clients configured for automatic addressing get an address from the pool below.', sw('dhcp.enabled'))}
        <div class="grid cols-2">${field('Pool start', input('dhcp.poolStart', { ph: sn?.first }))}${field('Pool end', input('dhcp.poolEnd', { ph: sn?.last }))}</div>
        <div class="grid cols-2">${field('Lease time', select('dhcp.leaseSeconds', presets, { type: 'int' }))}${field('DNS suffix', input('dhcp.domain', { ph: 'lab' }), 'Clients become <code>name.' + esc(d.dhcp.domain || 'lab') + '</code>')}</div>
      </div>`, { tools: liveBox('dhcpstat', 'span') })}
      ${card('Options sent to clients', `<div class="grid">
        ${field('Default gateway', `<select data-change="gw">${[['auto', 'Automatic: only while the uplink is open'], ['none', 'Never advertise a gateway'], ['custom', 'Custom address']].map(([v, l]) => `<option value="${v}" ${gmode === v ? 'selected' : ''}>${l}</option>`).join('')}</select>${gmode === 'custom' ? input('dhcp.gateway') : ''}`,
          'With no gateway, clients have no route off the segment at all.')}
        ${field('DNS servers', input('dhcp.dnsServers', { type: 'list', ph: `automatic (${d.dns.enabled ? d.hostIP : 'none'})` }), 'Leave empty to point clients at Cordon\'s resolver.')}
        ${opt('Known devices only', 'Only devices listed under Access control get an address. Everything else is ignored.', `<label class="switch"><input type="checkbox" data-change="known" ${d.dhcp.mode === 'known' ? 'checked' : ''}><i></i></label>`)}
      </div>`)}
    </div>
    ${card('Leases', liveBox('leases'), { tight: true, sub: 'Reserve a lease to pin the address to that device.' })}`;
  },

  dns() {
    const d = D();
    return `${head('DNS resolver', 'Answers names for this network. While isolated, outside names do not resolve, which also closes DNS as a way out.')}
    <div class="grid split">
      ${card('Resolver', `<div class="grid">
        ${opt('Enable DNS resolver', `Clients can resolve each other by hostname, plus <code>cordon</code> for this PC.`, sw('dns.enabled'))}
        ${field('Outside names', select('dns.forward', [['uplink', 'Forward only while the uplink is open'], ['never', 'Never forward (always isolated)'], ['always', 'Always forward, even when isolated']]), 'Forwarding while isolated lets clients learn outside addresses and leak data through DNS.')}
        ${field('Upstream servers', input('dns.upstreams', { type: 'list', ph: '1.1.1.1, 9.9.9.9' }))}
        ${field('Sinkhole address', input('dns.sinkhole', { ph: 'off' }), 'When not forwarding, answer every unknown name with this address (for example ' + esc(d.hostIP) + ') so malware samples talk to a host you control.')}
      </div>`, { tools: liveBox('dnsstat', 'span') })}
      ${card('Blocklist', field('Blocked domains', area('dns.blocklist', { ph: 'one domain per line\nads.example.com' }), 'A domain also blocks all of its subdomains. Applies even when forwarding.'))}
    </div>
    ${card('Local records', (d.dns.records.length ? `<table><thead><tr><th>Name</th><th>Address</th><th></th></tr></thead><tbody>${d.dns.records.map((r, i) => `<tr><td><input type="text" class="mono" data-bind="dns.records.${i}.name" value="${esc(r.name)}" placeholder="files.lab"></td><td><input type="text" class="mono" data-bind="dns.records.${i}.ip" value="${esc(r.ip)}" placeholder="${esc(d.hostIP)}"></td>
      <td class="act"><button class="btn sm ghost" data-act="rm" data-path="dns.records" data-i="${i}">${ic('trash')}</button></td></tr>`).join('')}</tbody></table>` : '<div class="empty">No custom records. Lease hostnames resolve automatically.</div>'),
      { tight: true, tools: `<button class="btn sm" data-act="add-record">${ic('plus')}Add record</button>` })}
    ${card('Recent queries', liveBox('queries'), { tight: true })}`;
  },

  devices() {
    const d = D();
    return `${head('Access control', 'Decide who may join. Known devices can have a fixed address; blocked devices get no address and all their traffic is dropped.')}
    ${card('Admission', `${opt('Known devices only', 'DHCP ignores any device that is not in the list below.', `<label class="switch"><input type="checkbox" data-change="known" ${d.dhcp.mode === 'known' ? 'checked' : ''}><i></i></label>`)}
      ${opt('Require a lease', 'Drop traffic from addresses that have no DHCP lease or reservation. Stops clients that pick their own static address. Needs the packet engine.', sw('firewall.strictLeases'))}`)}
    ${card('Devices', (d.devices.length ? `<table><thead><tr><th>Name</th><th>MAC address</th><th>Reserved address</th><th>Note</th><th>Blocked</th><th></th></tr></thead><tbody>${d.devices.map((v, i) => `<tr>
      <td><input type="text" data-bind="devices.${i}.name" value="${esc(v.name)}" placeholder="name"></td>
      <td><input type="text" class="mono" data-bind="devices.${i}.mac" value="${esc(v.mac)}" placeholder="aa:bb:cc:dd:ee:ff"></td>
      <td><input type="text" class="mono" data-bind="devices.${i}.ip" value="${esc(v.ip)}" placeholder="from pool"></td>
      <td><input type="text" data-bind="devices.${i}.note" value="${esc(v.note)}" placeholder=""></td>
      <td>${sw(`devices.${i}.blocked`, { cls: 'red' })}</td>
      <td class="act"><button class="btn sm ghost" data-act="rm" data-path="devices" data-i="${i}">${ic('trash')}</button></td></tr>`).join('')}</tbody></table>` : '<div class="empty">No devices yet. Add one, or reserve a client from the list below.</div>'),
      { tight: true, tools: `<button class="btn sm" data-act="add-device">${ic('plus')}Add device</button>` })}
    ${card('Seen on this network', liveBox('seen'), { tight: true, sub: 'From DHCP leases and observed traffic.' })}`;
  },

  firewall() {
    const d = D(), f = d.firewall;
    const rows = f.rules.map((r, i) => ({ r, i })).filter(({ r }) => S.fwTab === 'all' || r.chain === S.fwTab);
    const tabs = [['all', 'All'], ['input', 'Input'], ['forward', 'Forward'], ['output', 'Output']];
    return `${head('Firewall', 'Rules are checked top to bottom; the first match decides. Replies to allowed connections pass automatically. If nothing matches, the default policy of the chain applies.')}
    ${liveBox('engine')}
    ${card('Default policies', `<div class="grid cols-3">
      ${field('<span class="tag input">input</span> &nbsp;clients → this PC', seg('firewall.defaultInput', [['drop', 'Drop'], ['allow', 'Allow']]), 'Services on this PC reachable from the network.')}
      ${field('<span class="tag forward">forward</span> &nbsp;clients → outside', seg('firewall.defaultForward', [['drop', 'Drop'], ['allow', 'Allow']]), 'Only matters while the uplink is open.')}
      ${field('<span class="tag output">output</span> &nbsp;this PC → clients', seg('firewall.defaultOutput', [['drop', 'Drop'], ['allow', 'Allow']]), 'Connections you start towards clients.')}
    </div>`, { tools: `<span class="muted" style="font-size:12.5px">Firewall enabled</span>${sw('firewall.enabled')}` })}
    ${card('Rules', rows.length ? `<table><thead><tr><th></th><th>On</th><th>Name</th><th>Chain</th><th>Action</th><th>Match</th><th class="num">Hits</th><th></th></tr></thead><tbody>${rows.map(({ r, i }) => `<tr class="${r.enabled ? '' : 'off'}">
        <td class="act keep" style="text-align:left"><button class="btn sm ghost" data-act="mv" data-i="${i}" data-d="-1" title="Move up">${ic('up')}</button><button class="btn sm ghost" data-act="mv" data-i="${i}" data-d="1" title="Move down">${ic('down')}</button></td>
        <td class="keep">${sw(`firewall.rules.${i}.enabled`, { rerender: true })}</td>
        <td class="nm"><b>${esc(r.name)}</b>${r.log ? ' <span class="tag">log</span>' : ''}</td>
        <td><span class="tag ${r.chain}">${r.chain}</span></td><td><span class="tag ${r.action}">${r.action}</span></td>
        <td class="mono match">${esc(r.proto)} &nbsp;${esc(r.src || 'any')} → ${esc((r.dst || 'any').replace(/,/g, ', '))}${r.ports ? ' :' + esc(r.ports) : ''}</td>
        <td class="num" data-live="hit:${r.id}">${LIVE.hit(r.id)}</td>
        <td class="act keep"><button class="btn sm ghost" data-act="edit-rule" data-i="${i}">${ic('edit')}</button><button class="btn sm ghost" data-act="rm" data-path="firewall.rules" data-i="${i}">${ic('trash')}</button></td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">No rules in this chain. The default policy decides.</div>',
      { tight: true, tools: `<div class="seg">${tabs.map(([v, l]) => `<button class="${S.fwTab === v ? 'on' : ''}" data-act="fw-tab" data-v="${v}">${l}</button>`).join('')}</div><button class="btn sm primary" data-act="edit-rule" data-i="-1">${ic('plus')}Add rule</button>` })}
    ${card('Dropped and logged packets', liveBox('fwlog'), { tight: true, sub: 'Repeats within 10 seconds are counted, not repeated.' })}`;
  },

  activity: () => `${head('Activity', 'Everything Cordon has done since it started: system changes, leases, and service problems.')}
    <section class="card"><header><h3>Event log</h3><span class="grow"></span><div class="seg">${[['all', 'All'], ['warn', 'Warnings'], ['error', 'Errors']].map(([v, l]) => `<button class="${S.evFilter === v ? 'on' : ''}" data-act="ev-filter" data-v="${v}">${l}</button>`).join('')}</div></header>${liveBox('events:500', 'div', 'body tight')}</section>`,

  settings() {
    const a = S.st.app;
    return `${head('Settings', 'Application status, the packet engine, and configuration backup.')}
    <div class="grid split">
      ${card('About this instance', liveBox('about'))}
      ${card('Configuration', `${opt('Export', 'Download every network, rule and device as one JSON file.', `<button class="btn" data-act="export">${ic('download')}Export</button>`)}
        ${opt('Import', 'Replace the configuration with a file. Imported networks stay stopped until you start them.', `<button class="btn" data-act="import">${ic('upload')}Import</button><input type="file" id="import-file" accept=".json,application/json" hidden>`)}
        ${opt('Quit Cordon', 'Stops every network, closes every uplink and exits.', `<button class="btn danger" data-act="quit">${ic('power')}Quit</button>`)}`)}
    </div>
    ${card('Packet engine (WinDivert)', a.engineReady
      ? `<div class="note info">${ic('check')}<div>WinDivert is loaded. Firewall rules are enforced on every packet of a running network.</div></div>`
      : `<div class="grid"><div class="note warn">${ic('alert')}<div>The packet engine is not installed. Without it Cordon still isolates the network (no route out, no NAT), but per-packet rules are not enforced and the uplink stays closed.</div></div>
        <p class="muted">Cordon filters packets with <b>WinDivert</b>, an open-source, signed packet capture driver. Run this once from the Cordon folder in PowerShell, then restart Cordon:</p>
        <pre>.\\scripts\\get-windivert.ps1</pre>
        <p class="muted">The script downloads the official release from GitHub, checks the driver's Authenticode signature, and places <code>WinDivert.dll</code> and <code>WinDivert64.sys</code> beside <code>cordon.exe</code>.</p></div>`)}`;
  },
};

function renderPage() {
  if (!PAGES[S.page]) S.page = 'overview';
  const page = document.getElementById('page');
  if (!cur()) { page.innerHTML = '<div class="empty">No networks. Create one from the sidebar.</div>'; refreshLive(); return; }
  page.innerHTML = PAGES[S.page]();
  page.querySelectorAll('[data-live]').forEach((el) => { el._h = el.innerHTML; });
  document.querySelector('.savebar').classList.toggle('show', S.dirty);
  refreshLive();
}

/* ---------- rule editor ---------- */
async function editRule(i) {
  const d = D(), isNew = i < 0;
  const r = isNew ? { id: '', name: '', enabled: true, chain: S.fwTab === 'all' ? 'forward' : S.fwTab, action: 'allow', proto: 'tcp', src: 'net', dst: 'any', ports: '', log: false } : { ...d.firewall.rules[i] };
  const sel = (k, opts) => `<select data-k="${k}">${opts.map(([v, l]) => `<option value="${v}" ${r[k] === v ? 'selected' : ''}>${l}</option>`).join('')}</select>`;
  const inp = (k, ph) => `<input type="text" class="mono" data-k="${k}" value="${esc(r[k])}" placeholder="${esc(ph)}" spellcheck="false">`;
  await modal({
    title: isNew ? 'Add rule' : 'Edit rule', ok: isNew ? 'Add rule' : 'Done',
    body: `${field('Name', `<input type="text" data-k="name" value="${esc(r.name)}" placeholder="What this rule is for">`)}
      <div class="grid cols-3">${field('Chain', sel('chain', [['input', 'input: clients → this PC'], ['forward', 'forward: clients → outside'], ['output', 'output: this PC → clients']]))}
      ${field('Action', sel('action', [['allow', 'Allow'], ['drop', 'Drop']]))}
      ${field('Protocol', sel('proto', [['any', 'Any'], ['tcp', 'TCP'], ['udp', 'UDP'], ['tcp+udp', 'TCP + UDP'], ['icmp', 'ICMP']]))}</div>
      <div class="grid cols-2">${field('Source', inp('src', 'any'))}${field('Destination', inp('dst', 'any'))}</div>
      ${field('Destination ports', inp('ports', 'any   e.g. 80,443,8000-8100'), 'Addresses accept <code>any</code>, <code>net</code> (this network), <code>host</code> (this PC), an IP, a CIDR, or several separated by commas.')}
      <div class="row"><label class="switch"><input type="checkbox" data-k="log" ${r.log ? 'checked' : ''}><i></i></label><span>Log every packet this rule matches</span></div>`,
    onOk(root) {
      root.querySelectorAll('[data-k]').forEach((el) => { r[el.dataset.k] = el.type === 'checkbox' ? el.checked : el.value.trim(); });
      if (!r.name) return 'Give the rule a name.';
      if (r.proto === 'icmp' && r.ports) return 'ICMP rules cannot have ports.';
      if (isNew) d.firewall.rules.push(r); else d.firewall.rules[i] = r;
      markDirty(); renderPage();
    },
  });
}

/* ---------- actions ---------- */
const ACT = {
  save: () => save(),
  discard,
  set(ds) { setp(D(), ds.path, ds.val); markDirty(); renderPage(); },
  rm(ds) { getp(D(), ds.path).splice(+ds.i, 1); markDirty(); renderPage(); },
  mv(ds) { const a = D().firewall.rules, i = +ds.i, j = i + (+ds.d); if (j < 0 || j >= a.length) return; [a[i], a[j]] = [a[j], a[i]]; markDirty(); renderPage(); },
  'fw-tab'(ds) { S.fwTab = ds.v; renderPage(); },
  'ev-filter'(ds) { S.evFilter = ds.v; renderPage(); },
  'edit-rule': (ds) => editRule(+ds.i),
  'add-record'() { D().dns.records.push({ name: '', ip: '' }); markDirty(); renderPage(); },
  'add-device'() { D().devices.push({ mac: '', name: '', ip: '', blocked: false, note: '' }); markDirty(); renderPage(); },
  reserve(ds) { D().devices.push({ mac: ds.mac, name: ds.name || '', ip: ds.ip || '', blocked: false, note: '' }); markDirty(); S.page === 'devices' ? renderPage() : (location.hash = '#devices'); },
  'block-new'(ds) { D().devices.push({ mac: ds.mac, name: ds.name || '', ip: '', blocked: true, note: '' }); markDirty(); renderPage(); },
  async forget(ds) { await api('POST', `/api/networks/${S.netId}/leases/delete`, { mac: ds.mac }); refreshNow(); },
  'pick-adapter'(ds) { D().adapter = ds.name; markDirty(); renderPage(); },
  async rescan() { await api('POST', '/api/adapters/refresh'); await refreshNow(); toast('Adapters rescanned'); },
  async 'new-switch'() {
    let name = '';
    const ok = await modal({ title: 'Create virtual switch', desc: 'Creates a Hyper-V internal switch. Its host adapter appears in the list as “vEthernet (name)”.', ok: 'Create',
      body: field('Switch name', '<input type="text" id="sw-name" value="Cordon">'), onOk: (root) => { name = root.querySelector('#sw-name').value.trim(); return name ? '' : 'Enter a name.'; } });
    if (!ok) return;
    try { await api('POST', '/api/switches', { name }); toast('Virtual switch created', 'ok'); refreshNow(); } catch (e) { toast(e.message, 'error'); }
  },
  'pick-net'(ds) {
    if (ds.id === S.netId) return;
    if (S.dirty && !window.confirm('Discard unsaved changes?')) return;
    S.netId = ds.id; localStorage.setItem('cordon.net', ds.id); S.dirty = false; S.base = ''; ingest(S.st);
  },
  async 'new-net'() {
    if (S.dirty && !window.confirm('Discard unsaved changes?')) return;
    try { const n = await api('POST', '/api/networks'); S.netId = n.id; localStorage.setItem('cordon.net', n.id); S.dirty = false; S.base = ''; location.hash = '#network'; await refreshNow(); }
    catch (e) { toast(e.message, 'error'); }
  },
  async start() {
    if (!D().adapter) { location.hash = '#network'; toast('Choose an adapter for this network first.', 'error'); return; }
    await save((d) => { d.enabled = true; }, 'Starting network');
  },
  async stop() {
    if (await confirmBox('Stop this network?', 'DHCP, DNS and the firewall stop, and the uplink is closed. The address stays on the adapter.', 'Stop network', 'danger')) await save((d) => { d.enabled = false; }, 'Network stopped');
  },
  async uplink(ds, el, ev) {
    ev.preventDefault();
    const on = !live().uplink.enabled;
    if (!on) { await save((d) => { d.uplink.enabled = false; }, 'Uplink closed'); return; }
    const engine = rt().fw.running;
    const body = engine ? '' : `<div class="note error">${ic('alert')}<div>The packet engine is not enforcing rules, so the uplink will be held closed unless you waive filtering.</div></div>
      <div class="row"><label class="switch red"><input type="checkbox" id="waive" ${live().uplink.allowUnfiltered ? 'checked' : ''}><i></i></label><span>Open the uplink without packet filtering (every client reaches everything)</span></div>`;
    let waive = live().uplink.allowUnfiltered;
    const ok = await modal({ title: 'Open the uplink?', ok: 'Open uplink', cls: 'danger', body,
      desc: 'This PC will NAT traffic from this network to the outside. Only what the <b>forward</b> rules allow gets through; with the defaults that is nothing until you enable a rule.',
      onOk: (root) => { const w = root.querySelector('#waive'); if (w) waive = w.checked; } });
    if (ok) await save((d) => { d.uplink.enabled = true; d.uplink.allowUnfiltered = waive; }, 'Uplink requested');
  },
  async release() {
    if (!await confirmBox('Release the adapter?', `The network stops, ${esc(live().hostIP)} is removed from “${esc(live().adapter)}” and the adapter goes back to automatic addressing.`, 'Release adapter', 'danger')) return;
    try { await api('POST', `/api/networks/${S.netId}/release`); S.dirty = false; S.base = ''; toast('Adapter released', 'ok'); refreshNow(); } catch (e) { toast(e.message, 'error'); }
  },
  async 'del-net'() {
    if (!await confirmBox('Delete this network?', `“${esc(live().name)}” is stopped and its rules, devices and leases are removed. This cannot be undone.`, 'Delete network', 'danger')) return;
    try { await api('DELETE', '/api/networks/' + S.netId); S.dirty = false; S.base = ''; S.netId = null; location.hash = '#overview'; refreshNow(); } catch (e) { toast(e.message, 'error'); }
  },
  async export() {
    const cfg = await api('GET', '/api/export');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(cfg, null, 2)], { type: 'application/json' }));
    a.download = 'cordon-config.json'; a.click(); URL.revokeObjectURL(a.href);
  },
  import() { document.getElementById('import-file').click(); },
  async quit() {
    if (!await confirmBox('Quit Cordon?', 'Every network stops and every uplink is closed.', 'Quit', 'danger')) return;
    S.stopped = true;
    try { await api('POST', '/api/quit'); } catch (e) { /* already gone */ }
    app.innerHTML = '<div class="boot">Cordon has stopped.</div>';
  },
};

const CHANGE = {
  gw(el) { D().dhcp.gateway = el.value === 'custom' ? D().hostIP : el.value; },
  known(el) { D().dhcp.mode = el.checked ? 'known' : 'open'; },
};

document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-act]');
  if (!el || !S.st) return;
  const fn = ACT[el.dataset.act];
  if (fn) Promise.resolve(fn(el.dataset, el, e)).catch((err) => toast(err.message, 'error'));
});

function bound(el) {
  const t = el.dataset.type;
  let v = el.value;
  if (t === 'bool') v = el.checked;
  else if (t === 'int') v = parseInt(v, 10) || 0;
  else if (t === 'list') v = v.split(/[\s,;]+/).filter(Boolean);
  else if (t === 'lines') v = v.split('\n').map((x) => x.trim()).filter(Boolean);
  setp(D(), el.dataset.bind, v);
  markDirty();
}
document.addEventListener('input', (e) => {
  const el = e.target;
  if (el.dataset.bind && (el.tagName === 'TEXTAREA' || el.type === 'text')) bound(el);
});
document.addEventListener('change', async (e) => {
  const el = e.target;
  if (el.id === 'import-file' && el.files[0]) {
    try { await api('POST', '/api/import', JSON.parse(await el.files[0].text())); S.dirty = false; S.base = ''; S.netId = null; toast('Configuration imported', 'ok'); refreshNow(); }
    catch (err) { toast(err.message, 'error'); }
    el.value = ''; return;
  }
  if (el.dataset.change) { CHANGE[el.dataset.change](el); markDirty(); renderPage(); return; }
  if (!el.dataset.bind) return;
  if (el.tagName === 'SELECT' || el.type === 'checkbox') bound(el);
  if (el.hasAttribute('data-rerender')) renderPage();
});
window.addEventListener('hashchange', () => { S.page = location.hash.slice(1) || 'overview'; if (S.st) { renderPage(); window.scrollTo(0, 0); } });
window.addEventListener('beforeunload', (e) => { if (S.dirty) e.preventDefault(); });

/* ---------- traffic ---------- */
S.tr = null; S.trPkts = []; S.trPause = false; S.trFilter = ''; S.trHoverX = null;
S.trSrc = null; S.trWhy = ''; // trSrc: null = choose automatically, '' = this network, else an adapter name
const realIPs = (a) => (a.ips || []).filter((x) => !x.startsWith('169.254.'));
// What the Traffic page watches: the network when it can carry traffic, otherwise the PC's main connected adapter.
const trSource = () => {
  if (S.trSrc !== null) return S.trSrc;
  const d = cur().config, ad = S.st.adapters.find((a) => a.name === d.adapter);
  if (rt().status !== 'stopped' && rt().status !== 'error' && ad && ad.status === 'Up') return '';
  const up = S.st.adapters.filter((a) => a.status === 'Up' && realIPs(a).length);
  const best = up.find((a) => !a.virtual) || up[0];
  return best ? best.name : '';
};
const trQ = () => { const a = trSource(); return a ? '?adapter=' + encodeURIComponent(a) : ''; };
S.trPF = '';
const trPollQ = () => { const q = trQ(); return S.trPF ? q + (q ? '&' : '?') + 'pf=' + encodeURIComponent(S.trPF) : q; };
const trPicker = () => { const v = trSource();
  return `<label class="row" style="gap:8px"><span class="muted">Watching</span><select id="tr-src">
    <option value="" ${v === '' ? 'selected' : ''}>This network: ${esc(cur().config.name)}</option>
    ${S.st.adapters.map((a) => `<option value="${esc(a.name)}" ${v === a.name ? 'selected' : ''}>Adapter: ${esc(a.name)}${realIPs(a)[0] ? ' · ' + esc(realIPs(a)[0]) : ''}${a.status === 'Up' ? '' : ' · no link'}</option>`).join('')}
  </select></label>`; };
const VIZ = { down: '#338ced', up: '#e76624', tcp: '#338ced', udp: '#e76624', icmp: '#00a888', other: '#d28e05' };
const bps = (b) => { let v = Number(b || 0) * 8, i = 0; const u = ['b/s', 'kb/s', 'Mb/s', 'Gb/s']; while (v >= 1000 && i < 3) { v /= 1000; i++; } return (i ? v.toFixed(v < 10 ? 2 : 1) : Math.round(v)) + ' ' + u[i]; };
const hostOf = (ip) => { const l = rt().dhcp.leases.find((x) => x.ip === ip); return (l && l.hostname) || ''; };
const niceMax = (v) => { if (v <= 0) return 1000; const p = 10 ** Math.floor(Math.log10(v)), m = v / p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; };
const pct = (a, b) => (b ? (100 * a / b) : 0);

function renderLiveOne(key) {
  const el = document.querySelector(`[data-live="${key}"]`);
  if (!el) return;
  const html = LIVE[key]();
  if (el._h !== html) { el._h = html; el.innerHTML = html; }
}

async function pollTraffic() {
  if (S.stopped) return;
  if (S.page === 'traffic' && S.st && cur()) {
    try {
      const r = await api('GET', `/api/networks/${S.netId}/traffic${trPollQ()}`);
      const had = !!S.tr;
      const why = r.running ? '' : (r.why || ''), whyChanged = why !== S.trWhy; S.trWhy = why;
      S.tr = r.running ? r.traffic : null;
      if (!S.trPause) S.trPkts = S.tr ? S.tr.packets : [];
      if (had !== !!S.tr || (whyChanged && !S.tr)) renderPage(); else refreshLive();
    } catch (e) { /* state poll reports connection problems */ }
  }
  setTimeout(pollTraffic, 1000);
}

const barRows = (rows, color) => {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return rows.length ? `<div class="bars">${rows.map((r) => `<div class="bar-row ${r.act ? 'click' : ''}" ${r.act ? `data-act="tr-filter" data-v="${esc(r.filter)}"` : ''} title="${esc(r.title)}">
    <div class="bl"><b>${esc(r.label)}</b>${r.sub ? `<span>${esc(r.sub)}</span>` : ''}</div>
    <div class="bt"><i style="width:${Math.max(1.5, pct(r.value, max)).toFixed(1)}%;background:${color}"></i></div>
    <div class="bv">${esc(r.text)}</div></div>`).join('')}</div>` : '<div class="empty">Nothing yet.</div>';
};

Object.assign(LIVE, {
  trhead() {
    const t = S.tr; if (!t) return '';
    const src = { engine: ['ok', 'Packet engine'], sniffer: ['info', 'Driverless capture'], simulated: ['warn', 'Simulated traffic'], none: ['bad', 'No capture'] }[t.source] || ['off', t.source];
    const c = t.capture;
    return `<span class="pill ${src[0]}">${src[1]}</span>
      ${c.active ? `<span class="pill bad"><i class="recdot"></i>Recording · ${num(c.pkts)} packets · ${bytes(c.bytes)}</span>` : ''}
`;
  },
  // Kept apart from the counter above so the buttons are not rebuilt every second.
  trbtns() {
    const t = S.tr; if (!t) return '';
    const c = t.capture;
    return `${c.path && !c.active ? `<button class="btn sm ghost" data-act="tr-reveal" title="${esc(c.path)}">${ic('folder')}Show last recording</button>` : ''}
      ${c.active ? `<button class="btn sm danger" data-act="tr-rec" data-on="0">${ic('stop')}Stop recording</button>` : `<button class="btn sm" data-act="tr-rec" data-on="1">${ic('rec')}Record to pcap</button>`}`;
  },
  trnote() { const t = S.tr; return t && (t.note || t.capture.note) ? notes([{ level: t.source === 'none' ? 'error' : 'info', msg: [t.note, t.capture.note].filter(Boolean).join(' ') }]) : ''; },
  trkpi() {
    const t = S.tr; if (!t) return '';
    const last = t.series[t.series.length - 1] || { up: 0, down: 0, drop: 0, pkts: 0 };
    const peak = t.series.reduce((a, x) => Math.max(a, x.down + x.up), 0);
    return `<div class="card tile"><label><i class="key" style="background:${VIZ.down}"></i>Download</label><div class="v">${bps(last.down)}</div><div class="d">to clients · ${bytes(t.total.down)} total</div></div>
      <div class="card tile"><label><i class="key" style="background:${VIZ.up}"></i>Upload</label><div class="v">${bps(last.up)}</div><div class="d">from clients · ${bytes(t.total.up)} total</div></div>
      <div class="card tile"><label>Connections</label><div class="v">${num(t.flowCount)}</div><div class="d">${t.clients.filter((c) => c.flows).length} active clients · peak ${bps(peak)}</div></div>
      <div class="card tile"><label>Dropped</label><div class="v">${num(last.drop)}<span class="unit"> /s</span></div><div class="d">${num(t.total.drop)} packets dropped · ${num(t.total.pkts)} seen</div></div>`;
  },
  trchart() {
    const t = S.tr; if (!t) return '';
    const host = document.querySelector('[data-live="trchart"]');
    const W = Math.max(420, ((host && host.clientWidth) || 928) - 28), H = 250, L = 66, R = 16, TP = 12, B = 26, span = 300;
    const s = t.series, now = s.length ? s[s.length - 1].t : 0;
    const max = niceMax(Math.max(1, ...s.map((p) => Math.max(p.up, p.down) * 8)));
    const x = (tt) => L + (W - L - R) * (1 - (now - tt) / span), y = (v) => TP + (H - TP - B) * (1 - (v * 8) / max);
    const path = (k) => s.map((p, i) => (i ? 'L' : 'M') + x(p.t).toFixed(1) + ' ' + y(p[k]).toFixed(1)).join('');
    const grid = [0, 0.25, 0.5, 0.75, 1].map((g) => { const yy = TP + (H - TP - B) * (1 - g); return `<line x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}" class="g"/><text x="${L - 8}" y="${yy + 4}" text-anchor="end">${bps(max * g / 8)}</text>`; }).join('');
    const ticks = [0, 1, 2, 3, 4, 5].map((m) => `<text x="${x(now - m * 60)}" y="${H - 6}" text-anchor="${m === 0 ? 'end' : m === 5 ? 'start' : 'middle'}">${m ? '-' + m + ' min' : 'now'}</text>`).join('');
    let hover = '', tip = '';
    if (S.trHoverX != null && s.length) {
      const want = now - span * (1 - (S.trHoverX - L) / (W - L - R));
      const p = s.reduce((a, c) => (Math.abs(c.t - want) < Math.abs(a.t - want) ? c : a), s[0]), hx = x(p.t);
      hover = `<line x1="${hx}" x2="${hx}" y1="${TP}" y2="${H - B}" class="cross"/><circle cx="${hx}" cy="${y(p.down)}" r="4.5" fill="${VIZ.down}" class="pt"/><circle cx="${hx}" cy="${y(p.up)}" r="4.5" fill="${VIZ.up}" class="pt"/>`;
      tip = `<div class="tip" style="${hx > W / 2 ? `right:${W - hx + 12}px` : `left:${hx + 12}px`};top:${TP + 6}px"><div class="tt">${clock(p.t * 1000)}</div>
        <div><i class="lk" style="background:${VIZ.down}"></i><b>${bps(p.down)}</b><span>download</span></div><div><i class="lk" style="background:${VIZ.up}"></i><b>${bps(p.up)}</b><span>upload</span></div>
        <div><i class="lk" style="background:transparent"></i><b>${num(p.pkts)}</b><span>packets${p.drop ? ' · ' + num(p.drop) + ' dropped' : ''}</span></div></div>`;
    }
    const area = s.length > 1 ? `<path d="${path('down')}L${x(now).toFixed(1)} ${H - B}L${x(s[0].t).toFixed(1)} ${H - B}Z" fill="${VIZ.down}" opacity=".12"/>` : '';
    return `<div class="chart" data-chart><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Throughput over the last five minutes">${grid}${ticks}${area}
      <path d="${path('down')}" fill="none" stroke="${VIZ.down}" stroke-width="2" stroke-linejoin="round"/><path d="${path('up')}" fill="none" stroke="${VIZ.up}" stroke-width="2" stroke-linejoin="round"/>${hover}</svg>${tip}</div>`;
  },
  trclients() {
    const t = S.tr; if (!t) return '';
    return barRows(t.clients.slice(0, 8).map((c) => { const h = hostOf(c.ip); return { label: h || c.ip, sub: h ? c.ip : '', value: c.up + c.down, text: bytes(c.up + c.down), filter: c.ip, act: true,
      title: `${c.ip}: ${bytes(c.down)} down, ${bytes(c.up)} up, now ${bps(c.rateDown)} down / ${bps(c.rateUp)} up, ${c.flows} connections, ${num(c.dropped)} dropped` }; }), VIZ.down);
  },
  trmix() {
    const t = S.tr; if (!t) return '';
    const total = t.protos.reduce((a, p) => a + p.bytes, 0);
    if (!total) return '<div class="empty">Nothing yet.</div>';
    const order = ['tcp', 'udp', 'icmp', 'other'].map((k) => t.protos.find((p) => p.key === k)).filter(Boolean);
    return `<div class="stack">${order.map((p) => `<i style="flex:${Math.max(p.bytes / total, 0.006)};background:${VIZ[p.key]}" title="${p.key.toUpperCase()}: ${bytes(p.bytes)} (${pct(p.bytes, total).toFixed(1)}%)"></i>`).join('')}</div>
      <div class="legend">${order.map((p) => `<span><i style="background:${VIZ[p.key]}"></i>${p.key.toUpperCase()} <b>${pct(p.bytes, total).toFixed(1)}%</b> <em>${bytes(p.bytes)}</em></span>`).join('')}</div>
      <h5>Top services</h5>${barRows(t.services.slice(0, 6).map((v) => ({ label: v.key, value: v.bytes, text: bytes(v.bytes), title: `${v.key}: ${bytes(v.bytes)} in ${num(v.pkts)} packets`, filter: v.key, act: true })), VIZ.down)}`;
  },
  trremotes() {
    const t = S.tr; if (!t) return '';
    return barRows(t.remotes.map((r) => ({ label: r.name || r.key, sub: r.name ? r.key : '', value: r.bytes, text: bytes(r.bytes), filter: r.key, act: true, title: `${r.name || r.key}: ${bytes(r.bytes)} in ${num(r.pkts)} packets` })), VIZ.down);
  },
  trflows() {
    const t = S.tr; if (!t) return '';
    const q = S.trFilter.trim().toLowerCase();
    const rows = t.flows.filter((f) => !q || [f.client, f.remote, f.name, f.service, f.proto, String(f.rport), hostOf(f.client)].some((v) => (v || '').toLowerCase().includes(q))).slice(0, 80);
    if (!rows.length) return `<div class="empty">${q ? 'No connection matches the filter.' : 'No connections right now.'}</div>`;
    const nowS = Date.now() / 1000;
    return `<div class="scroll tall"><table><thead><tr><th>Client</th><th>Destination</th><th>Service</th><th>State</th><th class="num">Down</th><th class="num">Up</th><th class="num">Total</th><th class="num">Age</th></tr></thead><tbody>${rows.map((f) => {
      const blocked = f.dropped && !(f.up + f.down), closed = /[FR]/.test(f.flags), idle = nowS - f.last > 5;
      const st = blocked ? '<span class="tag drop">dropped</span>' : closed ? '<span class="tag">closed</span>' : idle ? '<span class="tag">idle</span>' : '<span class="tag allow">active</span>';
      const h = hostOf(f.client), age = Math.max(0, Math.round(nowS - f.first));
      return `<tr><td class="mono">${esc(h || f.client)}${h ? `<div class="faint">${esc(f.client)}</div>` : ''}</td>
        <td class="mono">${esc(f.name || f.remote)}<span class="faint">:${f.rport}</span>${f.name ? `<div class="faint">${esc(f.remote)}</div>` : ''}</td>
        <td><span class="tag">${esc(f.service)}</span></td><td>${st}${f.dropped && !blocked ? ` <span class="faint">${num(f.dropped)} dropped</span>` : ''}</td>
        <td class="num">${bps(f.rateDown)}</td><td class="num">${bps(f.rateUp)}</td><td class="num">${bytes(f.up + f.down)}</td><td class="num">${age < 60 ? age + 's' : Math.floor(age / 60) + 'm ' + (age % 60) + 's'}</td></tr>`;
    }).join('')}</tbody></table></div>`;
  },
  trpkts() {
    const p = S.trPkts.slice(-120).reverse();
    const t = S.tr || {};
    const scope = S.trPF ? `<div class="pk-note">${p.length >= 120 ? 'Newest 120 matches' : num(p.length) + ' match' + (p.length === 1 ? '' : 'es')} · searched ${num(t.searched || 0)} of ${num(t.stored || 0)} stored packets</div>` : '';
    if (!p.length) return scope + `<div class="empty">${S.trPF ? 'No stored packets match “' + esc(S.trPF) + '”.' : 'No packets yet.'}</div>`;
    return scope + `<div class="scroll tall pk">${p.map((k) => { const d = new Date(k.t);
      return `<div class="${k.allowed ? '' : 'dropped'} ${INS.id === k.id ? 'sel' : ''}" data-act="tr-pkt" data-id="${k.id}" title="Click to inspect"><time>${d.toLocaleTimeString('en-GB')}.${String(d.getMilliseconds()).padStart(3, '0')}</time><span class="dir ${k.dir}">${k.dir === 'up' ? '▲' : '▼'}</span><span class="pr app-${esc((k.app || k.proto).toLowerCase())}">${esc(k.app || k.proto)}</span>
        <span class="ad">${esc(k.src)}${k.sport ? ':' + k.sport : ''} → ${esc(k.dst)}${k.dport ? ':' + k.dport : ''}</span><span class="inf">${esc(k.info || '')}</span><span class="ln">${k.len} B</span><span class="vd">${k.allowed ? '' : 'DROP'}</span></div>`; }).join('')}</div>`;
  },
});

PAGES.traffic = () => {
  const intro = head('Traffic', 'Live view of throughput, who is talking to what, every connection and the packets themselves, for this network or any adapter of this PC.');
  if (!S.tr) return `${intro}<div class="row">${trPicker()}</div><section class="card"><div class="empty">${esc(S.trWhy ? (trSource() ? S.trWhy : (rt().status === 'stopped' ? 'This network is stopped. Start it, or pick an adapter above to watch.' : 'This network is not carrying traffic yet. Pick an adapter above to watch another connection.')) : 'Waiting for the first measurements…')}</div></section>`;
  return `${intro}<div class="row">${trPicker()}<div class="row" data-live="trhead">${LIVE.trhead()}</div><span class="grow"></span><button class="btn sm ${INS.keys && INS.keys.enabled ? '' : 'ghost'}" data-act="in-keys" data-on="${INS.keys && INS.keys.enabled ? '0' : '1'}" title="Decrypt HTTPS made by browsers on this PC">${ic(INS.keys && INS.keys.enabled ? 'unlock' : 'lock')}HTTPS decryption: ${INS.keys && INS.keys.enabled ? 'on' : 'off'}</button><div class="row" data-live="trbtns">${LIVE.trbtns()}</div></div>${liveBox('trnote')}
    ${liveBox('trkpi', 'div', 'grid cols-4')}
    <section class="card"><header><h3>Throughput</h3><p>last 5 minutes, one point per second</p><span class="grow"></span>
      <div class="legend inline"><span><i class="ln" style="background:${VIZ.down}"></i>Download (to clients)</span><span><i class="ln" style="background:${VIZ.up}"></i>Upload (from clients)</span></div></header>
      <div class="body" data-live="trchart" style="padding:12px 14px 8px">${LIVE.trchart()}</div></section>
    <div class="grid cols-3">${card('Top clients', liveBox('trclients'), { sub: 'by data' })}${card('Protocols', liveBox('trmix'))}${card('Top destinations', liveBox('trremotes'), { sub: 'by data' })}</div>
    ${card('Connections', liveBox('trflows'), { tight: true, tools: `<input type="text" class="mono" id="tr-filter" style="width:260px" placeholder="filter: address, name, service, port" value="${esc(S.trFilter)}" spellcheck="false">${S.trFilter ? '<button class="btn sm ghost" data-act="tr-filter" data-v="">Clear</button>' : ''}` })}
    ${card('Packets', liveBox('trpkts'), { tight: true, sub: 'most recent first · click a packet to inspect it', tools: `<input type="text" class="mono" id="tr-pf" style="width:240px" placeholder="filter: http, dns, tls, json, 10.0.0.5, 443" value="${esc(S.trPF)}" spellcheck="false"><button class="btn sm" data-act="tr-pause">${S.trPause ? ic('play') + 'Resume' : ic('pause') + 'Pause'}</button>` })}`;
};

Object.assign(ACT, {
  'tr-filter'(ds) { S.trFilter = ds.v || ''; renderPage(); },
  'tr-pause'() { S.trPause = !S.trPause; renderPage(); },
  async 'tr-rec'(ds) {
    const r = await api('POST', `/api/networks/${S.netId}/capture${trQ()}`, { on: ds.on === '1' });
    toast(ds.on === '1' ? 'Recording to ' + r.path : 'Recording saved: ' + r.path, 'ok');
  },
  'tr-reveal': () => api('POST', `/api/networks/${S.netId}/capture/reveal${trQ()}`),
});
document.addEventListener('change', (e) => { if (e.target.id === 'tr-src') { S.trSrc = e.target.value; S.tr = null; S.trPkts = []; S.trWhy = ''; renderPage(); } });
let pfTimer = 0;
document.addEventListener('input', (e) => { if (e.target.id === 'tr-pf') { clearTimeout(pfTimer); pfTimer = setTimeout(async () => { S.trPF = e.target.value.trim(); const p = S.trPause; S.trPause = false; try { const r = await api('GET', `/api/networks/${S.netId}/traffic${trPollQ()}`); if (r.running) { S.tr = r.traffic; S.trPkts = r.traffic.packets; renderLiveOne('trpkts'); } } finally { S.trPause = p; } }, 250); } });
document.addEventListener('input', (e) => { if (e.target.id === 'tr-filter') { S.trFilter = e.target.value; renderLiveOne('trflows'); } });
let hoverRaf = 0;
document.addEventListener('pointermove', (e) => {
  const c = e.target.closest && e.target.closest('[data-chart]');
  const hx = c ? e.clientX - c.getBoundingClientRect().left : null;
  if (hx === S.trHoverX) return;
  S.trHoverX = hx;
  if (!hoverRaf) hoverRaf = requestAnimationFrame(() => { hoverRaf = 0; renderLiveOne('trchart'); });
});
window.addEventListener('resize', () => { if (S.page === 'traffic') renderLiveOne('trchart'); });

poll();
pollTraffic();
