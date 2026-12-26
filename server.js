#!/usr/bin/env node
'use strict';

// PES RELIC online counter. Counts anonymous heartbeats from the game.
// Stores only a random id per install, the app version, and counts. No IP addresses, no names.
// Zero dependencies. Run with: node server.js (set PORT and ADMIN_KEY as environment variables).

const http = require('http');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const ONLINE_WINDOW_MS = 3 * 60 * 1000;
const MIN_PING_GAP_MS = 20 * 1000;
const MAX_TRACKED_IDS = 100000;
const MAX_VERSIONS_PER_DAY = 50;
const DAYS_KEPT = 3;
const HOURS_KEPT = 48;
const SAMPLE_MS = 30 * 1000;
const MAX_FAILED_KEY_PER_MIN = 30;
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

const TZ = (() => {
  const name = process.env.STATS_TZ || 'Africa/Cairo';
  try {
    new Intl.DateTimeFormat('en-CA', { timeZone: name });
    return name;
  } catch (e) {
    return 'UTC';
  }
})();

const dayFmt = new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit' });
const clockFmt = new Intl.DateTimeFormat('en-GB', { timeZone: TZ, hour: '2-digit', minute: '2-digit', hour12: false });
const stampFmt = new Intl.DateTimeFormat('ar-EG', {
  timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false,
});

// id -> time of last accepted ping (only ids seen in the last few minutes are kept)
const seen = new Map();
// day key (YYYY-MM-DD in TZ) -> { ids: Set, versions: Map(version -> Set), peak: number }
const days = new Map();
// hour index (UTC hours since epoch) -> Set of ids
const hours = new Map();
let peakEver = 0;
let failedKeyTimes = [];

function dayKey(ts) {
  return dayFmt.format(new Date(ts));
}

function dayState(key) {
  let d = days.get(key);
  if (!d) {
    d = { ids: new Set(), versions: new Map(), peak: 0 };
    days.set(key, d);
  }
  return d;
}

function onlineNow(now) {
  const cutoff = now - ONLINE_WINDOW_MS;
  let n = 0;
  for (const t of seen.values()) {
    if (t >= cutoff) n++;
  }
  return n;
}

function notePeak(now) {
  const online = onlineNow(now);
  const d = dayState(dayKey(now));
  if (online > d.peak) d.peak = online;
  if (online > peakEver) peakEver = online;
}

function handlePing(params, now) {
  const id = String(params.get('id') || '');
  if (!/^[A-Za-z0-9-]{8,64}$/.test(id)) {
    return { code: 400, body: { ok: false, error: 'bad id' } };
  }
  const last = seen.get(id);
  if (last !== undefined && now - last < MIN_PING_GAP_MS) {
    return { code: 429, body: { ok: false, error: 'too soon' } };
  }
  if (last === undefined && seen.size >= MAX_TRACKED_IDS) {
    return { code: 503, body: { ok: false, error: 'busy' } };
  }

  const rawVersion = String(params.get('v') || '');
  const version = /^[0-9A-Za-z._-]{1,16}$/.test(rawVersion) ? rawVersion : 'other';

  seen.set(id, now);
  const d = dayState(dayKey(now));
  d.ids.add(id);
  let vs = d.versions.get(version);
  if (!vs && d.versions.size < MAX_VERSIONS_PER_DAY) {
    vs = new Set();
    d.versions.set(version, vs);
  }
  if (vs) vs.add(id);

  const h = Math.floor(now / HOUR_MS);
  let hs = hours.get(h);
  if (!hs) {
    hs = new Set();
    hours.set(h, hs);
  }
  hs.add(id);

  notePeak(now);
  return { code: 200, body: { ok: true } };
}

function statsSnapshot(now) {
  const key = dayKey(now);
  const d = days.get(key);
  const curHour = Math.floor(now / HOUR_MS);
  const last24 = new Set();
  for (let h = curHour - 23; h <= curHour; h++) {
    const s = hours.get(h);
    if (s) for (const id of s) last24.add(id);
  }
  const versions = {};
  if (d) {
    for (const [v, s] of d.versions) versions[v] = s.size;
  }
  return {
    online_now: onlineNow(now),
    unique_today: d ? d.ids.size : 0,
    peak_today: d ? d.peak : 0,
    unique_last_24h: last24.size,
    peak_all_time: peakEver,
    day: key,
    timezone: TZ,
    versions_today: versions,
    updated_at: new Date(now).toISOString(),
  };
}

function hourlySeries(now) {
  const curHour = Math.floor(now / HOUR_MS);
  const out = [];
  for (let h = curHour - 23; h <= curHour; h++) {
    const s = hours.get(h);
    out.push({ label: clockFmt.format(new Date(h * HOUR_MS)), count: s ? s.size : 0 });
  }
  return out;
}

function prune(now) {
  const cutoff = now - ONLINE_WINDOW_MS;
  for (const [id, t] of seen) {
    if (t < cutoff) seen.delete(id);
  }
  const oldest = dayKey(now - DAYS_KEPT * DAY_MS);
  for (const k of days.keys()) {
    if (k < oldest) days.delete(k);
  }
  const curHour = Math.floor(now / HOUR_MS);
  for (const h of hours.keys()) {
    if (h < curHour - HOURS_KEPT) hours.delete(h);
  }
  failedKeyTimes = failedKeyTimes.filter((t) => now - t < 60 * 1000);
}

function keyMatches(given) {
  if (!ADMIN_KEY) return false;
  const a = crypto.createHash('sha256').update(String(given)).digest();
  const b = crypto.createHash('sha256').update(ADMIN_KEY).digest();
  return crypto.timingSafeEqual(a, b);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function dashboardHtml(snap, series, now) {
  const max = Math.max(1, ...series.map((s) => s.count));
  const bars = series
    .map((s) => {
      const pct = Math.round((s.count / max) * 100);
      return '<div class="bar"><span class="val">' + s.count + '</span>' +
        '<div class="fill" style="height:' + pct + '%"></div>' +
        '<span class="lbl">' + escapeHtml(s.label) + '</span></div>';
    })
    .join('');
  const versionRows = Object.keys(snap.versions_today)
    .sort()
    .map((v) => '<tr><td>' + escapeHtml(v) + '</td><td>' + snap.versions_today[v] + '</td></tr>')
    .join('') || '<tr><td colspan="2">لا يوجد بيانات بعد</td></tr>';
  return '<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<meta name="robots" content="noindex,nofollow">' +
    '<meta http-equiv="refresh" content="60">' +
    '<title>إحصائيات اللعبة</title><style>' +
    'body{font-family:Tahoma,Arial,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}' +
    'h1{font-size:22px;margin:4px 0 16px}h2{font-size:16px;margin:24px 0 8px}' +
    '.cards{display:flex;flex-wrap:wrap;gap:12px}' +
    '.card{background:#1e293b;border-radius:10px;padding:14px 18px;min-width:150px;flex:1}' +
    '.num{font-size:30px;font-weight:bold;color:#38bdf8}.lab{font-size:13px;color:#94a3b8;margin-top:4px}' +
    '.chart{direction:ltr;display:flex;align-items:flex-end;gap:4px;height:200px;background:#1e293b;border-radius:10px;padding:12px 8px 0}' +
    '.bar{flex:1;display:flex;flex-direction:column;align-items:center;height:100%;justify-content:flex-end}' +
    '.fill{width:100%;background:#22c55e;border-radius:4px 4px 0 0;min-height:1px}' +
    '.val{font-size:11px;color:#cbd5e1}.lbl{font-size:10px;color:#94a3b8;margin-top:4px;white-space:nowrap}' +
    'table{border-collapse:collapse;background:#1e293b;border-radius:10px;overflow:hidden}' +
    'td{padding:8px 14px;border-bottom:1px solid #334155}.note{font-size:12px;color:#94a3b8;margin-top:20px;line-height:1.7}' +
    '</style></head><body>' +
    '<h1>إحصائيات لعبة PES - RELIC 5.7</h1>' +
    '<div class="cards">' +
    '<div class="card"><div class="num">' + snap.online_now + '</div><div class="lab">متصلين دلوقتي (آخر 3 دقايق)</div></div>' +
    '<div class="card"><div class="num">' + snap.unique_today + '</div><div class="lab">لاعبين مختلفين النهارده</div></div>' +
    '<div class="card"><div class="num">' + snap.peak_today + '</div><div class="lab">أعلى عدد متصلين في نفس الوقت النهارده</div></div>' +
    '<div class="card"><div class="num">' + snap.unique_last_24h + '</div><div class="lab">لاعبين في آخر 24 ساعة</div></div>' +
    '<div class="card"><div class="num">' + snap.peak_all_time + '</div><div class="lab">أعلى رقم من أول ما بدأ العداد</div></div>' +
    '</div>' +
    '<h2>عدد اللاعبين في كل ساعة (آخر 24 ساعة)</h2>' +
    '<div class="chart">' + bars + '</div>' +
    '<h2>الإصدارات النهارده</h2>' +
    '<table>' + versionRows + '</table>' +
    '<div class="note">آخر تحديث: ' + escapeHtml(stampFmt.format(new Date(now))) + ' (توقيت ' + escapeHtml(TZ) + ')<br>' +
    'الصفحة بتتحدث لوحدها كل دقيقة. الأرقام بتتمسح لو السيرفر اتعمل له إعادة تشغيل.<br>' +
    'مفيش أسماء ولا عناوين IP بتتحفظ، بس رقم عشوائي لكل جهاز.</div>' +
    '</body></html>';
}

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, code, body) {
  securityHeaders(res);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sendText(res, code, text, type) {
  securityHeaders(res);
  res.writeHead(code, { 'Content-Type': type || 'text/plain; charset=utf-8' });
  res.end(text);
}

const server = http.createServer((req, res) => {
  const now = Date.now();
  req.resume();
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (e) {
    return sendText(res, 400, 'bad request');
  }
  const path = url.pathname.replace(/\/+$/, '') || '/';

  if (path === '/ping' && (req.method === 'GET' || req.method === 'POST')) {
    const r = handlePing(url.searchParams, now);
    return sendJson(res, r.code, r.body);
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendText(res, 405, 'method not allowed');
  }
  if (path === '/stats') {
    return sendJson(res, 200, statsSnapshot(now));
  }
  if (path === '/dashboard') {
    if (!ADMIN_KEY) {
      return sendText(res, 503, 'Dashboard is off: ADMIN_KEY is not set on the server.');
    }
    if (!keyMatches(url.searchParams.get('key') || '')) {
      failedKeyTimes.push(now);
      if (failedKeyTimes.length > MAX_FAILED_KEY_PER_MIN) {
        return sendText(res, 429, 'too many tries, wait a minute');
      }
      return sendText(res, 401, 'Wrong or missing key. Add ?key=YOUR_KEY to the address.');
    }
    return sendText(res, 200, dashboardHtml(statsSnapshot(now), hourlySeries(now), now), 'text/html; charset=utf-8');
  }
  if (path === '/healthz') {
    return sendText(res, 200, 'ok');
  }
  if (path === '/') {
    return sendText(res, 200, 'PES online counter is running.');
  }
  return sendText(res, 404, 'not found');
});

setInterval(() => {
  const now = Date.now();
  prune(now);
  notePeak(now);
}, SAMPLE_MS);

server.listen(PORT, () => {
  console.log('online counter listening on port ' + PORT + ', timezone ' + TZ +
    ', dashboard ' + (ADMIN_KEY ? 'on' : 'off (set ADMIN_KEY)'));
});
