






















import net from 'node:net';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';

export const PROBE_PATH = '/api/expand/identify';
export const PROBE_TIMEOUT_MS = 5_000;
export const PROBE_MAX_RESPONSE_BYTES = 8 * 1024;
export const PROBE_NONCE_CANONICAL = 'fwarmy-probe|v1|';

export const PROBE_REASONS = [
  'timeout', 'connection-refused', 'dns-failed', 'tls-handshake-failed',
  'http-error', 'bad-json', 'identity-mismatch', 'nonce-mismatch',
  'blocked-by-policy', 'bad-request', 'response-too-large', 'socket-error',
];

export const PROBE_DEFAULTS = {
  enabled: true,
  minPort: 1024,          
  maxPort: 65535,
  perCredPerMin: 10,
  perIpPerMin: 20,
  maxConcurrent: 8,
  failBan: 50,            
  banMs: 10 * 60_000,
};

export function normProbeCfg(raw) {
  const d = PROBE_DEFAULTS;
  const t = raw && typeof raw === 'object' ? raw : {};
  const num = (v, lo, hi, def) => { const n = Number(v); return Number.isFinite(n) && n >= lo && n <= hi ? Math.floor(n) : def; };
  return {
    enabled: t.enabled !== false,
    minPort: num(t.minPort, 1, 65535, d.minPort),
    maxPort: num(t.maxPort, 1, 65535, d.maxPort),
    perCredPerMin: num(t.perCredPerMin, 1, 10_000, d.perCredPerMin),
    perIpPerMin: num(t.perIpPerMin, 1, 100_000, d.perIpPerMin),
    maxConcurrent: num(t.maxConcurrent, 1, 256, d.maxConcurrent),
    failBan: num(t.failBan, 5, 100_000, d.failBan),
    banMs: num(t.banMs, 10_000, 24 * 3600_000, d.banMs),
  };
}


export function normIp(ip) {
  const s = String(ip || '').trim().replace(/^\[|\]$/g, '');
  return s.startsWith('::ffff:') ? s.slice(7) : s;
}





export function disallowedIpReason(ip) {
  const s = normIp(ip);
  if (!s) return 'empty-address';
  const fam = net.isIP(s);
  if (!fam) return 'not-an-ip';
  if (fam === 4) {
    const p = s.split('.').map(Number);
    if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return 'not-an-ip';
    if (p[0] === 127) return 'loopback';
    if (p[0] === 10) return 'private';
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return 'private';
    if (p[0] === 192 && p[1] === 168) return 'private';
    if (p[0] === 169 && p[1] === 254) return 'link-local-or-metadata'; 
    if (p[0] === 0) return 'unspecified';
    if (p[0] >= 224 && p[0] <= 239) return 'multicast';
    if (p[0] >= 240) return 'reserved';
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return 'cgnat'; 
    return '';
  }
  const l = s.toLowerCase();
  if (l === '::' || l === '::1') return 'loopback-or-unspecified';
  if (l.startsWith('fe80')) return 'link-local';
  if (l.startsWith('fc') || l.startsWith('fd')) return 'unique-local';
  if (l.startsWith('ff')) return 'multicast';
  if (l.startsWith('::ffff:')) return disallowedIpReason(l.slice(7));
  return '';
}


export function disallowedHostReason(host) {
  const h = String(host || '').trim().toLowerCase();
  if (!h) return 'empty-host';
  if (h.length > 253) return 'host-too-long';
  if (/[\s/?#@%\\]/.test(h)) return 'bad-host-chars';
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return 'local-name';
  if (net.isIP(h)) return disallowedIpReason(h);
  return '';
}

function lookupAll(host) {
  return new Promise((resolve) => {
    dns.lookup(host, { all: true, verbatim: true }, (err, addrs) => {
      if (err || !Array.isArray(addrs) || !addrs.length) return resolve([]);
      resolve(addrs.map((a) => a.address));
    });
  });
}







export async function probeIdentify(o = {}) {
  const t0 = Date.now();
  const host = String(o.host || '').trim();
  const port = Number(o.port || 0);
  const expect = String(o.expectIdentityPub || '');
  const nonce = String(o.nonce || '');
  const timeoutMs = Math.min(Math.max(Number(o.timeoutMs) || PROBE_TIMEOUT_MS, 500), PROBE_TIMEOUT_MS);
  const fail = (reason, extra = {}) => ({ ok: true, reachable: false, reason, ms: Date.now() - t0, ...extra });

  const hostReason = disallowedHostReason(host);
  
  
  
  const allowLocal = o.allowLocal === true;
  if (hostReason && !(allowLocal && /^(loopback|private|link-local-or-metadata|cgnat|local-name|unspecified|loopback-or-unspecified|unique-local)$/.test(hostReason))) {
    return fail('blocked-by-policy', { policy: hostReason });
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) return fail('bad-request', { policy: 'bad-port' });

  
  let ips = net.isIP(host) ? [host] : await lookupAll(host);
  if (!ips.length) return fail('dns-failed');
  for (const ip of ips) {
    const r = disallowedIpReason(ip);
    if (r && !(allowLocal && /^(loopback|private|link-local-or-metadata|cgnat|unspecified|loopback-or-unspecified|unique-local)$/.test(r))) {
      return fail('blocked-by-policy', { policy: r });
    }
  }
  
  
  const candidates = [...ips.filter((x) => net.isIP(x) === 4), ...ips.filter((x) => net.isIP(x) === 6)];

  const path = nonce ? `${PROBE_PATH}?nonce=${encodeURIComponent(nonce).slice(0, 128)}` : PROBE_PATH;
  const attempt = (secure, ip) => new Promise((resolve) => {
    const mod = secure ? https : http;
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    let req;
    try {
      req = mod.request({
        host: ip, port, path, method: 'GET',
        
        ...(secure ? { rejectUnauthorized: false, servername: net.isIP(host) ? undefined : host } : {}),
        agent: false, timeout: timeoutMs,
        headers: { host: net.isIP(host) ? `${host}:${port}` : `${host}:${port}`, 'user-agent': 'FWArmy-probe/1', accept: 'application/json', connection: 'close' },
      }, (res) => {
        const bu = [];
        let total = 0;
        res.on('data', (d) => {
          total += d.length;
          if (total > PROBE_MAX_RESPONSE_BYTES) {
            try { req.destroy(); } catch {  }
            finish(fail('response-too-large'));
            return;
          }
          bu.push(d);
        });
        res.on('end', () => {
          if (res.statusCode !== 200) return finish(fail('http-error', { status: res.statusCode }));
          let j = null;
          try { j = JSON.parse(Buffer.concat(bu).toString('utf8')); } catch { return finish(fail('bad-json')); }
          if (!j || typeof j !== 'object') return finish(fail('bad-json'));
          const pub = String(j.identityPub || '');
          const matched = !!expect && pub === expect;
          if (expect && !matched) return finish(fail('identity-mismatch', { ms: Date.now() - t0 }));
          
          let nonceVerified = null;
          if (nonce) {
            const sig = String(j.sig || '');
            if (!sig || !pub) { nonceVerified = false; }
            else {
              try {
                const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pub, 'base64')]), format: 'der', type: 'spki' });
                nonceVerified = crypto.verify(null, Buffer.from(PROBE_NONCE_CANONICAL + nonce, 'utf8'), key, Buffer.from(sig, 'base64'));
              } catch { nonceVerified = false; }
            }
            if (!nonceVerified) return finish(fail('nonce-mismatch', { ms: Date.now() - t0 }));
          }
          finish({
            ok: true, reachable: true, ms: Date.now() - t0, secure: !!secure,
            identityPub: pub, matched,
            ...(nonce ? { nonceVerified: true } : {}),
            instanceId: String(j.instanceId || '').slice(0, 64),
            version: String(j.version || '').slice(0, 32),
            product: String(j.product || '').slice(0, 32),
            port: Number.isFinite(Number(j.port)) ? Number(j.port) : 0,
            tlsFingerprint: String((j.tls && j.tls.fingerprint) || '').slice(0, 64),
          });
        });
      });
    } catch (e) {
      return finish(fail('socket-error', { detail: String((e && e.message) || e).slice(0, 80) }));
    }
    req.on('timeout', () => { try { req.destroy(new Error('timeout')); } catch {  } });
    req.on('error', (e) => {
      const m = String((e && e.code) || (e && e.message) || e);
      if (/timeout/i.test(m)) return finish(fail('timeout'));
      if (/ECONNREFUSED/i.test(m)) return finish(fail('connection-refused'));
      if (/EHOSTUNREACH|ENETUNREACH|EADDRNOTAVAIL/i.test(m)) return finish(fail('connection-refused', { detail: m }));
      
      if (/tls|ssl|certificate|handshake|alert/i.test(m)) return finish(fail('tls-handshake-failed', { detail: m.slice(0, 80) }));
      finish(fail('socket-error', { detail: m.slice(0, 80) }));
    });
    req.end();
  });

  const prefer = ['identity-mismatch', 'nonce-mismatch', 'bad-json', 'http-error', 'response-too-large', 'tls-handshake-failed', 'timeout', 'connection-refused'];
  let last = null;
  for (const ip of candidates) {
    
    const r1 = await attempt(true, ip);
    if (r1.reachable) return r1;
    const r2 = await attempt(false, ip);
    if (r2.reachable) return { ...r2, tlsNote: r1.reason ? `https 失败：${r1.reason}` : '' };
    
    const pick = prefer.find((p) => r1.reason === p || r2.reason === p) || r1.reason;
    last = fail(pick, { https: r1.reason, http: r2.reason, ms: Date.now() - t0, tried: candidates.length });
  }
  return last || fail('dns-failed');
}





export function createProbeService(o = {}) {
  const cfg = o.cfg || (() => ({ ...PROBE_DEFAULTS }));
  const log = o.log || (() => {});
  const now = o.now || (() => Date.now());
  
  const buckets = new Map();
  
  const bans = new Map();
  let inFlight = 0;
  const stats = { total: 0, reachable: 0, unreachable: 0, rateLimited: 0, banned: 0, blocked: 0, concurrencyRejected: 0, byReason: {} };

  const minuteOk = (key, limit) => {
    const at = now();
    const m = Math.floor(at / 60_000);
    let e = buckets.get(key);
    if (!e || e.minute !== m) { e = { minute: m, count: 0 }; buckets.set(key, e); }
    if (e.count >= limit) return false;
    e.count += 1;
    if (buckets.size > 20_000) {
      for (const [k, v] of buckets) { if (v.minute !== m) { buckets.delete(k); if (buckets.size <= 20_000) break; } }
    }
    return true;
  };

  function isBanned(ip) { const e = bans.get(ip); return !!(e && e.bannedUntil > now()); }
  function noteBlocked(ip) {
    let e = bans.get(ip);
    if (!e) { e = { fails: 0, bannedUntil: 0 }; bans.set(ip, e); }
    e.fails += 1;
    if (e.fails >= cfg().failBan) { e.bannedUntil = now() + cfg().banMs; e.fails = 0; stats.banned += 1; }
    if (bans.size > 20_000) { for (const k of bans.keys()) { const v = bans.get(k); if (v && !(v.bannedUntil > now())) { bans.delete(k); break; } } }
  }

  



  async function handle({ body, credId, ip }) {
    const c = cfg();
    if (!c.enabled) return { ok: false, error: 'probe-disabled' };
    stats.total += 1;
    if (isBanned(ip)) { stats.banned += 1; return { ok: false, error: 'rate-limit', reason: 'ip-banned' }; }
    if (!minuteOk('cred:' + (credId || ip), c.perCredPerMin) || !minuteOk('ip:' + ip, c.perIpPerMin)) {
      stats.rateLimited += 1;
      return { ok: false, error: 'rate-limit' };
    }
    const j = body && typeof body === 'object' ? body : {};
    const host = String(j.host || '').trim().slice(0, 253);
    const port = Number(j.port || 0);
    const expect = String(j.expectIdentityPub || '').slice(0, 200);
    const nonce = String(j.nonce || '').replace(/[^A-Za-z0-9_.:-]/g, '').slice(0, 64);
    if (!host || !Number.isInteger(port)) return { ok: false, error: 'bad-request', hint: '需要 host 与 port' };
    if (!expect) return { ok: false, error: 'bad-request', hint: '必须提供 expectIdentityPub（防通用端口扫描）' };
    if (port < c.minPort || port > c.maxPort) {
      stats.blocked += 1; noteBlocked(ip);
      return { ok: false, error: 'blocked-by-policy', reason: 'port-out-of-range', allowed: `${c.minPort}-${c.maxPort}` };
    }
    if (inFlight >= c.maxConcurrent) { stats.concurrencyRejected += 1; return { ok: false, error: 'rate-limit', reason: 'concurrency-limit' }; }

    inFlight += 1;
    let r;
    try {
      r = await probeIdentify({ host, port, expectIdentityPub: expect, nonce, timeoutMs: Math.min(Number(j.timeoutMs) || PROBE_TIMEOUT_MS, PROBE_TIMEOUT_MS), allowLocal: process.env.FWARMY_PROBE_ALLOW_LOOPBACK === '1' });
    } catch (e) {
      r = { ok: true, reachable: false, reason: 'socket-error', detail: String((e && e.message) || e).slice(0, 120), ms: 0 };
    } finally { inFlight -= 1; }

    
    stats.byReason[r.reason || 'reachable'] = (stats.byReason[r.reason || 'reachable'] || 0) + 1;
    if (r.reachable) stats.reachable += 1; else { stats.unreachable += 1; if (r.reason === 'blocked-by-policy') { stats.blocked += 1; noteBlocked(ip); } }
    log('INFO', `[probe] ${host}:${port} → ${r.reachable ? 'reachable' : r.reason}（${r.ms}ms）`);
    return { ok: true, ...r, probedFrom: ip ? String(ip).slice(0, 60) : '' };
  }

  return {
    handle,
    probeIdentify,
    view: () => ({ config: cfg(), stats: { ...stats }, inFlight, bannedIps: bans.size }),
    isBanned,
  };
}
