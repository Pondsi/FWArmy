/**
 * probe —— 入站可达性回拨（第三方实测）。
 *
 * 解决两个真实问题：
 *  1. **FWArmy 自身缺陷**：原来判断"我宣告的对外地址是否有效"用的是 `probeOwnAddress`，
 *     即**自己连自己**（NAT hairpin 自测）。很多家用路由器不支持 hairpinning，
 *     于是"端口映射正确、外网完全可达"也会被判为无效，进而回退到兜底地址。
 *     有了本模块，可以请一台**已互信的 peer 从公网侧实测**，把"自证"变成"他证"。
 *  2. **WArmy 侧 `inboundVerified` 恒 false**：需要一台真的在公网的第三方发起连接才能验证。
 *
 * 安全边界（六条硬性要求，缺一条都不能上线）：
 *  ① 只探固定路径 `/api/expand/identify`，**不接受 path/method/body 参数**——没有可被利用的路径注入面；
 *  ② 发起方必须提交 `expectIdentityPub`，被探方回显必须匹配才算"可达且是本实例"；
 *  ③ 只允许 TCP；端口范围白名单；**先解析 DNS 再逐地址校验**，并**直接连解析出的 IP**（防 DNS rebinding）；
 *     拒绝回环/私网/链路本地/云元数据/组播/未指定地址；
 *  ④ 每凭据 + 每来源 IP 限速，全局并发上限，硬超时（默认 5s，上限 5s）；
 *  ⑤ **如实分类**返回原因，绝不合并成布尔值、绝不猜测、绝不伪造成功；
 *  ⑥ 审计只记 host:port 与结果原因，**不记凭据明文、不记响应体内容**。
 *
 * 诚实标注：任何第三方回拨服务在本质上都是**有限的"端口/协议开放预言机"**——
 * `timeout` / `connection-refused` / `tls-handshake-failed` / `identity-mismatch` 的差异本身即泄露信息。
 * 这一点**无法用挑战机制消除**，只能靠 ④ 的凭据 + 限速 + 并发上限 + 审计来对冲。
 */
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
  minPort: 1024,          // 拒绝 1–1023：知名端口是扫描价值最高的目标
  maxPort: 65535,
  perCredPerMin: 10,
  perIpPerMin: 20,
  maxConcurrent: 8,
  failBan: 50,            // 单 IP 连续被策略拒绝这么多次 → 封禁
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

/** 归一化 IP 文本（去掉 IPv4-mapped IPv6 前缀）。 */
export function normIp(ip) {
  const s = String(ip || '').trim().replace(/^\[|\]$/g, '');
  return s.startsWith('::ffff:') ? s.slice(7) : s;
}

/**
 * 判断一个**已解析的 IP** 是否属于禁止探测的范围。
 * 返回 '' 表示允许，否则返回拒绝原因（便于如实上报）。
 */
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
    if (p[0] === 169 && p[1] === 254) return 'link-local-or-metadata'; // 含 169.254.169.254 云元数据
    if (p[0] === 0) return 'unspecified';
    if (p[0] >= 224 && p[0] <= 239) return 'multicast';
    if (p[0] >= 240) return 'reserved';
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return 'cgnat'; // 100.64.0.0/10 运营商级 NAT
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

/** 主机名本身的字面拒绝（在 DNS 解析之前先挡一道）。 */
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

/**
 * 执行一次回拨探测。**核心函数**，也被 FWArmy 自己用来做"他证"式对外地址校验。
 *
 * @param {object} o { host, port, expectIdentityPub, nonce, timeoutMs, fetchLike?, agent? }
 * @returns {Promise<object>} { ok, reachable, reason, ms, identityPub?, instanceId?, version?, tlsFingerprint?, matched?, sig? }
 */
export async function probeIdentify(o = {}) {
  const t0 = Date.now();
  const host = String(o.host || '').trim();
  const port = Number(o.port || 0);
  const expect = String(o.expectIdentityPub || '');
  const nonce = String(o.nonce || '');
  const timeoutMs = Math.min(Math.max(Number(o.timeoutMs) || PROBE_TIMEOUT_MS, 500), PROBE_TIMEOUT_MS);
  const fail = (reason, extra = {}) => ({ ok: true, reachable: false, reason, ms: Date.now() - t0, ...extra });

  const hostReason = disallowedHostReason(host);
  // 测试钩子（与本项目既有 FWARMY_* 钩子同风格）：仅用于门禁在本机端到端验证真实探测链路，
  // 生产路径不会设置它。放开的只有"本机/私网地址"这一条，端口范围、DNS 重绑定防护、
  // 挑战比对、限速与并发上限全部照常生效。
  const allowLocal = o.allowLocal === true;
  if (hostReason && !(allowLocal && /^(loopback|private|link-local-or-metadata|cgnat|local-name|unspecified|loopback-or-unspecified|unique-local)$/.test(hostReason))) {
    return fail('blocked-by-policy', { policy: hostReason });
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) return fail('bad-request', { policy: 'bad-port' });

  // 先解析，逐地址校验，然后**直接连解析出的 IP**（防 DNS rebinding：校验的地址就是连接的地址）
  let ips = net.isIP(host) ? [host] : await lookupAll(host);
  if (!ips.length) return fail('dns-failed');
  for (const ip of ips) {
    const r = disallowedIpReason(ip);
    if (r && !(allowLocal && /^(loopback|private|link-local-or-metadata|cgnat|unspecified|loopback-or-unspecified|unique-local)$/.test(r))) {
      return fail('blocked-by-policy', { policy: r });
    }
  }
  // R155 口径：IPv4 优先、逐候选回退。旧写法只取**一个**地址且 IPv6 优先，与 dht.mjs 的
  // resolveHosts 及 FWArmy 自身双栈口径相反 ⇒ 双栈主机 IPv6 断掉时探测恒报不可达。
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
        // 用原始 host 做 SNI 与 Host 头，连接的却是已校验过的 IP
        ...(secure ? { rejectUnauthorized: false, servername: net.isIP(host) ? undefined : host } : {}),
        agent: false, timeout: timeoutMs,
        headers: { host: net.isIP(host) ? `${host}:${port}` : `${host}:${port}`, 'user-agent': 'FWArmy-probe/1', accept: 'application/json', connection: 'close' },
      }, (res) => {
        const bu = [];
        let total = 0;
        res.on('data', (d) => {
          total += d.length;
          if (total > PROBE_MAX_RESPONSE_BYTES) {
            try { req.destroy(); } catch { /* noop */ }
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
          // 二期：nonce 签名校验（被探方用私钥签 "fwarmy-probe|v1|{nonce}"）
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
    req.on('timeout', () => { try { req.destroy(new Error('timeout')); } catch { /* noop */ } });
    req.on('error', (e) => {
      const m = String((e && e.code) || (e && e.message) || e);
      if (/timeout/i.test(m)) return finish(fail('timeout'));
      if (/ECONNREFUSED/i.test(m)) return finish(fail('connection-refused'));
      if (/EHOSTUNREACH|ENETUNREACH|EADDRNOTAVAIL/i.test(m)) return finish(fail('connection-refused', { detail: m }));
      // TLS 层失败：Node 会把证书/握手错误抛成 ERR_TLS_* 或 self-signed 之类
      if (/tls|ssl|certificate|handshake|alert/i.test(m)) return finish(fail('tls-handshake-failed', { detail: m.slice(0, 80) }));
      finish(fail('socket-error', { detail: m.slice(0, 80) }));
    });
    req.end();
  });

  const prefer = ['identity-mismatch', 'nonce-mismatch', 'bad-json', 'http-error', 'response-too-large', 'tls-handshake-failed', 'timeout', 'connection-refused'];
  let last = null;
  for (const ip of candidates) {
    // 先试 HTTPS，失败再试 HTTP 明文（被探方必须在两种模式下都返回 200，否则会假阴性）
    const r1 = await attempt(true, ip);
    if (r1.reachable) return r1;
    const r2 = await attempt(false, ip);
    if (r2.reachable) return { ...r2, tlsNote: r1.reason ? `https 失败：${r1.reason}` : '' };
    // 两次都失败：优先报告更有信息量的那个原因
    const pick = prefer.find((p) => r1.reason === p || r2.reason === p) || r1.reason;
    last = fail(pick, { https: r1.reason, http: r2.reason, ms: Date.now() - t0, tried: candidates.length });
  }
  return last || fail('dns-failed');
}

/**
 * 回拨服务：限速、并发上限、封禁、审计。
 * @param {object} o { cfg: () => 归一化配置, log: (level,msg)=>void, now: ()=>number }
 */
export function createProbeService(o = {}) {
  const cfg = o.cfg || (() => ({ ...PROBE_DEFAULTS }));
  const log = o.log || (() => {});
  const now = o.now || (() => Date.now());
  /** key → { minute, count } */
  const buckets = new Map();
  /** ip → { fails, bannedUntil } */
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

  /**
   * 处理一次探测请求（已通过凭据鉴权）。
   * @returns {Promise<object>} JSON 响应体
   */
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

    // 审计：只记 host:port 与结果原因（不记凭据明文、不记响应体内容）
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
