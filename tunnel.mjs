











import crypto from 'node:crypto';
import { WsConn, WS_CLOSE, encodeClose } from './ws.mjs';


export const TUNNEL_CLOSE_REASONS = {
  1000: 'normal',
  1001: 'going-away',
  1002: 'protocol-error',
  1008: 'policy',
  1009: 'frame-too-large',
  1011: 'internal-error',
  1012: 'service-restart',
  4001: 'agent-unavailable',   
  4002: 'tunnel-limit',
  4003: 'revoked',
  4004: 'updating',
  4005: 'idle-timeout',
  4006: 'rate-limited',
  4007: 'bandwidth-limit',
  4008: 'ttl-expired',
  4009: 'agent-replaced',
  4010: 'frame-too-large',
};

export const TUNNEL_DEFAULTS = {
  enabled: true,              
  maxTunnels: 32,             
  maxPeersPerTunnel: 1,       
  maxFrameBytes: 256 * 1024,  
  tunnelBytesPerMin: 200 * 1024 * 1024,   
  instanceBytesPerMin: 1024 * 1024 * 1024, 
  idleMs: 120_000,            
  ttlSecMax: 24 * 3600,       
  ttlSecDefault: 24 * 3600,
  agentGraceMs: 60_000,       
  heartbeatMs: 30_000,        
  peerIpPerMin: 10,           
  peerFailBan: 20,            
  peerBanMs: 10 * 60_000,     
  
  migrationExcludeCreds: [],
  


  migrationStartDayUtc: '',
  





  migrationMinFramesPerDay: 1,
};


const SIG_DAY_KEEP = 40;
const SIG_CRED_MAX = 512;
const SIG_FLUSH_MS = 5_000;
const dayKey = (ms) => new Date(ms).toISOString().slice(0, 10);

const MINUTE = 60_000;


function bumpMinute(bucket, now) {
  const k = Math.floor(now / MINUTE);
  if (bucket.minute !== k) { bucket.minute = k; bucket.count = 0; bucket.bytes = 0; }
  bucket.count += 1;
  return bucket;
}

export function normTunnelCfg(raw) {
  const d = TUNNEL_DEFAULTS;
  const t = raw && typeof raw === 'object' ? raw : {};
  const num = (v, lo, hi, def) => {
    const n = Number(v);
    return Number.isFinite(n) && n >= lo && n <= hi ? Math.floor(n) : def;
  };
  return {
    
    enabled: t.enabled === undefined ? d.enabled === true : t.enabled === true,
    maxTunnels: num(t.maxTunnels, 1, 4096, d.maxTunnels),
    maxPeersPerTunnel: num(t.maxPeersPerTunnel, 1, 64, d.maxPeersPerTunnel),
    maxFrameBytes: num(t.maxFrameBytes, 1024, 8 * 1024 * 1024, d.maxFrameBytes),
    tunnelBytesPerMin: num(t.tunnelBytesPerMin, 64 * 1024, Number.MAX_SAFE_INTEGER, d.tunnelBytesPerMin),
    instanceBytesPerMin: num(t.instanceBytesPerMin, 1024 * 1024, Number.MAX_SAFE_INTEGER, d.instanceBytesPerMin),
    idleMs: num(t.idleMs, 15_000, 24 * 3600_000, d.idleMs),
    ttlSecMax: num(t.ttlSecMax, 60, 30 * 24 * 3600, d.ttlSecMax),
    ttlSecDefault: num(t.ttlSecDefault, 60, 30 * 24 * 3600, d.ttlSecDefault),
    agentGraceMs: num(t.agentGraceMs, 5_000, 600_000, d.agentGraceMs),
    heartbeatMs: num(t.heartbeatMs, 5_000, 300_000, d.heartbeatMs),
    peerIpPerMin: num(t.peerIpPerMin, 1, 10_000, d.peerIpPerMin),
    peerFailBan: num(t.peerFailBan, 3, 100_000, d.peerFailBan),
    peerBanMs: num(t.peerBanMs, 10_000, 24 * 3600_000, d.peerBanMs),
    migrationExcludeCreds: [...new Set((Array.isArray(t.migrationExcludeCreds) ? t.migrationExcludeCreds : [])
      .map((x) => String(x || '').trim()).filter((x) => /^[A-Za-z0-9_.:-]{1,128}$/.test(x)))].slice(0, 128),
    migrationStartDayUtc: /^\d{4}-\d{2}-\d{2}$/.test(String(t.migrationStartDayUtc || '').trim())
      && !Number.isNaN(Date.parse(String(t.migrationStartDayUtc).trim() + 'T00:00:00Z'))
      ? String(t.migrationStartDayUtc).trim() : '',
    migrationMinFramesPerDay: num(t.migrationMinFramesPerDay, 0, 1_000_000_000, d.migrationMinFramesPerDay),
  };
}

export class TunnelHub {
  








  constructor(o = {}) {
    this.cfg = o.cfg || (() => ({ ...TUNNEL_DEFAULTS }));
    this.log = o.log || (() => {});
    this.now = o.now || (() => Date.now());
    this.newTunnelId = o.newTunnelId || (() => makeTunnelId());
    this.frozen = o.frozen || (() => false);
    
    this.tunnels = new Map();
    
    this.peerIps = new Map();
    this.instanceBytes = { minute: 0, count: 0, bytes: 0 };
    this.stats = { opened: 0, closed: 0, peerAccepted: 0, peerRejected: 0, framesRelayed: 0, bytesRelayed: 0, droppedNoAgent: 0, droppedNoPeer: 0, rejectedLimit: 0 };
    
    
    this.sigAlgByCred = new Map();
    


    this.sigDays = new Map();
    this.sigLoad = o.load || null;
    this.sigSave = o.save || null;
    this.sigDirty = false;
    this.sigFlushTimer = null;
    this.restoreSigAlg();
    this.gcTimer = setInterval(() => this.gc(), 30_000);
    this.gcTimer.unref();
  }

  restoreSigAlg() {
    if (!this.sigLoad) return;
    let st = null;
    try { st = this.sigLoad(); } catch { return; }
    if (!st || typeof st !== 'object') return;
    for (const [credId, m] of Object.entries(st.totals || {})) {
      if (this.sigAlgByCred.size >= SIG_CRED_MAX) break;
      this.sigAlgByCred.set(String(credId), {
        'ed25519': Number(m['ed25519']) || 0, 'ml-dsa-65': Number(m['ml-dsa-65']) || 0,
      });
    }
    for (const [credId, days] of Object.entries(st.days || {})) {
      if (this.sigDays.size >= SIG_CRED_MAX) break;
      const dm = new Map();
      for (const [d, v] of Object.entries(days || {})) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) continue;
        dm.set(d, { ed: Number(v.ed) || 0, pq: Number(v.pq) || 0, framesPq: Number(v.framesPq) || 0, framesEd: Number(v.framesEd) || 0,
          framesPqIn: Number(v.framesPqIn) || 0, framesPqOut: Number(v.framesPqOut) || 0 });
      }
      this.sigDays.set(String(credId), dm);
    }
    this.pruneSigDays();
  }

  pruneSigDays() {
    const cutoff = dayKey(this.now() - SIG_DAY_KEEP * 86_400_000);
    while (this.sigDays.size > SIG_CRED_MAX) this.sigDays.delete(this.sigDays.keys().next().value);
    for (const [credId, dm] of this.sigDays) {
      for (const d of dm.keys()) if (d < cutoff) dm.delete(d);
      if (!dm.size) this.sigDays.delete(credId);
    }
  }

  flushSigAlg() {
    if (!this.sigSave || !this.sigDirty) return;
    this.sigDirty = false;
    const days = {};
    for (const [credId, dm] of this.sigDays) days[credId] = Object.fromEntries(dm);
    try {
      this.sigSave({ v: 1, totals: Object.fromEntries(this.sigAlgByCred), days });
    } catch { this.sigDirty = true;  }
  }

  scheduleSigFlush() {
    this.sigDirty = true;
    if (!this.sigSave || this.sigFlushTimer) return;
    this.sigFlushTimer = setTimeout(() => { this.sigFlushTimer = null; this.flushSigAlg(); }, SIG_FLUSH_MS);
    this.sigFlushTimer.unref();
  }

  

  migrationView() {
    const c = this.cfg();
    const excluded = new Set((c.migrationExcludeCreds || []).map(String));
    const startDay = String(c.migrationStartDayUtc || '');
    const minFrames = Number(c.migrationMinFramesPerDay) || 0;
    const today = dayKey(this.now());
    const out = [];
    for (const [credId, totals] of this.sigAlgByCred) {
      const dm = this.sigDays.get(credId) || new Map();
      let streak = 0;
      for (let i = 1; i <= SIG_DAY_KEEP; i++) {
        const d = dayKey(this.now() - i * 86_400_000);
        if (startDay && d < startDay) break;
        const v = dm.get(d);
        if (!v || v.pq <= 0 || v.ed !== 0) break;
        if (minFrames > 0 && (v.framesPq || 0) < minFrames) break;
        
        if (minFrames > 0 && !((v.framesPqIn || 0) > 0 && (v.framesPqOut || 0) > 0)) break;
        streak++;
      }
      const t = dm.get(today) || {};
      out.push({
        credId, excluded: excluded.has(credId), streakDays: streak,
        today: { ed: t.ed || 0, pq: t.pq || 0, framesPq: t.framesPq || 0, framesEd: t.framesEd || 0,
          framesPqIn: t.framesPqIn || 0, framesPqOut: t.framesPqOut || 0 },
        totals: { ...totals },
        countsTowardMigration: !excluded.has(credId),
      });
    }
    const counted = out.filter((x) => x.countsTowardMigration);
    return {
      dayKeyUtc: today,
      
      metricName: 'tunnel-pq-consecutive-days',
      metricNameZh: '隧道 PQ 连续天数',
      notThisMetric: '消息通道迁移完成度 / 第三方采用度 / 全链路后量子——这些需要另立判据，本指标不支撑',
      rule: '每凭据独立计时；一天计入需 pq>0 且 ed25519===0 且 framesPq>=migrationMinFramesPerDay 且 framesPqIn>0 且 framesPqOut>0（双向）；只数已完成的整天；排除名单内的凭据不计入；早于 migrationStartDayUtc 的日子不计入',
      
      
      framesSemantics: 'framesPq/framesEd = 按隧道最近一次成功验签算法归类的转发帧数；中继不解析帧载荷，故非消息级 PQ 证明',
      
      streakSemantics: 'streakDays 只表示该凭据连续多少个已完成 UTC 日满足计入条件；不表示第三方采用度，也不等于迁移完成',
      targetDays: 14,
      excludeCreds: [...excluded],
      startDayUtc: startDay,
      minFramesPerDay: minFrames,
      byCred: out,
      eligibleCreds: counted.length,
      reachedCreds: counted.filter((x) => x.streakDays >= 14).length,
      
      
      minStreakDays: counted.length ? Math.min(...counted.map((x) => x.streakDays)) : null,
      startable: counted.length > 0,
    };
  }

  stop() {
    if (this.gcTimer) { clearInterval(this.gcTimer); this.gcTimer = null; }
    if (this.sigFlushTimer) { clearTimeout(this.sigFlushTimer); this.sigFlushTimer = null; }
    this.flushSigAlg();
    this.closeAll(WS_CLOSE.SERVICE_RESTART, 'service-restart');
  }

  
  closeAll(code, reason) {
    for (const t of [...this.tunnels.values()]) this._destroy(t, code, reason);
    this.tunnels.clear();
  }

  enabled() { return this.cfg().enabled === true; }

  

  



  open({ agentPub, ttlSec, credId, agentPubPq, sigAlg }) {
    if (!this.enabled()) return { ok: false, error: 'tunnel-disabled' };
    if (this.frozen()) return { ok: false, error: 'not-accepting' };
    if (!agentPub || !/^[\w+/=-]{20,200}$/.test(String(agentPub))) return { ok: false, error: 'bad-agent-pub' };
    const max = this.cfg().ttlSecMax;
    
    const askedRaw = Number(ttlSec);
    const asked = Number.isFinite(askedRaw) && askedRaw !== 0 ? askedRaw : null;
    const ttl = Math.min(Math.max(asked === null ? this.cfg().ttlSecDefault : asked, 60), max);
    if (this.tunnels.size >= this.cfg().maxTunnels) {
      this.stats.rejectedLimit++;
      return { ok: false, error: 'tunnel-limit' };
    }
    const tid = this.newTunnelId();
    const at = this.now();
    this.tunnels.set(tid, {
      tid, agentPub: String(agentPub), credId: credId || '',
      
      sigAlg: sigAlg === 'ml-dsa-65' ? 'ml-dsa-65' : 'ed25519',
      
      agentPubPq: agentPubPq ? String(agentPubPq) : '',
      createdAt: at, expiresAt: at + ttl * 1000,
      agent: null, peers: new Set(), graceUntil: 0,
      bytes: { minute: 0, count: 0, bytes: 0 },
      framesIn: 0, framesOut: 0, bytesIn: 0, bytesOut: 0,
      revoked: false,
    });
    this.stats.opened++;
    this.log('INFO', `[tunnel] 已开通隧道 ${tid.slice(0, 12)}… ttl=${ttl}s${asked !== null && ttl !== asked ? '（申请 ' + asked + 's 被夹紧）' : ''}`);
    return { ok: true, tid, expiresAt: at + ttl * 1000, ttlSec: ttl, clamped: asked !== null && ttl !== asked, ttlSecMax: max };
  }

  
  renew({ tid, ttlSec, agentPub, agentPubPq, sigAlg }) {
    const t = this.tunnels.get(String(tid || ''));
    if (!t) return { ok: false, error: 'unknown-tunnel' };
    if (t.revoked) return { ok: false, error: 'revoked' };
    
    if (agentPub && String(agentPub) !== t.agentPub) return { ok: false, error: 'agent-pub-mismatch' };
    
    if (agentPubPq && t.agentPubPq && String(agentPubPq) !== t.agentPubPq) return { ok: false, error: 'agent-pq-pub-mismatch' };
    const cfg = this.cfg();
    const askedRaw = Number(ttlSec);
    const asked = Number.isFinite(askedRaw) && askedRaw !== 0 ? askedRaw : null;
    const ttl = Math.min(Math.max(asked === null ? cfg.ttlSecDefault : asked, 60), cfg.ttlSecMax);
    t.expiresAt = this.now() + ttl * 1000;
    
    if (sigAlg === 'ml-dsa-65' || sigAlg === 'ed25519') t.sigAlg = sigAlg;
    return { ok: true, expiresAt: t.expiresAt, ttlSec: ttl, clamped: asked !== null && ttl !== asked, ttlSecMax: cfg.ttlSecMax };
  }

  revoke(tid) {
    const t = this.tunnels.get(String(tid || ''));
    if (!t) return { ok: false, error: 'unknown-tunnel' };
    t.revoked = true;
    this._destroy(t, WS_CLOSE.REVOKED, 'revoked');
    this.tunnels.delete(t.tid);
    this.log('INFO', `[tunnel] 已撤销隧道 ${String(tid).slice(0, 12)}…`);
    return { ok: true };
  }

  



  revokeByDisplay(display) {
    const raw = String(display || '').replace(/…\s*$/, '').trim().toLowerCase();
    if (!/^[0-9a-f]{12,32}$/.test(raw)) return { ok: false, error: 'bad-tid' };
    if (this.tunnels.has(raw)) return this.revoke(raw);
    const hits = [...this.tunnels.keys()].filter((k) => k.startsWith(raw));
    if (hits.length === 1) return this.revoke(hits[0]);
    return { ok: false, error: hits.length > 1 ? 'ambiguous-tid' : 'unknown-tunnel' };
  }

  



  attachAgent({ tid, socket, agentPub, req }) {
    const t = this.tunnels.get(String(tid || ''));
    if (!this.enabled() || !t || t.revoked) return this._reject(socket, WS_CLOSE.AGENT_UNAVAILABLE, 'agent-unavailable');
    if (String(agentPub || '') !== t.agentPub) return this._reject(socket, WS_CLOSE.POLICY, 'agent-pub-mismatch');
    const cfg = this.cfg();
    const conn = new WsConn(socket, { maxMessageBytes: cfg.maxFrameBytes, idleMs: cfg.idleMs, label: 'agent:' + t.tid.slice(0, 8) });
    if (t.agent && !t.agent.closed) t.agent.close(WS_CLOSE.AGENT_REPLACED, 'agent-replaced');
    t.agent = conn;
    t.graceUntil = 0;

    const onBytes = (dir, n) => this._account(t, dir, n);
    conn.onBytes = onBytes;
    conn.onMessage = (data) => {
      
      if (!t.peers.size) { this.stats.droppedNoPeer++; return; } 
      for (const p of [...t.peers]) {
        if (p.closed) continue;
        if (!this._bandwidthOk(t, data.length)) { this._destroy(t, WS_CLOSE.BANDWIDTH_LIMIT, 'bandwidth-limit'); return; }
        p.sendBinary(data);
        t.framesOut++;
        this.noteFrame(t, 'out');
      }
      this.stats.framesRelayed++;
      this.stats.bytesRelayed += data.length;
    };
    conn.onClose = () => {
      if (t.agent === conn) {
        t.agent = null;
        t.graceUntil = this.now() + cfg.agentGraceMs; 
        this.log('INFO', `[tunnel] agent 断开 ${t.tid.slice(0, 12)}…，宽限 ${Math.round(cfg.agentGraceMs / 1000)}s`);
      }
    };
    this._heartbeat(conn);
    this.log('INFO', `[tunnel] agent 已接入 ${t.tid.slice(0, 12)}… from=${conn.remoteAddress}`);
    return { ok: true, conn };
  }

  



  

  peerAdmit(ip) {
    const cfg = this.cfg();
    if (!this.enabled()) return false;
    if (this._peerBanned(ip, cfg)) return false;
    
    return this._peerRateOk(ip, cfg, false);
  }
  attachPeer({ tid, socket, ip }) {
    const cfg = this.cfg();
    const fail = () => this._rejectPeer(socket, ip, cfg);
    if (!this.enabled()) return fail();
    if (this._peerBanned(ip, cfg)) { this.stats.peerRejected++; return this._reject(socket, WS_CLOSE.RATE_LIMITED, 'rate-limited'); }
    if (!this._peerRateOk(ip, cfg)) { this.stats.peerRejected++; return this._reject(socket, WS_CLOSE.RATE_LIMITED, 'rate-limited'); }
    const t = this.tunnels.get(String(tid || ''));
    
    
    if (!t || t.revoked) return fail();
    if (!t.agent || t.agent.closed) return fail();
    if (t.peers.size >= cfg.maxPeersPerTunnel) return fail();

    const conn = new WsConn(socket, { maxMessageBytes: cfg.maxFrameBytes, idleMs: cfg.idleMs, label: 'peer:' + t.tid.slice(0, 8) });
    t.peers.add(conn);
    conn.onBytes = (dir, n) => this._account(t, dir, n);
    conn.onMessage = (data) => {
      const a = t.agent;
      if (!a || a.closed) { this.stats.droppedNoAgent++; return; } 
      if (!this._bandwidthOk(t, data.length)) { this._destroy(t, WS_CLOSE.BANDWIDTH_LIMIT, 'bandwidth-limit'); return; }
      a.sendBinary(data);
      t.framesIn++;
      this.noteFrame(t, 'in');
      this.stats.framesRelayed++;
      this.stats.bytesRelayed += data.length;
    };
    conn.onClose = () => { t.peers.delete(conn); };
    this._peerOk(ip);
    this.stats.peerAccepted++;
    this.log('INFO', `[tunnel] peer 已接入 ${t.tid.slice(0, 12)}… from=${conn.remoteAddress}`);
    return { ok: true, conn };
  }

  _heartbeat(conn) {
    const h = setInterval(() => {
      if (conn.closed) { clearInterval(h); return; }
      conn.ping();
    }, Math.max(5000, this.cfg().heartbeatMs));
    h.unref();
    const orig = conn.onClose;
    conn.onClose = (c, r) => { clearInterval(h); if (orig) orig(c, r); };
  }

  

  _account(t, dir, n) {
    const at = this.now();
    bumpMinute(t.bytes, at); t.bytes.bytes += n;
    bumpMinute(this.instanceBytes, at); this.instanceBytes.bytes += n;
    if (dir === 'in') t.bytesIn += n; else t.bytesOut += n;
  }

  


  noteFrame(t, dir) {
    if (!t || !t.credId) return;
    const k = String(t.credId);
    if (!this.sigAlgByCred.has(k)) return; 
    let dm = this.sigDays.get(k);
    if (!dm) { dm = new Map(); this.sigDays.set(k, dm); }
    const d = dayKey(this.now());
    let b = dm.get(d);
    if (!b) { b = { ed: 0, pq: 0, framesPq: 0, framesEd: 0, framesPqIn: 0, framesPqOut: 0 }; dm.set(d, b); this.pruneSigDays(); }
    if (b.framesPqIn === undefined) { b.framesPqIn = 0; b.framesPqOut = 0; }
    if (t.sigAlg === 'ml-dsa-65') {
      b.framesPq++;
      
      if (dir === 'in') b.framesPqIn++; else b.framesPqOut++;
    } else b.framesEd++;
    this.scheduleSigFlush();
  }

  
  _bandwidthOk(t, frameLen) {
    const cfg = this.cfg();
    const at = this.now();
    bumpMinute(t.bytes, at);
    bumpMinute(this.instanceBytes, at);
    if (t.bytes.bytes + frameLen > cfg.tunnelBytesPerMin) return false;
    if (this.instanceBytes.bytes + frameLen > cfg.instanceBytesPerMin) return false;
    return true;
  }

  _peerBanned(ip, cfg) {
    const e = this.peerIps.get(ip);
    return !!(e && e.bannedUntil && e.bannedUntil > this.now());
  }

  _peerRateOk(ip, cfg, consume = true) {
    const at = this.now();
    let e = this.peerIps.get(ip);
    if (!e) { e = { minute: 0, count: 0, fails: 0, bannedUntil: 0 }; this.peerIps.set(ip, e); }
    bumpMinute(e, at);
    if (e.count >= cfg.peerIpPerMin) return false;
    if (consume) e.count += 1;
    if (this.peerIps.size > 20_000) {
      
      for (const k of this.peerIps.keys()) {
        const v = this.peerIps.get(k);
        if (v && !(v.bannedUntil > at)) { this.peerIps.delete(k); break; }
      }
    }
    return true;
  }

  _peerOk(ip) {
    const e = this.peerIps.get(ip);
    if (e) e.fails = 0;
  }

  
  _rejectPeer(socket, ip, cfg) {
    this.stats.peerRejected++;
    const e = this.peerIps.get(ip);
    if (e) {
      e.fails += 1;
      if (e.fails >= cfg.peerFailBan) { e.bannedUntil = this.now() + cfg.peerBanMs; e.fails = 0; }
    }
    this._reject(socket, WS_CLOSE.AGENT_UNAVAILABLE, 'agent-unavailable');
    return this._rejectResult(WS_CLOSE.AGENT_UNAVAILABLE, 'agent-unavailable');
  }

  
  _rejectResult(code, reason) {
    return { ok: false, code, reason };
  }

  






  _reject(socket, code, reason) {
    try {
      if (socket.__wsHandshaked && !socket.destroyed) {
        socket.write(encodeClose(code, reason));
        socket.end();
        const t = setTimeout(() => { try { socket.destroy(); } catch {  } }, 1000);
        if (t.unref) t.unref();
      } else {
        socket.destroy();
      }
    } catch {  }
    return { ok: false, code, reason };
  }

  _destroy(t, code, reason) {
    if (t.agent && !t.agent.closed) t.agent.close(code, reason);
    for (const p of [...t.peers]) { if (!p.closed) p.close(code, reason); }
    t.peers.clear();
    t.agent = null;
    this.stats.closed++;
  }

  
  gc() {
    const at = this.now();
    for (const t of [...this.tunnels.values()]) {
      if (t.expiresAt && at > t.expiresAt) { this._destroy(t, WS_CLOSE.TTL_EXPIRED, 'ttl-expired'); this.tunnels.delete(t.tid); continue; }
      if (t.revoked) { this.tunnels.delete(t.tid); continue; }
      if (!t.agent && t.graceUntil && at > t.graceUntil && !t.peers.size) {
        this._destroy(t, WS_CLOSE.AGENT_UNAVAILABLE, 'agent-unavailable');
        this.tunnels.delete(t.tid);
      }
    }
    
    for (const [ip, e] of [...this.peerIps]) {
      if (!(e.bannedUntil > at) && e.fails === 0 && e.count === 0) this.peerIps.delete(ip);
    }
  }

  

  
  
  noteSigAlg(credId, alg) {
    const k = String(credId || 'unknown');
    let m = this.sigAlgByCred.get(k);
    if (!m) {
      if (this.sigAlgByCred.size >= SIG_CRED_MAX) return;
      m = { 'ed25519': 0, 'ml-dsa-65': 0 }; this.sigAlgByCred.set(k, m);
    }
    if (m[alg] === undefined) return;
    m[alg]++;
    let dm = this.sigDays.get(k);
    if (!dm) { dm = new Map(); this.sigDays.set(k, dm); }
    const d = dayKey(this.now());
    let b = dm.get(d);
    if (!b) { b = { ed: 0, pq: 0, framesPq: 0, framesEd: 0, framesPqIn: 0, framesPqOut: 0 }; dm.set(d, b); this.pruneSigDays(); }
    if (alg === 'ml-dsa-65') b.pq++; else b.ed++;
    this.scheduleSigFlush();
  }

  view() {
    const at = this.now();
    return {
      enabled: this.enabled(),
      count: this.tunnels.size,
      limits: (() => { const c = this.cfg(); return { maxTunnels: c.maxTunnels, maxPeersPerTunnel: c.maxPeersPerTunnel, maxFrameBytes: c.maxFrameBytes, tunnelBytesPerMin: c.tunnelBytesPerMin, instanceBytesPerMin: c.instanceBytesPerMin, idleMs: c.idleMs, ttlSecMax: c.ttlSecMax, agentGraceMs: c.agentGraceMs, peerIpPerMin: c.peerIpPerMin, peerFailBan: c.peerFailBan, peerBanMs: c.peerBanMs }; })(),
      tunnels: [...this.tunnels.values()].map((t) => ({
        tid: t.tid.slice(0, 12) + '…',
        agentOnline: !!(t.agent && !t.agent.closed),
        peers: t.peers.size,
        createdAt: t.createdAt,
        expiresAt: t.expiresAt,
        ageMs: at - t.createdAt,
        bytesIn: t.bytesIn, bytesOut: t.bytesOut,
        framesIn: t.framesIn, framesOut: t.framesOut,
        bytesThisMinute: t.bytes.bytes,
        inGrace: !t.agent && t.graceUntil > at,
        revoked: !!t.revoked,
      })),
      sigAlgByCred: [...this.sigAlgByCred.entries()].map(([credId, m]) => ({ credId, ...m })),
      sigAlgTotals: [...this.sigAlgByCred.values()].reduce((a, m) => ({ 'ed25519': a['ed25519'] + m['ed25519'], 'ml-dsa-65': a['ml-dsa-65'] + m['ml-dsa-65'] }), { 'ed25519': 0, 'ml-dsa-65': 0 }),
      migration: this.migrationView(),
      stats: { ...this.stats },
      instanceBytesThisMinute: this.instanceBytes.bytes,
      peerIpsTracked: this.peerIps.size,
    };
  }

  
  publicView() {
    const c = this.cfg();
    return { enabled: this.enabled(), maxTunnels: c.maxTunnels, maxFrameBytes: c.maxFrameBytes, activeTunnels: this.tunnels.size };
  }
}


export function makeTunnelId() {
  return crypto.randomBytes(16).toString('hex');
}

export { WS_CLOSE };
