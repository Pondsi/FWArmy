/**
 * tunnel —— Web 隧道帧泵（F2 + F3）。
 *
 * 职责边界（与消息中继刻意不同）：
 *  - FWArmy 只在「桌面 agent 连接」与「手机浏览器 peer 连接」之间**盲转发不透明二进制帧**；
 *  - **不解析、不解密、不排队、不缓存、不落盘、不重传**；
 *  - 端到端保密由 WArmy 侧的应用层 Noise 握手负责（FWArmy 没有密钥）；
 *  - 任一端的帧在另一端不可用时**立即丢弃**——可靠性是 WArmy 应用层的责任。
 *
 * 与消息中继**分账隔离**：隧道有自己的连接数/带宽/帧上限计数，超限只关隧道，
 * 绝不影响 /api/relay 与 /api/poll（这是主业）。
 */
import crypto from 'node:crypto';
import { WsConn, WS_CLOSE, encodeClose } from './ws.mjs';

/** 隧道关闭码 → 对外语义（R337 §5-1 要求的枚举清单，会写进交付文档与用户文档）。 */
export const TUNNEL_CLOSE_REASONS = {
  1000: 'normal',
  1001: 'going-away',
  1002: 'protocol-error',
  1008: 'policy',
  1009: 'frame-too-large',
  1011: 'internal-error',
  1012: 'service-restart',
  4001: 'agent-unavailable',   // 统一码：tid 不存在 / agent 离线 / 握手前任何失败（防存活探测）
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
  enabled: true,              // R178 主人拍板：每台 FWArmy 默认开启隧道（此前默认关闭）
  maxTunnels: 32,             // 每实例最大隧道数
  maxPeersPerTunnel: 1,       // 每终端一条隧道 ⇒ 默认 1
  maxFrameBytes: 256 * 1024,  // 单帧上限（与 WArmy 约定一致）
  tunnelBytesPerMin: 200 * 1024 * 1024,   // 每隧道每分钟字节上限
  instanceBytesPerMin: 1024 * 1024 * 1024, // 实例级隧道总带宽上限
  idleMs: 120_000,            // 空闲超时
  ttlSecMax: 24 * 3600,       // 隧道 TTL 上限
  ttlSecDefault: 24 * 3600,
  agentGraceMs: 60_000,       // agent 断线后的重连宽限期
  heartbeatMs: 30_000,        // agent 心跳
  peerIpPerMin: 10,           // peer 侧每来源 IP 每分钟连接数
  peerFailBan: 20,            // 连续失败次数 → 封禁
  peerBanMs: 10 * 60_000,     // 封禁时长
  /* 迁移判据排除的凭据 id：测试凭据故意跑经典/坏签对照，计入会让占比永远 <100%。 */
  migrationExcludeCreds: [],
  /* 判据起算日（UTC YYYY-MM-DD）。判据是"条件满足后第一个完整 UTC 日"，而条件何时
   * 全满足是跨双方事实，产品无法自行推断；不设它则任何合格整天都计入，会把"条件达成日"
   * 也算进去（实测多 1 天）。空串=不设下限，保持旧行为。 */
  migrationStartDayUtc: '',
  /* 一天计入判据还需「握手用 ML-DSA 的隧道上转发了 ≥N 帧」。
   * 为什么需要它：noteSigAlg 只接在 open/renew/agent 三处握手签名点，消息转发路径不经过它
   * ⇒ 一个挂着不发消息的客户端也能攒满 14 天，streak 只证保活不证通道在用。
   * ★中继是盲转发帧泵，无法知道帧载荷是否受 PQ 保护（那是客户端端到端层）；
   * 这里能诚实观测的只是「握手用 PQ 的隧道上有帧流量」，是代理指标不是消息级 PQ 证明。
   * 0 = 关闭该要求（旧行为）。 */
  migrationMinFramesPerDay: 1,
};

/* 迁移判据的日桶保留天数与凭据上限：14 天判据 + 余量，且不让文件无界增长。 */
const SIG_DAY_KEEP = 40;
const SIG_CRED_MAX = 512;
const SIG_FLUSH_MS = 5_000;
const dayKey = (ms) => new Date(ms).toISOString().slice(0, 10);

const MINUTE = 60_000;

/** 每分钟滑动计数（与 FWArmy 其它限速同风格：按分钟桶，跨桶清零）。 */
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
    // 缺省走默认（R178 起为 true）；显式 false 必须被尊重，不能被默认值覆盖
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
  /**
   * @param {object} o {
   *   cfg: () => 归一化后的隧道配置,
   *   log: (level, msg) => void,
   *   now: () => number,
   *   newTunnelId: () => string,          // 注入以便测试
   *   frozen: () => boolean,              // 更新冻结 / 暂停接客时为 true
   * }
   */
  constructor(o = {}) {
    this.cfg = o.cfg || (() => ({ ...TUNNEL_DEFAULTS }));
    this.log = o.log || (() => {});
    this.now = o.now || (() => Date.now());
    this.newTunnelId = o.newTunnelId || (() => makeTunnelId());
    this.frozen = o.frozen || (() => false);
    /** tid → Tunnel */
    this.tunnels = new Map();
    /** 来源 IP → { minute, count, fails, bannedUntil } */
    this.peerIps = new Map();
    this.instanceBytes = { minute: 0, count: 0, bytes: 0 };
    this.stats = { opened: 0, closed: 0, peerAccepted: 0, peerRejected: 0, framesRelayed: 0, bytesRelayed: 0, droppedNoAgent: 0, droppedNoPeer: 0, rejectedLimit: 0 };
    // pqc/1 迁移判据：按**凭据/实例**维度统计算法占比，**不按 IP**——
    // per-IP 是限速维度，混用会让单 IP 多客户端扭曲迁移判据（草案 §6）。
    this.sigAlgByCred = new Map();
    /* 判据要的是"连续 14 天"，累计计数表达不了连续性，重启还会清零
     * （公共锚点 autorestart 每 25.2h 一次 ⇒ 内存态永远攒不出 14 天）。
     * 故按 UTC 日分桶并落盘；load/save 由宿主注入，本模块不碰 fs。 */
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
    } catch { this.sigDirty = true; /* 落盘失败下次再试，不影响转发 */ }
  }

  scheduleSigFlush() {
    this.sigDirty = true;
    if (!this.sigSave || this.sigFlushTimer) return;
    this.sigFlushTimer = setTimeout(() => { this.sigFlushTimer = null; this.flushSigAlg(); }, SIG_FLUSH_MS);
    this.sigFlushTimer.unref();
  }

  /** 迁移判据视图：按凭据分列，只数**已完成的整天**（今天单列，避免半天算一天）。
   * 一天计入的条件是 pq>0 且 ed===0——零流量的日子不算"100% PQ"，否则闲置凭据白攒天数。 */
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
        // 双向：只发不收或只收不发都不是可用的消息通道，单靠总数会被"每天一条"刷过。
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
      // 指标改名：它证的是隧道保活+通道在用的连续天数，不是迁移完成。名字对齐目标比调参数更能防误读。
      metricName: 'tunnel-pq-consecutive-days',
      metricNameZh: '隧道 PQ 连续天数',
      notThisMetric: '消息通道迁移完成度 / 第三方采用度 / 全链路后量子——这些需要另立判据，本指标不支撑',
      rule: '每凭据独立计时；一天计入需 pq>0 且 ed25519===0 且 framesPq>=migrationMinFramesPerDay 且 framesPqIn>0 且 framesPqOut>0（双向）；只数已完成的整天；排除名单内的凭据不计入；早于 migrationStartDayUtc 的日子不计入',
      // ★读数语义：framesPq 是「握手用 ML-DSA 的隧道上转发的帧数」。中继盲转发不解析帧，
      // 无法判断帧载荷是否受 PQ 保护 ⇒ 这不是消息级 PQ 证明，streakDays 也不等于"迁移完成"。
      framesSemantics: 'framesPq/framesEd = 按隧道最近一次成功验签算法归类的转发帧数；中继不解析帧载荷，故非消息级 PQ 证明',
      // A1：读数语义降级必须落到机器可读视图，双方读的是 JSON 不是文档。
      streakSemantics: 'streakDays 只表示该凭据连续多少个已完成 UTC 日满足计入条件；不表示第三方采用度，也不等于迁移完成',
      targetDays: 14,
      excludeCreds: [...excluded],
      startDayUtc: startDay,
      minFramesPerDay: minFrames,
      byCred: out,
      eligibleCreds: counted.length,
      reachedCreds: counted.filter((x) => x.streakDays >= 14).length,
      // 无可计时凭据时必须是 null 而不是 0：0 会被读成"streak 一直被打断"，
      // 而真实情况是"没有任何非排除凭据有流量"——判据在空集上起算是无意义的。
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

  /** 优雅关闭全部隧道（更新冻结 / 进程退出时调用）。 */
  closeAll(code, reason) {
    for (const t of [...this.tunnels.values()]) this._destroy(t, code, reason);
    this.tunnels.clear();
  }

  enabled() { return this.cfg().enabled === true; }

  /* ─────────────── 隧道生命周期 ─────────────── */

  /**
   * 申请（或续期由 /api/tunnel/renew 处理）一条隧道。
   * @returns {{ok:true,tid:string,expiresAt:number}|{ok:false,error:string}}
   */
  open({ agentPub, ttlSec, credId, agentPubPq, sigAlg }) {
    if (!this.enabled()) return { ok: false, error: 'tunnel-disabled' };
    if (this.frozen()) return { ok: false, error: 'not-accepting' };
    if (!agentPub || !/^[\w+/=-]{20,200}$/.test(String(agentPub))) return { ok: false, error: 'bad-agent-pub' };
    const max = this.cfg().ttlSecMax;
    // asked === null 表示调用方没给有效 ttlSec（缺失/0/非数），此时用默认值，不算"被夹紧"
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
      // 该隧道最近一次成功验签所用算法：帧流量按它归类（见 noteFrame 的边界说明）。
      sigAlg: sigAlg === 'ml-dsa-65' ? 'ml-dsa-65' : 'ed25519',
      // pqc/1：PQ 公钥与经典公钥并列存储，迁移期两把都在，换算法=新增不是替换。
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

  /** 续期（单独端点，canonical = tunnel-renew|{tid}|{ttlSec}|{ts}）。 */
  renew({ tid, ttlSec, agentPub, agentPubPq, sigAlg }) {
    const t = this.tunnels.get(String(tid || ''));
    if (!t) return { ok: false, error: 'unknown-tunnel' };
    if (t.revoked) return { ok: false, error: 'revoked' };
    // tid 与 agentPub 绑定：续期方必须是同一身份（防 tid 泄露后被他人接管）
    if (agentPub && String(agentPub) !== t.agentPub) return { ok: false, error: 'agent-pub-mismatch' };
    // PQ 公钥同样绑定 tid：续期不得偷换 PQ 身份。
    if (agentPubPq && t.agentPubPq && String(agentPubPq) !== t.agentPubPq) return { ok: false, error: 'agent-pq-pub-mismatch' };
    const cfg = this.cfg();
    const askedRaw = Number(ttlSec);
    const asked = Number.isFinite(askedRaw) && askedRaw !== 0 ? askedRaw : null;
    const ttl = Math.min(Math.max(asked === null ? cfg.ttlSecDefault : asked, 60), cfg.ttlSecMax);
    t.expiresAt = this.now() + ttl * 1000;
    // 续期重新验签：算法可能变（PQ→经典或反之），帧归类必须跟着最近一次成功验签走。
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

  /**
   * 管理面撤销：列表只回显截断 tid（与凭据永不回显明文同一口径），
   * 所以这里接受「完整 tid 或唯一前缀」。前缀命中多条时拒绝而非猜测。
   */
  revokeByDisplay(display) {
    const raw = String(display || '').replace(/…\s*$/, '').trim().toLowerCase();
    if (!/^[0-9a-f]{12,32}$/.test(raw)) return { ok: false, error: 'bad-tid' };
    if (this.tunnels.has(raw)) return this.revoke(raw);
    const hits = [...this.tunnels.keys()].filter((k) => k.startsWith(raw));
    if (hits.length === 1) return this.revoke(hits[0]);
    return { ok: false, error: hits.length > 1 ? 'ambiguous-tid' : 'unknown-tunnel' };
  }

  /**
   * 桌面 agent 接入。同一 tid 只允许同一 agentPub（R337 §5-3：不允许更换）。
   * 若已有 agent 在线，旧连接以 agent-replaced 关闭（新连接胜出，支持重连竞争）。
   */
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
      // agent → 所有 peer：盲转发，不解析
      if (!t.peers.size) { this.stats.droppedNoPeer++; return; } // 无 peer 接收即丢弃（不排队）；与 peer→agent 方向的 droppedNoAgent 分开计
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
        t.graceUntil = this.now() + cfg.agentGraceMs; // 宽限期内允许重连；peer 帧直接丢弃
        this.log('INFO', `[tunnel] agent 断开 ${t.tid.slice(0, 12)}…，宽限 ${Math.round(cfg.agentGraceMs / 1000)}s`);
      }
    };
    this._heartbeat(conn);
    this.log('INFO', `[tunnel] agent 已接入 ${t.tid.slice(0, 12)}… from=${conn.remoteAddress}`);
    return { ok: true, conn };
  }

  /**
   * 浏览器 peer 接入。匿名可连（授权在应用层由配对码 + Noise 握手完成），
   * 因此这里必须做严格的枚举防护：限速 + 失败计数封禁 + **所有失败统一关闭码**。
   */
  /** 握手**之前**的准入判定：封禁与 per-IP 限速。放在写 101 之前，避免远端用任意 tid
   *  强迫本端完成一次完整 WS 握手后才被拒（握手本身也是资源）。只判不消费。 */
  peerAdmit(ip) {
    const cfg = this.cfg();
    if (!this.enabled()) return false;
    if (this._peerBanned(ip, cfg)) return false;
    // 只判不消费：配额消费与失败计数仍留在 attachPeer，避免双计，也保持既有单元断言语义。
    return this._peerRateOk(ip, cfg, false);
  }
  attachPeer({ tid, socket, ip }) {
    const cfg = this.cfg();
    const fail = () => this._rejectPeer(socket, ip, cfg);
    if (!this.enabled()) return fail();
    if (this._peerBanned(ip, cfg)) { this.stats.peerRejected++; return this._reject(socket, WS_CLOSE.RATE_LIMITED, 'rate-limited'); }
    if (!this._peerRateOk(ip, cfg)) { this.stats.peerRejected++; return this._reject(socket, WS_CLOSE.RATE_LIMITED, 'rate-limited'); }
    const t = this.tunnels.get(String(tid || ''));
    // 统一失败语义：tid 不存在 / agent 离线 / 超过 peer 上限 → 一律 agent-unavailable，
    // 使探测者无法通过关闭码区分「隧道不存在」与「agent 暂时离线」。
    if (!t || t.revoked) return fail();
    if (!t.agent || t.agent.closed) return fail();
    if (t.peers.size >= cfg.maxPeersPerTunnel) return fail();

    const conn = new WsConn(socket, { maxMessageBytes: cfg.maxFrameBytes, idleMs: cfg.idleMs, label: 'peer:' + t.tid.slice(0, 8) });
    t.peers.add(conn);
    conn.onBytes = (dir, n) => this._account(t, dir, n);
    conn.onMessage = (data) => {
      const a = t.agent;
      if (!a || a.closed) { this.stats.droppedNoAgent++; return; } // agent 不在 → 丢弃，不排队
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

  /* ─────────────── 治理与计量 ─────────────── */

  _account(t, dir, n) {
    const at = this.now();
    bumpMinute(t.bytes, at); t.bytes.bytes += n;
    bumpMinute(this.instanceBytes, at); this.instanceBytes.bytes += n;
    if (dir === 'in') t.bytesIn += n; else t.bytesOut += n;
  }

  /** 记一帧被转发，按该隧道最近一次成功验签的算法归类。
   * ★边界：中继盲转发不解析帧，**无法判断帧载荷是否受 PQ 保护**。这里统计的是
   * 「握手用 ML-DSA 的隧道上有帧流量」，是通道在用的代理指标，**不是消息级 PQ 证明**。 */
  noteFrame(t, dir) {
    if (!t || !t.credId) return;
    const k = String(t.credId);
    if (!this.sigAlgByCred.has(k)) return; // 没有验签记录的凭据不参与判据
    let dm = this.sigDays.get(k);
    if (!dm) { dm = new Map(); this.sigDays.set(k, dm); }
    const d = dayKey(this.now());
    let b = dm.get(d);
    if (!b) { b = { ed: 0, pq: 0, framesPq: 0, framesEd: 0, framesPqIn: 0, framesPqOut: 0 }; dm.set(d, b); this.pruneSigDays(); }
    if (b.framesPqIn === undefined) { b.framesPqIn = 0; b.framesPqOut = 0; }
    if (t.sigAlg === 'ml-dsa-65') {
      b.framesPq++;
      // 双向分别记：只发不收（或只收不发）不是可用的消息通道，单靠总数会被每天一条消息刷过。
      if (dir === 'in') b.framesPqIn++; else b.framesPqOut++;
    } else b.framesEd++;
    this.scheduleSigFlush();
  }

  /** 帧转发前的带宽闸门：每隧道 + 实例级都要过。 */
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
      // 有界：淘汰最早且未被封禁的条目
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

  /** peer 侧失败：计入连续失败次数，达阈值封禁；关闭码统一（不泄露隧道是否存在）。 */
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

  /** 拒绝路径的统一返回值（与 attachAgent 分支一致，便于调用方如实记录原因）。 */
  _rejectResult(code, reason) {
    return { ok: false, code, reason };
  }

  /**
   * 拒绝一条连接。
   * - **握手尚未完成**：直接销毁 TCP，不写 101（避免半升级状态）。对端表现为异常关闭。
   * - **握手已完成**：先发标准关闭帧（带码与原因）再销毁，让外壳能给出准确提示。
   * 契约见 docs/TO-WARMY-R177d.md §1.2/§1.3：配对前的一切失败都折叠成同一个码，
   * 使探测者无法区分「tid 不存在」与「agent 暂时离线」。
   */
  _reject(socket, code, reason) {
    try {
      if (socket.__wsHandshaked && !socket.destroyed) {
        socket.write(encodeClose(code, reason));
        socket.end();
        const t = setTimeout(() => { try { socket.destroy(); } catch { /* noop */ } }, 1000);
        if (t.unref) t.unref();
      } else {
        socket.destroy();
      }
    } catch { /* noop */ }
    return { ok: false, code, reason };
  }

  _destroy(t, code, reason) {
    if (t.agent && !t.agent.closed) t.agent.close(code, reason);
    for (const p of [...t.peers]) { if (!p.closed) p.close(code, reason); }
    t.peers.clear();
    t.agent = null;
    this.stats.closed++;
  }

  /** 周期清理：TTL 到期、已撤销、agent 宽限期已过且无连接的隧道。 */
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
    // 来源 IP 表清理（封禁已过期且计数为 0 的条目）
    for (const [ip, e] of [...this.peerIps]) {
      if (!(e.bannedUntil > at) && e.fails === 0 && e.count === 0) this.peerIps.delete(ip);
    }
  }

  /* ─────────────── 视图 ─────────────── */

  /** 管理面列表（不含任何帧内容；tid 只显示前 12 位，与日志口径一致）。 */
  /** 记一次成功验签所用算法。只在验签通过后调用。 */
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

  /** /api/health 用的只读摘要（R337 §5-2 请求的附加字段）。 */
  publicView() {
    const c = this.cfg();
    return { enabled: this.enabled(), maxTunnels: c.maxTunnels, maxFrameBytes: c.maxFrameBytes, activeTunnels: this.tunnels.size };
  }
}

/* tid：32 hex = 128 bit 加密随机（R337 §3.2 C2 约定）。 */
export function makeTunnelId() {
  return crypto.randomBytes(16).toString('hex');
}

export { WS_CLOSE };
