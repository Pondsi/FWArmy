/**
 * dht —— FWArmy 内置 DHT 发现层（UDP）。
 *
 * 与 WArmy `@warmy/sync-protocol` 的 DHT 层**协议互认**（等价实现，非依赖）：
 *  - 线格式：单个 UDP 报文一段 JSON（base64url 承载二进制），k=8、alpha=3；
 *  - 节点 ID = sha256('warmy-dht/1|node-id|指纹')；记录键 = sha256hex('warmy-dht/1|record|指纹')；
 *  - 记录信封 {v,k,s,t,sg,pk,sl,sig}：内容用群密钥 AES-256-GCM 加密（AAD 绑定信封头），
 *    头部用 Ed25519 签名（transcript 为长度前缀字段拼接），可验签不解密（存储方）；
 *  - 指纹 = RFC 4648 base32(sha256(公钥))，52 字符无填充大写。
 *
 * 职责边界：DHT 只做**发现**（服务记录 / 客户端所在中继站的定位记录），
 * 消息投递仍走 FWArmy 既有凭据通道（expand 凭据 + TLS 指纹固定），本模块不承载业务消息。
 *
 * 诚实标注：与 WArmy 相同，这是可用最小子集（PING/FIND_NODE/STORE/GET、迭代查询、
 * k 桶 LRU），不做节点超时驱逐的严格收敛、不做 FIND_VALUE 缓存、不做节点 ID 工作量证明。
 */
import dgram from 'node:dgram';
import net from 'node:net';
import dns from 'node:dns';
import os from 'node:os';
import crypto from 'node:crypto';

export const DHT_PROTOCOL = 'warmy-dht/1';
export const DHT_ID_LENGTH = 32;
export const DEFAULT_K = 8;
export const DEFAULT_ALPHA = 3;
export const DEFAULT_RPC_TIMEOUT_MS = 1500;
export const RECORD_VERSION = 1;
/** 记录新鲜度上限：超过这个年龄的记录视为过期（不接受、不返回） */
export const DEFAULT_RECORD_TTL_MS = 30 * 60_000;
/** 记录时间戳容差。**必须 >= DEFAULT_RECORD_TTL_MS**（另加 5 分钟时钟偏差余量）：
 *  存储侧按 TTL 保留记录，校验侧若用更短容差，"TTL 内、容差外"的记录会被存着、
 *  被查回、再被判 malformed 拒掉。回归门禁机械断言这条不变量。 */
export const DEFAULT_TS_TOLERANCE_MS = DEFAULT_RECORD_TTL_MS + 5 * 60_000;
/** 未验证联系人（只从别人 find_node 回包里听说、我方从未直接收到过它的包）的保留期。
 *  到期即清，避免坏条目靠互相转发永生。直接观察到的联系人不受此限。 */
export const DEFAULT_UNVERIFIED_CONTACT_TTL_MS = 10 * 60_000;
/** 连续 RPC 失败多少次才把联系人剔除出路由表。单次失败（UDP 丢一个包）不应踢掉健康节点。 */
export const DEFAULT_FAIL_STREAK_LIMIT = 3;
/** 公开发现记录的固定群密钥（与 WArmy public-discovery 相同：所有人可解，记录本身仍必须签名） */
export const PUBLIC_DISCOVERY_KEY = () => sha256(Buffer.from('warmy-public-discovery/1', 'utf8'));
export const DEFAULT_DHT_PORT = 443; // R133 拍板：DHT/锚点默认端口 443（另配 62666）
/** 记录 TTL 30 分钟 ⇒ 每 10 分钟重发一次保鲜 */
export const DHT_REFRESH_MS = 10 * 60_000;
/* ── 防滥用边界（DHT 发现层自身的 DoS 防护；不参与协议语义） ── */
/** 单报文上限：记录 + 节点列表 + 信封远小于此；超限直接丢弃（防超大 JSON 解析/内存占用） */
export const MAX_DGRAM_BYTES = 16 * 1024;
/** 每来源 IP 入站限速（60 次/分钟，突发 20）：压平 find_node 反射放大的利用（UDP 放大） */
export const DHT_PEER_RATE_PER_MIN = 60;
export const DHT_PEER_BURST = 20;
export const DHT_IP_RATE_MAX = 20_000;
/** 存储上限：条目数与总字节（网络侧）；本机自发布（from=null）豁免 */
export const MAX_STORE_KEYS = 512;
export const MAX_STORE_BYTES = 4 * 1024 * 1024;
export const MAX_SEQ_SEEN = 50_000;
/** 本机定位/服务记录也必须有界：TTL 30 分钟 + LRU 条数/字节上限，防止唯一 DID 长期累积。 */
export const MAX_LOCAL_STORE_KEYS = 50_000;
export const MAX_LOCAL_STORE_BYTES = 64 * 1024 * 1024;
export const DHT_GC_INTERVAL_MS = 5 * 60_000;

/* ────────────────────────────── 编解码 ────────────────────────────── */

export function b64u(b) { return Buffer.from(b).toString('base64url'); }
export function fromB64u(s) { return Buffer.from(String(s), 'base64url'); }
export function sha256(...parts) {
  const h = crypto.createHash('sha256');
  for (const p of parts) h.update(p instanceof Buffer ? p : Buffer.from(p));
  return h.digest();
}
export function sha256Hex(...parts) { return sha256(...parts).toString('hex'); }
/** RFC 4648 base32（无填充、大写），与 WArmy 指纹推导一致 */
export function base32(buf) {
  const b = Buffer.from(buf);
  let wei = 0, value = 0, out = '';
  for (const zijie of b) {
    value = (value << 8) | zijie;
    wei += 8;
    while (wei >= 5) { out += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.charAt((value >>> (wei - 5)) & 31); wei -= 5; }
  }
  if (wei > 0) out += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.charAt((value << (5 - wei)) & 31);
  return out;
}
/** 无歧义的字段拼接（长度前缀），供签名 transcript 使用 —— 与 WArmy pinJieZiduan 一致 */
export function pinJieZiduan(fields) {
  return fields
    .map((f) => {
      const s = f === null || f === undefined ? '' : String(f);
      return `${Buffer.byteLength(s, 'utf8')}:${s}`;
    })
    .join('|');
}
/** 指纹推导：base32(sha256(公钥 raw 32B)) */
export function warmyZhiWen(publicKeyRaw) { return base32(sha256(publicKeyRaw)); }
/** 节点 ID 由指纹推出（身份即路由身份） */
export function youZhiWenQuDhtId(zhiWen) {
  return sha256(Buffer.from(`${DHT_PROTOCOL}|node-id|${zhiWen}`, 'utf8'));
}
/** 记录键：由被宣告者指纹推出，DHT 上看不到明文指纹 */
export function jiLuJian(zhiWen) {
  return sha256Hex(Buffer.from(`${DHT_PROTOCOL}|record|${zhiWen}`, 'utf8'));
}
export function yihuoJuli(a, b) {
  const ba = Buffer.from(a), bb = Buffer.from(b);
  const out = Buffer.alloc(Math.min(ba.length, bb.length));
  for (let i = 0; i < out.length; i++) out[i] = ba[i] ^ bb[i];
  return out;
}
/** common prefix length（0..256），用于 k 桶划分 */
export function gongGongQianZhui(a, b) {
  const ba = Buffer.from(a), bb = Buffer.from(b);
  let wei = 0;
  for (let i = 0; i < Math.min(ba.length, bb.length); i++) {
    const x = ba[i] ^ bb[i];
    if (x === 0) { wei += 8; continue; }
    for (let bit = 7; bit >= 0; bit--) if ((x >> bit) & 1) return wei + (7 - bit);
  }
  return wei;
}

/* ── AES-256-GCM（记录内容加密；AAD 绑定信封头） ── */
export function gcmSeal(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  return { iv, ct: Buffer.concat([c.update(Buffer.from(plaintext)), c.final(), c.getAuthTag()]) };
}
export function gcmOpen(key, iv, ct, aad) {
  const tag = ct.subarray(ct.length - 16);
  const body = ct.subarray(0, ct.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(body), d.final()]);
}

/* ────────────────────────────── 地址解析 ────────────────────────────── */

/** 解析 `host` / `host:port` / `[::1]:port`；不合法返回 null（不猜、不静默兜底） */

/**
 * R155：域名解析为有序候选地址（IPv4 全部排在 IPv6 前——用户拍板 IPv4 优先，覆盖 R135d 的 IPv6 优先）；
 * IP 字面量原样返回单个；解析失败返回 []（调用方快速失败，绝不对域名发包——dgram 对域名 send 会触发 socket error 置空）。
 * 调用方逐候选尝试：IPv4 不可达（超时/拒绝）自动回退 IPv6。
 */
export function resolveHosts(host) {
  const h = String(host || '');
  if (net.isIP(h)) return Promise.resolve([h]);
  return new Promise((resolve) => {
    dns.lookup(h, { all: true }, (err, addrs) => {
      if (err || !Array.isArray(addrs) || !addrs.length) return resolve([]);
      const out = [];
      const seen = new Set();
      for (const fam of [4, 6]) {
        for (const a of addrs) {
          if (a.family === fam && !seen.has(a.address)) { seen.add(a.address); out.push(a.address); }
        }
      }
      resolve(out);
    });
  });
}
/** R132 旧语义保留（取第一个候选；无候选返回 ''）：兼容外部引用。 */
export function resolve6First(host) {
  return resolveHosts(host).then((list) => (list.length ? list[0] : ''));
}
export function jieXiDhtDiZhi(raw, defaultPort = DEFAULT_DHT_PORT) {
  const s = String(raw || '').trim();
  if (!s) return null;
  let host = s;
  let port = defaultPort;
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end < 0) return null;
    host = s.slice(1, end);
    const rest = s.slice(end + 1);
    if (rest) {
      if (!rest.startsWith(':')) return null;
      port = Number(rest.slice(1));
    }
  } else {
    const colons = s.split(':').length - 1;
    if (colons > 1) return null;
    if (colons === 1) {
      const parts = s.split(':');
      host = parts[0] || '';
      port = Number(parts[1]);
    }
  }
  if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) return null;
  if (!/^[A-Za-z0-9._-]+$/.test(host) && !/^[0-9a-fA-F:]+$/.test(host)) return null;
  return { host, port };
}
/** 归一化锚点列表：去重、去空、上限 16 个；非法项如实丢弃 */
export function guiFanAnChors(anchors, defaultPort = DEFAULT_DHT_PORT) {
  const list = Array.isArray(anchors) ? anchors : [];
  const out = [];
  const seen = new Set();
  for (const x of list) {
    const a = jieXiDhtDiZhi(String(x || ''), defaultPort);
    if (!a) continue;
    const key = `${a.host}|${a.port}`.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(a);
    if (out.length >= 16) break;
  }
  return out;
}

/* ────────────────────────────── 路由表（k-bucket） ────────────────────────────── */

export class LuyouBiao {
  constructor(selfId, k = DEFAULT_K) {
    this.selfId = selfId;
    this.k = k;
    this.buckets = new Map();
  }
  get size() {
    let n = 0;
    for (const b of this.buckets.values()) n += b.length;
    return n;
  }
  list() { return [...this.buckets.values()].flat(); }
  /** 加入/更新；桶满时淘汰最久未见（LRU） */
  add(contact) {
    if (contact.id.equals(this.selfId)) return;
    const idx = gongGongQianZhui(this.selfId, contact.id);
    let tong = this.buckets.get(idx);
    if (!tong) { tong = []; this.buckets.set(idx, tong); }
    const cur = tong.find((c) => c.id.equals(contact.id));
    if (cur) {
      /* 已验证条目的地址只能由**直接观察**更新；第三方转述不得改写活节点的 host/port，
       * 否则坏条目能把活节点的地址改成错的（比污染新增条目更隐蔽）。 */
      if ((contact.lastSeen || 0) > 0 || (cur.lastSeen || 0) === 0) {
        cur.host = contact.host;
        cur.port = contact.port;
      }
      /* 单调不倒退：第三方转述（lastSeen=0，从未直接观察）不得把已验证条目降级成未验证，
       * 否则坏条目只要被反复转述就能挤掉活节点。 */
      cur.lastSeen = Math.max(cur.lastSeen || 0, contact.lastSeen || 0);
      if (contact.zhiWen) cur.zhiWen = contact.zhiWen;
      // 直接观察到的节点视为存活：清零连续失败计数（第三方转述 lastSeen=0 不算证据）。
      if ((contact.lastSeen || 0) > 0) cur.failStreak = 0;
      return;
    }
    if (tong.length >= this.k) {
      tong.sort((a, b) => a.lastSeen - b.lastSeen);
      /* 桶满时优先保留直接观察过的节点：未验证的新条目不得顶掉已验证的旧条目
       * （Kademlia 偏好已知存活 contacts）。原写法无条件淘汰 LRU，
       * 于是别人转述来的坏条目能挤掉真正活着的节点。 */
      if ((tong[0].lastSeen || 0) > 0 && (contact.lastSeen || 0) === 0) return;
      tong.shift();
    }
    tong.push({ ...contact });
  }
  remove(id) {
    const idx = gongGongQianZhui(this.selfId, id);
    const tong = this.buckets.get(idx);
    if (!tong) return;
    this.buckets.set(idx, tong.filter((c) => !c.id.equals(id)));
  }
  /** 距离 target 最近的 n 个联系人 */
  closest(target, n = this.k) {
    return this.list()
      .sort((a, b) => Buffer.compare(yihuoJuli(a.id, target), yihuoJuli(b.id, target)))
      .slice(0, n);
  }
}

/* ────────────────────────────── 记录（签名 + 群密钥加密） ────────────────────────────── */

export function jiluQianmingJiaoyi(env) {
  return pinJieZiduan([DHT_PROTOCOL, 'RECORD', env.v, env.k, env.s, env.t, env.sg, env.pk, env.sl]);
}
export function jiluAad(env) {
  return pinJieZiduan([DHT_PROTOCOL, 'RECORD-AAD', env.v, env.k, env.s, env.t, env.sg, env.pk]);
}

/**
 * 组装记录信封：内容加密（群密钥）+ 头部签名（Ed25519）。
 * @param {object} o { zhiWen, publicKeyRaw, sign(msg)->Buffer, groupKey, key, record, seq, ts }
 */
export function qianMingJiLuFeng(o) {
  const pk = Buffer.from(o.publicKeyRaw);
  const ts = o.ts ?? Date.now();
  const touBu = {
    v: RECORD_VERSION, k: o.key, s: o.seq, t: ts,
    sg: o.zhiWen, pk: b64u(pk), sl: '', sig: '',
  };
  const sealed = gcmSeal(o.groupKey, Buffer.from(JSON.stringify(o.record), 'utf8'), jiluAad(touBu));
  touBu.sl = b64u(Buffer.concat([sealed.iv, sealed.ct]));
  touBu.sig = b64u(o.sign(Buffer.from(jiluQianmingJiaoyi(touBu), 'utf8')));
  return touBu;
}

export const JILU_JUJUE = {
  'bad-version': 'bad-version', 'key-mismatch': 'key-mismatch', 'signer-mismatch': 'signer-mismatch',
  'signature-invalid': 'signature-invalid', 'stale-seq': 'stale-seq', 'decrypt-failed': 'decrypt-failed',
  malformed: 'malformed',
};

/**
 * 校验记录：版本 → 键 → 签名者指纹↔公钥 → 签名 → seq 回滚 → 时间容差 → 解密。
 * @param {object} opts { expectKey, lastSeq, groupKeys: Buffer[], requireDecrypt, now, tsToleranceMs }
 */
export function yanZhengJiLuFeng(env, opts = {}) {
  const now = opts.now ?? (() => Date.now());
  const fail = (reason, detail) => ({ ok: false, reason, detail, signer: env && env.sg });
  if (!env || typeof env !== 'object') return fail(JILU_JUJUE.malformed, '信封不是对象');
  if (env.v !== RECORD_VERSION) return fail(JILU_JUJUE['bad-version'], `版本 ${env.v}`);
  if (typeof env.k !== 'string' || typeof env.sl !== 'string' || typeof env.sig !== 'string') {
    return fail(JILU_JUJUE.malformed, '缺少必要字段');
  }
  if (opts.expectKey && env.k !== opts.expectKey) {
    return fail(JILU_JUJUE['key-mismatch'], `记录键 ${env.k} ≠ 期望 ${opts.expectKey}`);
  }
  if (!Number.isSafeInteger(env.s) || env.s <= 0) return fail(JILU_JUJUE.malformed, `seq 非法：${env.s}`);
  let pk;
  try { pk = fromB64u(env.pk); } catch { pk = null; }
  if (!pk || pk.length !== 32) return fail(JILU_JUJUE.malformed, '签名公钥长度非法');
  if (warmyZhiWen(pk) !== env.sg) {
    return fail(JILU_JUJUE['signer-mismatch'], `签名者指纹 ${env.sg} 与公钥推出不符`);
  }
  const transcript = Buffer.from(jiluQianmingJiaoyi(env), 'utf8');
  let sigOk = false;
  try {
    sigOk = crypto.verify(null, transcript, crypto.createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pk]), format: 'der', type: 'spki',
    }), fromB64u(env.sig));
  } catch { sigOk = false; }
  if (!sigOk) return fail(JILU_JUJUE['signature-invalid'], '签名校验失败');
  if (typeof opts.lastSeq === 'number' && env.s <= opts.lastSeq) {
    return fail(JILU_JUJUE['stale-seq'], `记录 seq ${env.s} <= 已见 ${opts.lastSeq}`);
  }
  /* 时间容差必须 **不小于记录 TTL**，否则自相矛盾：存储侧按 DEFAULT_RECORD_TTL_MS
   * 保留记录（见 removeRecord 的 TTL 判定），校验侧却用更短的容差，于是"TTL 内、
   * 容差外"的记录会被存着、被别人查到、再被判 malformed 拒掉。
   * 实测踩过：TTL 30 分钟、容差 10 分钟 ⇒ 一条 27.4 分钟的合法记录被拒（WArmy R348 对拍）。
   * 额外给 5 分钟时钟偏差余量。回归门禁机械断言 容差 >= TTL，防止再次漂移。 */
  const rongcha = opts.tsToleranceMs ?? DEFAULT_TS_TOLERANCE_MS;
  if (Math.abs(now() - env.t) > rongcha) return fail(JILU_JUJUE.malformed, `记录时间戳超出容差：${env.t}`);
  const keys = Array.isArray(opts.groupKeys) ? opts.groupKeys : [];
  let jiLu = null;
  if (keys.length) {
    let sl;
    try { sl = fromB64u(env.sl); } catch { sl = null; }
    if (sl && sl.length > 16) {
      const iv = sl.subarray(0, 12);
      const ct = sl.subarray(12);
      for (const key of keys) {
        try {
          jiLu = JSON.parse(gcmOpen(key, iv, ct, jiluAad(env)).toString('utf8'));
          if (jiLu && typeof jiLu.fp === 'string' && typeof jiLu.host === 'string') break;
          jiLu = null;
        } catch { /* 试下一把 */ }
      }
    }
  }
  if (!jiLu) {
    if (opts.requireDecrypt) return fail(JILU_JUJUE['decrypt-failed'], '无群组密钥或内容被篡改，无法解密');
    return { ok: true, signer: env.sg, envelope: env };
  }
  return { ok: true, signer: env.sg, record: jiLu, envelope: env };
}

/* ────────────────────────────── 节点 ────────────────────────────── */

/**
 * @param {object} opts {
 *   zhiWen, publicKeyRaw, sign(msg)->Buffer,   // 身份（Ed25519，identity 模式签名）
 *   nodeId,                                     // 别名（记录 bieMing）
 *   host, advertiseHost, port, tcpPort,
 *   groupKeys: Buffer[],                        // 群密钥环，[0] 活跃（发布用）
 *   k, alpha, rpcTimeoutMs, now, onEvent, onRecord }
 */
export class DhtJieDian {
  constructor(opts) {
    this.opts = opts;
    this.k = opts.k ?? DEFAULT_K;
    this.alpha = opts.alpha ?? DEFAULT_ALPHA;
    this.rpcTimeoutMs = opts.rpcTimeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;
    this.now = opts.now ?? (() => Date.now());
    this.tcpPort = opts.tcpPort ?? 0;
    this.id = youZhiWenQuDhtId(opts.zhiWen);
    this.table = new LuyouBiao(this.id, this.k);
    this.failStreakLimit = opts.failStreakLimit ?? DEFAULT_FAIL_STREAK_LIMIT;
    this.socket = null;
    this.bound = { host: opts.host ?? '::', port: 0 };
    this.store = new Map();        // keyHex → env
    this.storeBytes = 0;
    this.localKeys = new Set();    // 本机签名记录的 keyHex（插入顺序 = LRU 顺序）
    this.localStoreBytes = 0;
    this.maxLocalStoreKeys = opts.maxLocalStoreKeys ?? MAX_LOCAL_STORE_KEYS;
    this.maxLocalStoreBytes = opts.maxLocalStoreBytes ?? MAX_LOCAL_STORE_BYTES;
    this.gcTimer = null;
    this.seqSeen = new Map();      // keyHex → 已见最大 seq
    this.seqLocal = new Map();     // keyHex → 本地发布 seq
    this.pending = new Map();      // rid → {resolve,reject,timer,replyType,target}
    this.watchers = new Map();     // keyHex → [cb]（'*' = 全部）
    this.ipRecent = new Map();     // 来源 IP → 时间窗口计数（入站限速，防反射放大）
    this.selfIps = null;
    this.selfIpsAt = 0;
    this.stats = { rpcSent: 0, rpcRecv: 0, rpcFailed: 0, rpcTimeout: 0, nodesLearned: 0, storesAccepted: 0, storesRejected: 0, recordsStored: 0, dgramDropped: 0, dgramRateLimited: 0 };
  }

  get zhiWen() { return this.opts.zhiWen; }
  get address() { return { ...this.bound }; }
  get listening() { return !!this.socket; }
  get contactCount() { return this.table.size; }
  get contacts() { return this.table.list().map((c) => ({ id: b64u(c.id), host: c.host, port: c.port, lastSeen: c.lastSeen, zhiWen: c.zhiWen || '' })); }
  /** 一次 RPC 失败：累计连续失败次数，到上限才剔除。成功即清零。 */
  noteRpcFailure(c) {
    if (!c || !c.id) return;
    c.failStreak = (c.failStreak || 0) + 1;
    if (c.failStreak >= this.failStreakLimit) { this.table.remove(c.id); c.failStreak = 0; }
  }
  noteRpcSuccess(c) { if (c) c.failStreak = 0; }
  get statsSnapshot() { return { ...this.stats }; }
  get groupKeys() { return this.opts.groupKeys ?? []; }

  setTcpPort(port) { this.tcpPort = port; }
  get advertisedTcpPort() { return this.tcpPort; }

  /** 订阅某个记录键（hex）；'*' 订阅全部 */
  watch(keyHex, cb) {
    const list = this.watchers.get(keyHex) ?? [];
    list.push(cb);
    this.watchers.set(keyHex, list);
    return () => {
      const cur = this.watchers.get(keyHex) ?? [];
      this.watchers.set(keyHex, cur.filter((f) => f !== cb));
    };
  }

  /** 启动 UDP 监听。port=0 随机端口（测试用）；显式传 port 覆盖构造选项。 */
  start(opts = {}) {
    return new Promise((resolve, reject) => {
      const host = this.opts.host ?? '::';
      this.isV6 = String(host).includes(':') || host === '::';
      const sock = dgram.createSocket({ type: this.isV6 ? 'udp6' : 'udp4', reuseAddr: true });
      this.socket = sock;
      let boundOk = false;
      sock.on('error', (e) => {
        this.emit('error', String(e.message ?? e));
        // R135h：绑定期错误致命（端口占用）；运行期网络错误（ICMP 拒绝/瞬态）不杀死节点——
        // UDP 无连接，后续发包独立成败；此前「socket 置空」会让公网锚点 ICMP 拒绝直接杀掉整个 DHT 节点。
        if (!boundOk) {
          // R160：绑定期失败必须关闭 socket——否则端口被占时每个失败尝试都泄漏一个句柄（门禁进程无法退出）
          if (this.socket === sock) this.socket = null;
          try { sock.close(); } catch { /* noop */ }
          reject(e);
        } else {
          this.stats.dgramErrors = (this.stats.dgramErrors || 0) + 1;
        }
      });
      sock.on('message', (msg, rinfo) => { void this.handleDatagram(msg, rinfo.address, rinfo.port); });
      sock.bind({ port: opts.port ?? this.opts.port ?? 0, address: host }, () => {
        boundOk = true;
        const a = sock.address();
        this.bound = { host, port: a.port };
        if (this.gcTimer) clearInterval(this.gcTimer);
        this.gcTimer = setInterval(() => this.gc(), DHT_GC_INTERVAL_MS);
        this.gcTimer.unref();
        resolve(this.address);
      });
    });
  }

  /** 归一化 IPv4-mapped 地址（::ffff:1.2.3.4 → 1.2.3.4），用于显示与比较 */
  normHost(h) { return String(h).startsWith('::ffff:') ? String(h).slice(7) : String(h); }
  selfHostSet() {
    const now = this.now();
    if (!this.selfIps || now - this.selfIpsAt > 60_000) {
      const set = new Set();
      for (const list of Object.values(os.networkInterfaces())) for (const a of list || []) {
        if (a && a.address) set.add(this.normHost(a.address));
      }
      set.add(this.normHost(this.selfHost()));
      set.add(this.normHost(this.bound.host));
      this.selfIps = set;
      this.selfIpsAt = now;
    }
    return this.selfIps;
  }
  isSelfAddr(host, port) {
    return Number(port) === Number(this.bound.port) && this.selfHostSet().has(this.normHost(host));
  }

  /** 统一发包。Windows 上 udp6 socket 向 IPv4 字面量地址 send 会 EINVAL，
   * 必须映射为 IPv4-mapped（::ffff:x.x.x.x）；纯 IPv6 与 mapped 地址原样发送。
   */
  sendTo(host, port, payload) {
    let h = String(host);
    if (this.isV6 && net.isIP(h) === 4) h = `::ffff:${h}`;
    this.socket.send(payload, port, h);
  }

  stop() {
    return new Promise((resolve) => {
      if (this.gcTimer) { clearInterval(this.gcTimer); this.gcTimer = null; }
      for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error('node stopped')); }
      this.pending.clear();
      if (!this.socket) return resolve();
      const s = this.socket;
      this.socket = null;
      s.close(() => resolve());
    });
  }

  /** 引导：PING + FIND_NODE(self) 播种路由表；过滤指向本机的锚点，最多 4 个并行，避免 NAT 回环逐个超时。 */
  async yindao(seeds) {
    const usable = [];
    for (const seed of seeds) {
      const hosts = await resolveHosts(seed.host).catch(() => []);
      if (hosts.length && hosts.every((h) => this.isSelfAddr(h, seed.port))) continue;
      usable.push(seed);
    }
    let ok = 0, failed = 0, index = 0;
    const worker = async () => {
      while (index < usable.length) {
        const seed = usable[index++];
        try {
          await this.ping(seed);
          await this.findNode(seed, this.id);
          ok += 1;
        } catch { failed += 1; }
      }
    };
    await Promise.all(Array.from({ length: Math.min(4, usable.length) }, worker));
    return { ok, failed };
  }

  /* ── 基础 RPC ── */

  contactFromWire(v) {
    if (typeof v !== 'object' || v === null) return null;
    const o = v;
    if (typeof o.id !== 'string' || typeof o.port !== 'number') return null;
    let id;
    try { id = fromB64u(o.id); } catch { return null; }
    if (id.length !== DHT_ID_LENGTH) return null;
    return {
      id, host: typeof o.host === 'string' && o.host.length > 0 ? o.host : '',
      /* lastSeen=0 表示"只是听别人说的，我方从未直接收到过它的包"。
       * 原写法盖 this.now()，等于给未验证条目伪造新鲜度：坏条目每被转述一次就刷新一次，
       * 永不变旧、永不过期，还能在桶满时挤掉活节点。是否验证过由 learn(…, observedAddr) 决定。 */
      port: o.port, lastSeen: 0,
      zhiWen: typeof o.fp === 'string' ? o.fp : undefined,
    };
  }

  /**
   * 发送一条 RPC 并等待回复（单次，超时即失败；不重试）。
   * R135d：域名解析为有序候选（IPv6 优先），逐候选尝试——IPv6 不可达自动回退 IPv4；全部失败抛最后错误。
   */
  async call(addr, xiaoXi, replyType, timeoutMs = this.rpcTimeoutMs) {
    if (!this.socket) return Promise.reject(new Error('DhtNode 未启动'));
    const hosts = await resolveHosts(addr.host);
    const candidates = hosts.filter((h) => !this.isSelfAddr(h, addr.port));
    if (!candidates.length) return Promise.reject(new Error('self-address'));
    let lastErr = null;
    for (const host of candidates) {
      try {
        return await this.callOnce(host, addr, xiaoXi, replyType, timeoutMs);
      } catch (e) {
        lastErr = e;
        if (hosts.length > 1) this.emit('rpc-failed', `${replyType} → ${addr.host}:${addr.port} 经 ${host} 失败，回退下一地址`);
      }
    }
    throw lastErr || new Error(`RPC ${replyType} 失败`);
  }

  /** 单候选 RPC：向具体 IP 发送并等待回复（dgram 只收 IP 字面量，绝不对域名发包）。 */
  async callOnce(host, addr, xiaoXi, replyType, timeoutMs) {
    const rid = crypto.randomBytes(6).toString('hex');
    const payload = Buffer.from(JSON.stringify({ ...xiaoXi, id: b64u(this.id), rid, reply: replyType }), 'utf8');
    this.stats.rpcSent += 1;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(rid);
        this.stats.rpcFailed += 1;
        this.stats.rpcTimeout += 1;
        this.emit('rpc-failed', `${replyType} → ${host}:${addr.port} 超时`);
        reject(new Error(`RPC ${replyType} 超时`));
      }, timeoutMs);
      this.pending.set(rid, { resolve, reject, timer, replyType, target: { host, port: addr.port } });
      try {
        this.sendTo(host, addr.port, payload);
      } catch (e) {
        clearTimeout(timer);
        this.pending.delete(rid);
        this.stats.rpcFailed += 1;
        reject(e);
      }
    }).finally(() => this.emit('rpc-sent', `${replyType} → ${host}:${addr.port}`));
  }

  async ping(addr) {
    const res = await this.call(addr, { t: 'ping' }, 'pong');
    const from = this.contactFromWire(res.from);
    if (from) this.learn(from, addr);
    return from;
  }

  async findNode(addr, target) {
    const res = await this.call(addr, { t: 'find_node', target: b64u(target) }, 'nodes');
    const out = [];
    const arr = Array.isArray(res.nodes) ? res.nodes : [];
    for (const n of arr) {
      const c = this.contactFromWire(n);
      // 第三方联系人：不传回答者地址，避免把回答者的 host/port 补到第三方头上
      if (c) { out.push(c); this.learn(c); }
    }
    return out;
  }

  learn(contact, observedAddr) {
    const before = this.table.size;
    /* 观察源优先：只要真的从某地址收到了包，host/port 就以**观察值**为准。
     * 原写法让自报 host/port 压过观察值，且 `contact.port || observedAddr.port`
     * 会把**回答者的端口拼到第三方自报的 host 上**，产生「某公网 IP × 别人的源端口」
     * 这类坏条目（如 <公网IP>:445），再经我方 find_node 散播出去形成污染循环。
     * 第三方条目（无 observedAddr）缺 host/port 一律丢弃，**绝不拿回答者地址去补**。 */
    const host = observedAddr ? observedAddr.host : contact.host;
    const port = observedAddr ? observedAddr.port : contact.port;
    if (!host || !port || host === '0.0.0.0') return;
    /* 只有真的从某地址收到过包才算"已验证"（lastSeen=当前时间）。
     * 第三方转述保持 lastSeen=0，并记录首次入表时间供 GC 到期清理。 */
    const lastSeen = observedAddr ? this.now() : (contact.lastSeen || 0);
    this.table.add({ ...contact, host, port, lastSeen, addedAt: contact.addedAt ?? this.now() });
    if (this.table.size > before) this.stats.nodesLearned += 1;
  }

  /** 迭代 FIND_NODE（alpha 并行，非阻塞收敛） */
  async iterativeLookup(target, maxRpc = 48) {
    const shortlist = new Map();
    const asked = new Set();
    for (const c of this.table.closest(target, this.k)) shortlist.set(b64u(c.id), c);
    let rpcCount = 0;
    for (;;) {
      const candidates = [...shortlist.values()]
        .filter((c) => !asked.has(b64u(c.id)))
        .sort((a, b) => Buffer.compare(yihuoJuli(a.id, target), yihuoJuli(b.id, target)))
        .slice(0, this.alpha);
      if (candidates.length === 0 || rpcCount >= maxRpc) break;
      const results = await Promise.all(candidates.map(async (c) => {
        asked.add(b64u(c.id));
        rpcCount += 1;
        try { const r = await this.findNode({ host: c.host, port: c.port }, target); this.noteRpcSuccess(c); return r; }
        catch { this.noteRpcFailure(c); return []; }
      }));
      for (const list of results) {
        for (const c of list) {
          const key = b64u(c.id);
          if (!shortlist.has(key)) shortlist.set(key, c);
        }
      }
    }
    return [...shortlist.values()]
      .sort((a, b) => Buffer.compare(yihuoJuli(a.id, target), yihuoJuli(b.id, target)))
      .slice(0, this.k);
  }

  /* ── 发布 / 查询 ── */

  localRecord(keyHex) { return this.store.get(keyHex) ?? null; }
  seenSeq(keyHex) { return this.seqSeen.get(keyHex) ?? 0; }
  /** 本端下一序列号（严格递增：本地计数与已见最大值的较大者 + 1） */
  nextSeq(keyHex, seenFromNetwork = this.seenSeq(keyHex)) {
    const local = this.seqLocal.get(keyHex) ?? 0;
    const next = Math.max(local, seenFromNetwork, this.seqSeen.get(keyHex) ?? 0) + 1;
    this.seqLocal.set(keyHex, next);
    return next;
  }

  /** 发布：内容加密 + 签名 → 本机存一份 → PUT 给距离最近的 k 个节点 */
  async publish(args) {
    const key = jiLuJian(args.zhiWen);
    const groupKey = this.groupKeys[0];
    if (!groupKey) throw new Error('发布记录需要群组密钥');
    const record = args.record ?? {
      fp: args.zhiWen,
      host: this.selfHost(),
      port: this.tcpPort,
      scope: 'relay',
      announcedAt: this.now(),
      bieMing: this.opts.nodeId,
    };
    // seq 必须跨重启单调：seqLocal/seqSeen 都是内存态，进程重启后从 0 起，
    // 而远端的防回滚判据是 env.s <= seen 即拒收 ⇒ 重启后所有发布都会被对端丢掉，
    // 直到号爬回旧值（实测重启把 seq 从 332 重置到 10，此后 9/9 发布零回执）。
    // 这里先向网络查一次本站记录，用 query 内部的 acceptRecord 刷新 seqSeen，
    // nextSeq 再取 max(本地, 已见)+1 ⇒ 自愈，且同时覆盖"另一台设备发过更高号"的情形。
    // 查询失败不阻塞发布：退化为本地计数，与修复前行为一致。
    let netSeq = 0;
    if (args.seq === undefined) {
      // 必须带上同一批 seeds：重启后路由表为空，不给种子就查不到对端。
      // ★query 只挑最优候选、**不调用 acceptRecord**，所以它不会刷新 seqSeen；
      //   必须显式取回 envelope.s 传给 nextSeq，否则这段是空操作（真机实测仍被拒收）。
      try {
        const q = await this.query(args.zhiWen, { seeds: Array.isArray(args.seeds) ? args.seeds : [] });
        netSeq = Number((q && q.envelope && q.envelope.s) || 0);
      } catch { /* 查不到就按本地计数发 */ }
    }
    const seq = args.seq ?? this.nextSeq(key, netSeq);
    let env = qianMingJiLuFeng({
      zhiWen: this.opts.zhiWen, publicKeyRaw: this.opts.publicKeyRaw, sign: this.opts.sign,
      groupKey, key, record, seq, ts: this.now(),
    });
    this.acceptRecord(env, null);
    const target = youZhiWenQuDhtId(args.zhiWen);
    const closest = (await this.iterativeLookup(target)).filter((c) => !c.id.equals(this.id));
    const seeds = Array.isArray(args.seeds) ? args.seeds.filter((x) => x && x.host && x.port) : [];
    const contacts = [...closest, ...seeds];
    const seen = new Set();
    const storedOn = [];
    for (const c of contacts.slice(0, this.k + seeds.length)) {
      const addr = { host: c.host, port: c.port };
      const keyOfAddr = `${addr.host}:${addr.port}`;
      if (seen.has(keyOfAddr)) continue;
      seen.add(keyOfAddr);
      try {
        await this.call(addr, { t: 'store', key, env }, 'stored');
        storedOn.push(addr);
        this.noteRpcSuccess(c);
      } catch (e) {
        // 对端记得更高的 seq（本进程重启过，或记录已 TTL 清掉查不回来）。
        // 它把已见值告诉我们，就跳到它之上重签重发一次——这才是跨重启自愈的闭环。
        const peerSeen = Number(e && e.reply && e.reply.seen);
        if (Number.isFinite(peerSeen) && peerSeen >= env.s) {
          const bumped = this.nextSeq(key, peerSeen);
          env = qianMingJiLuFeng({
            zhiWen: this.opts.zhiWen, publicKeyRaw: this.opts.publicKeyRaw, sign: this.opts.sign,
            groupKey, key, record, seq: bumped, ts: this.now(),
          });
          this.acceptRecord(env, null);
          try {
            await this.call(addr, { t: 'store', key, env }, 'stored');
            storedOn.push(addr);
            this.noteRpcSuccess(c);
            continue;
          } catch { /* 重试仍失败：按失败计，不再无限跳号 */ }
        }
        this.noteRpcFailure(c);
      }
    }
    this.emit('record-received', `本机发布 ${key.slice(0, 12)} seq=${seq}`);
    // 返回实际发出的 seq：跳号重发后 env.s 才是被对端接受的那个，返回旧值会误导调用方。
    return { key, seq: env.s, storedOn, envelope: env };
  }

  /**
   * 查询：迭代查询最近的 k 个节点 → GET → 逐个验签/解密，返回 seq 最高的合法记录。
   */
  async query(zhiWen, opts = {}) {
    const key = jiLuJian(zhiWen);
    const attempts = [];
    const rejected = [];
    const target = youZhiWenQuDhtId(zhiWen);
    const zuiJia = { env: null, record: undefined, signer: undefined, from: undefined, seq: 0 };

    const kaoLv = async (env, addr) => {
      const result = yanZhengJiLuFeng(env, {
        expectKey: key, groupKeys: this.groupKeys,
        requireDecrypt: opts.requireDecrypt ?? true, now: this.now,
      });
      if (!result.ok) {
        attempts.push({ addr, status: 'reject', reason: result.reason });
        rejected.push({ addr, reason: result.reason ?? 'unknown', detail: result.detail });
        return;
      }
      if (result.record) {
        if (result.record.fp !== zhiWen) {
          attempts.push({ addr, status: 'reject', reason: 'record-target-mismatch' });
          rejected.push({ addr, reason: 'record-target-mismatch', detail: '记录目标与查询指纹不一致' });
          return;
        }
        if (result.record.extra?.kind === 'fwarmy-client-locator' && result.record.extra.relayFingerprint !== result.signer) {
          attempts.push({ addr, status: 'reject', reason: 'record-signer-mismatch' });
          rejected.push({ addr, reason: 'record-signer-mismatch', detail: '定位记录的中继指纹与签名者不一致' });
          return;
        }
      }
      if (env.s > zuiJia.seq) {
        zuiJia.env = env; zuiJia.record = result.record;
        zuiJia.signer = result.signer; zuiJia.from = addr; zuiJia.seq = env.s;
      }
      attempts.push({ addr, status: 'ok', seq: env.s });
    };

    const local = this.store.get(key);
    if (local) await kaoLv(local, { host: this.bound.host, port: this.bound.port });

    // 真机教训：路由表可能只剩私网/失效节点，迭代查询会空转；锚点通常持有最新记录，先直查锚点。
    const seeds = Array.isArray(opts.seeds) ? opts.seeds.filter((x) => x && x.host && x.port) : [];
    if (seeds.length) {
      await Promise.all(seeds.map(async (addr) => {
        try {
          const res = await this.call(addr, { t: 'get', key }, 'found');
          const envs = Array.isArray(res.envs) ? res.envs : [];
          if (!envs.length) { attempts.push({ addr, status: 'empty' }); return; }
          for (const env of envs) await kaoLv(env, addr);
        } catch (e) {
          attempts.push({ addr, status: 'rpc-failed', reason: String((e && e.message) || e) });
        }
      }));
      if (zuiJia.env) {
        this.learnSeen(key, zuiJia.seq);
        return { ok: true, key, record: zuiJia.record, envelope: zuiJia.env, signer: zuiJia.signer, from: zuiJia.from, attempts, rejected };
      }
    }

    const candidates = await this.iterativeLookup(target);
    for (const c of candidates) {
      const addr = { host: c.host, port: c.port };
      if (c.id.equals(this.id)) continue;
      try {
        const res = await this.call(addr, { t: 'get', key }, 'found');
        this.noteRpcSuccess(c);
        const envs = Array.isArray(res.envs) ? res.envs : [];
        if (envs.length === 0) { attempts.push({ addr, status: 'empty' }); continue; }
        for (const env of envs) await kaoLv(env, addr);
      } catch (e) {
        attempts.push({ addr, status: 'rpc-failed', reason: String((e && e.message) || e) });
        this.noteRpcFailure(c);
      }
    }

    if (!zuiJia.env) return { ok: false, key, attempts, rejected };
    this.learnSeen(key, zuiJia.seq);
    return { ok: true, key, record: zuiJia.record, envelope: zuiJia.env, signer: zuiJia.signer, from: zuiJia.from, attempts, rejected };
  }

  learnSeen(keyHex, seq) {
    const cur = this.seqSeen.get(keyHex) ?? 0;
    if (seq > cur) {
      if (cur === 0 && this.seqSeen.size >= MAX_SEQ_SEEN) {
        for (const oldKey of this.seqSeen.keys()) {
          if (this.store.has(oldKey)) continue;
          this.seqSeen.delete(oldKey);
          break;
        }
      }
      this.seqSeen.set(keyHex, seq);
    }
  }

  recordBytes(env) { return Buffer.byteLength(JSON.stringify(env), 'utf8'); }
  removeRecord(keyHex) {
    const env = this.store.get(keyHex);
    if (!env) return false;
    const bytes = this.recordBytes(env);
    this.store.delete(keyHex);
    this.storeBytes = Math.max(0, this.storeBytes - bytes);
    if (this.localKeys.delete(keyHex)) this.localStoreBytes = Math.max(0, this.localStoreBytes - bytes);
    this.seqLocal.delete(keyHex);
    return true;
  }
  /** TTL 清理 + 本机记录 LRU/字节上限 + seqLocal 上限；网络侧仍受 MAX_STORE_KEYS/BYTES 独立约束。 */
  gc() {
    const now = this.now();
    /* 未验证联系人到期清理：只从别人回包里听说、我方始终没直接收到过它的包的条目，
     * 超过保留期就丢掉。否则坏条目靠节点间互相转述可以无限续命（实测 6 条 :445 就是这样存活的）。 */
    for (const c of this.table.list()) {
      if ((c.lastSeen || 0) > 0) continue;
      if (now - (c.addedAt || now) > DEFAULT_UNVERIFIED_CONTACT_TTL_MS) this.table.remove(c.id);
    }
    for (const [key, env] of [...this.store]) {
      if (now - env.t > DEFAULT_RECORD_TTL_MS) this.removeRecord(key);
    }
    while (this.localKeys.size > this.maxLocalStoreKeys || this.localStoreBytes > this.maxLocalStoreBytes) {
      const oldest = this.localKeys.values().next().value;
      if (oldest === undefined) break;
      this.removeRecord(oldest);
    }
    if (this.seqLocal.size > MAX_SEQ_SEEN) {
      for (const key of this.seqLocal.keys()) {
        if (this.store.has(key)) continue;
        this.seqLocal.delete(key);
        if (this.seqLocal.size <= MAX_SEQ_SEEN) break;
      }
    }
  }

  /** 接受一条记录（来自网络或本机）：防回滚，然后回调订阅者 */
  acceptRecord(env, from) {
    const seen = this.seqSeen.get(env.k) ?? 0;
    if (env.s <= seen) {
      this.stats.storesRejected += 1;
      return { accepted: false, reason: `stale-seq（${env.s} <= ${seen}）`, seen };
    }
    const prev = this.store.get(env.k);
    const wasLocal = this.localKeys.has(env.k);
    const isLocal = from === null || env.sg === this.opts.zhiWen;
    const bytes = this.recordBytes(env);
    const prevBytes = prev ? this.recordBytes(prev) : 0;
    if (isLocal) {
      if (bytes > this.maxLocalStoreBytes) {
        this.stats.storesRejected += 1;
        return { accepted: false, reason: 'local-store-bytes-exceeded' };
      }
    } else {
      const networkKeys = this.store.size - this.localKeys.size - (wasLocal ? 1 : 0);
      const networkBytes = this.storeBytes - this.localStoreBytes - (wasLocal ? prevBytes : 0) + bytes;
      if (networkKeys >= MAX_STORE_KEYS || networkBytes > MAX_STORE_BYTES) {
        this.stats.storesRejected += 1;
        return { accepted: false, reason: networkKeys >= MAX_STORE_KEYS ? 'store-full' : 'store-bytes-exceeded' };
      }
    }
    if (prev) {
      this.storeBytes = Math.max(0, this.storeBytes - prevBytes);
      if (wasLocal) this.localStoreBytes = Math.max(0, this.localStoreBytes - prevBytes);
    }
    this.store.set(env.k, env);
    this.storeBytes += bytes;
    if (isLocal) { this.localKeys.delete(env.k); this.localKeys.add(env.k); this.localStoreBytes += bytes; }
    else this.localKeys.delete(env.k);
    this.learnSeen(env.k, env.s);
    if (env.s > (this.seqLocal.get(env.k) ?? 0)) this.seqLocal.set(env.k, env.s);
    if (isLocal) {
      while (this.localKeys.size > this.maxLocalStoreKeys || this.localStoreBytes > this.maxLocalStoreBytes) {
        const oldest = this.localKeys.values().next().value;
        if (oldest === undefined) break;
        this.removeRecord(oldest);
      }
    }
    if (!this.store.has(env.k)) {
      this.stats.storesRejected += 1;
      return { accepted: false, reason: 'local-store-budget' };
    }
    this.stats.storesAccepted += 1;
    this.stats.recordsStored += 1;
    this.notifyWatchers(env, from);
    this.opts.onRecord?.(env, from);
    return { accepted: true };
  }

  /** 每来源 IP 的入站限速（滑动 60 秒窗口）；超限丢弃，压平反射放大/洪泛。 */
  rateOk(ip, at = this.now()) {
    let m = this.ipRecent.get(ip);
    if (!m) {
      if (this.ipRecent.size >= DHT_IP_RATE_MAX) this.ipRecent.delete(this.ipRecent.keys().next().value);
      m = { buf: new Float64Array(DHT_PEER_RATE_PER_MIN), start: 0, count: 0, lastAt: at };
      this.ipRecent.set(ip, m);
    }
    if (at + 1000 < m.lastAt) { m.start = 0; m.count = 0; }
    const cutoff = at - 60_000;
    while (m.count && m.buf[m.start] <= cutoff) { m.start = (m.start + 1) % DHT_PEER_RATE_PER_MIN; m.count--; }
    if (m.count >= DHT_PEER_RATE_PER_MIN) return false;
    m.buf[(m.start + m.count) % DHT_PEER_RATE_PER_MIN] = at;
    m.count++; m.lastAt = at;
    return true;
  }

  notifyWatchers(env, from) {
    for (const [key, list] of this.watchers) {
      if (key !== '*' && key !== env.k) continue;
      for (const cb of list) { try { cb(env, from); } catch { /* 订阅者异常不影响节点 */ } }
    }
  }

  /* ── 收包处理 ── */

  async handleDatagram(raw, host, port) {
    // 防滥用入口：报文大小上限 + 每来源 IP 限速（超限静默丢弃，只记账）。
    if (raw.length > MAX_DGRAM_BYTES) { this.stats.dgramDropped += 1; return; }
    if (!this.rateOk(this.normHost(host))) { this.stats.dgramRateLimited += 1; return; }
    let xiaoXi;
    try { xiaoXi = JSON.parse(raw.toString('utf8')); } catch { return; }
    if (!xiaoXi || typeof xiaoXi !== 'object') return;
    this.stats.rpcRecv += 1;
    const t = typeof xiaoXi.t === 'string' ? xiaoXi.t : '';
    const rid = typeof xiaoXi.rid === 'string' ? xiaoXi.rid : '';
    const peer = { host: this.normHost(host), port };
    const sender = this.contactFromWire({ id: xiaoXi.id, host: peer.host, port });
    if (sender) this.learn(sender, peer);

    // 0) 这是我发出的某条 RPC 的回包？直接结算（带 rid + 目标地址匹配 + 不是请求）
    const p = rid ? this.pending.get(rid) : undefined;
    const shiFouQingQiu = Object.prototype.hasOwnProperty.call(xiaoXi, 'reply');
    if (rid && p && !shiFouQingQiu && (t === p.replyType || t === 'error')
      && this.normHost(p.target.host) === peer.host && p.target.port === peer.port) {
      this.resolvePending(rid, xiaoXi);
      return;
    }

    // 1) 内置 RPC
    switch (t) {
      case 'ping':
        this.reply(port, host, rid, 'pong', { from: this.selfWireContact() });
        return;
      case 'find_node': {
        let target = this.id;
        try {
          const b = fromB64u(String(xiaoXi.target || ''));
          if (b.length === DHT_ID_LENGTH) target = b;
        } catch { /* 默认自己 */ }
        /* 只散播我方**直接观察过**的节点（lastSeen>0）。原写法把只是听说的第三方条目
         * 一并回给对方，坏条目于是在全网互相转发、越传越多（WArmy R348 §4.2 实测）。
         * 未验证条目仍会被我方尝试查询（查到即升级为已验证），但不再替别人传播。 */
        const nodes = this.table.closest(target, this.table.size)
          .filter((c) => (c.lastSeen || 0) > 0)
          .slice(0, this.k)
          .map((c) => this.contactOf(c));
        if (!nodes.some((n) => n.id === b64u(this.id))) nodes.push(this.selfWireContact());
        this.reply(port, host, rid, 'nodes', { nodes: nodes.slice(0, this.k) });
        return;
      }
      case 'store': {
        const env = xiaoXi.env;
        const key = typeof xiaoXi.key === 'string' ? xiaoXi.key : '';
        // 键一致性：请求 key 必须与信封内记录键一致（防错位存储/投毒路由键）。
        if (!env || typeof env !== 'object' || !key || env.k !== key) {
          this.reply(port, host, rid, 'error', { reason: 'key-mismatch' });
          return;
        }
        const yiYanZheng = yanZhengJiLuFeng(env, {
          expectKey: key,
          groupKeys: null, // 存储方无需群密钥：只验签，不解密
          requireDecrypt: false, now: this.now,
        });
        if (!yiYanZheng.ok) {
          this.stats.storesRejected += 1;
          this.emit('error', `拒绝记录：${yiYanZheng.reason} ${yiYanZheng.detail ?? ''}`);
          this.reply(port, host, rid, 'error', { reason: yiYanZheng.reason });
          return;
        }
        const accepted = this.acceptRecord(env, peer);
        // 带上结构化 seen：对端据此跳号重发。记录 TTL 清掉后 seqSeen 仍在，
        // 只靠查询取不回高 seq，必须由拒收方告知已见值才能自愈。
        if (!accepted.accepted) { this.reply(port, host, rid, 'error', { reason: accepted.reason, ...(accepted.seen !== undefined ? { seen: accepted.seen } : {}) }); return; }
        this.emit('stored', `接受 ${env.k.slice(0, 12)} seq=${env.s}`);
        this.reply(port, host, rid, 'stored', { key: env.k });
        return;
      }
      case 'get': {
        const key = typeof xiaoXi.key === 'string' ? xiaoXi.key : '';
        const env = this.store.get(key);
        this.reply(port, host, rid, 'found', { key, envs: env ? [env] : [] });
        return;
      }
      default:
        if (rid) this.reply(port, host, rid, 'error', { reason: `unknown-rpc:${t}` });
        return;
    }
  }

  /** 本节点在别人路由表里的样子：advertiseHost 显式给出时用显式值，否则如实上报绑定地址 */
  selfWireContact() {
    const host = (this.opts.advertiseHost && String(this.opts.advertiseHost).trim())
      || (this.bound.host === '0.0.0.0' || this.bound.host === '::' ? '127.0.0.1' : this.bound.host);
    return { id: b64u(this.id), host, port: this.bound.port, fp: this.opts.zhiWen };
  }

  selfHost() {
    const adv = this.opts.advertiseHost && String(this.opts.advertiseHost).trim();
    if (adv) return adv;
    return (this.bound.host === '0.0.0.0' || this.bound.host === '::') ? '127.0.0.1' : this.bound.host;
  }

  contactOf(contact) {
    return { id: b64u(contact.id), host: contact.host, port: contact.port };
  }

  reply(port, host, rid, type, ti) {
    if (!rid) return;
    try {
      this.sendTo(host, port, Buffer.from(JSON.stringify({ t: type, rid, id: b64u(this.id), ...ti }), 'utf8'));
    } catch { /* ignore */ }
  }

  emit(type, detail, peer) {
    this.opts.onEvent?.({ type, detail, peer, ts: this.now() });
  }

  resolvePending(rid, reply) {
    const p = this.pending.get(rid);
    if (!p) return;
    clearTimeout(p.timer);
    this.pending.delete(rid);
    if (reply.t === 'error') { const e = new Error(`RPC ${p.replyType} 被拒绝：${JSON.stringify(reply)}`); e.reply = reply; p.reject(e); return; }
    p.resolve(reply);
  }

  /** 通用：把一条原始报文喂给节点（测试用） */
  async feedDatagram(raw, host, port) {
    await this.handleDatagram(Buffer.from(raw), host, port);
  }
}

/** 判断记录里的地址是否与本地地址相同（地址变了要重新宣告） */
export function tongYiDiZhi(a, b) {
  return a && b && a.host === b.host && a.port === b.port;
}
