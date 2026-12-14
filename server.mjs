






































import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import dgram from 'node:dgram';
import dns from 'node:dns';
import os from 'node:os';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { promisify } from 'node:util';
import { compareVersion, parseSemver, normalizeRelease, chooseUpdate, assetSuffix } from './update-sources.mjs';
import {
  DhtJieDian,
  DHT_PROTOCOL,
  DEFAULT_DHT_PORT,
  DEFAULT_RECORD_TTL_MS,
  DHT_REFRESH_MS,
  PUBLIC_DISCOVERY_KEY,
  base32,
  guiFanAnChors,
  jieXiDhtDiZhi,
  jiLuJian,
  warmyZhiWen,
} from './dht.mjs';
import { WsConn, isWsUpgrade, writeHandshake, WS_CLOSE } from './ws.mjs';
import { TunnelHub, normTunnelCfg, makeTunnelId, TUNNEL_CLOSE_REASONS } from './tunnel.mjs';
import { createProbeService, normProbeCfg, probeIdentify, PROBE_PATH } from './probe.mjs';
import { AcmeManager, createHttpChallengeStore, ACME_LETSENCRYPT_PROD, ACME_LETSENCRYPT_STAGING, ACME_GOOGLE_PROD, DNS_PROVIDERS } from './acme.mjs';


const REQ_BASE = (() => {
  if (typeof __filename !== 'undefined' && __filename) return __filename;
  if (process.argv[1]) return path.resolve(process.argv[1]);
  return path.join(process.cwd(), 'fwarmy.js');
})();
const require = createRequire(REQ_BASE);
let SEA = null;
try { SEA = require('node:sea'); } catch {  }
const IS_SEA = !!(SEA && typeof SEA.isSea === 'function' && SEA.isSea());

const SELF_FILE = (() => {
  try { return fileURLToPath(import.meta.url); } catch { return ''; }
})();
const HERE = SELF_FILE ? path.dirname(SELF_FILE) : (IS_SEA ? path.dirname(process.execPath) : process.cwd());

const APP_DIR = IS_SEA ? path.dirname(process.execPath) : HERE;
export const VERSION = '0.8.44';


const BUILTIN_CREDENTIALS = [
  { name: '公用', token: 'KuEfbuByYXqyXARdlPyiFL1K_GXPy7PvAeJtUYdOLdM' },
  { name: '公用1', token: 'wdSmhiYs_d89z3l5HU1kj5q2qqsQsKTCrJAngl5Bafc' },
];
export const PRODUCT = 'FWArmy';

const TTL_MS = 30_000;

export const UPSTREAM_TIMEOUT_MS = 8_000;

export const MESSAGE_WINDOW_MS = 24 * 60 * 60 * 1000;

export const BLACKLIST_TTL_MS = 30 * 24 * 60 * 60 * 1000;








export const REPLAY_MAX_PASSES = 2;

export const MAX_ROUTE = 128;
const MAX_REPLAY_ENTRIES = 50_000;
const MAX_BLACKLIST_ENTRIES = 50_000;
const MAX_ORIGIN_ENTRIES = 10_000;
const MAX_EXPAND_SOURCES = 5_000;
const MAX_UNAUTH_IPS = 20_000;

const MAX_FORWARD_PEERS = 3;
const MAX_MSG_ID = 128;

const INBOUND_RATE_PER_MIN = 240;
const INBOUND_BYTES_PER_MIN = 20 * 1024 * 1024;

const EXPAND_DEFAULT_PORT = 58588;

const CRED_DEFAULT_PORT = 59599;


export const MOBILE_PORT = 57577;


export function mobilePlaintextOk(socket, cfg) {
  return !!(cfg && cfg.tls && cfg.tls.mobilePlaintext !== false && Number(socket && socket.localPort) === MOBILE_PORT);
}
const DEFAULT_PORTS = [8787, CRED_DEFAULT_PORT, EXPAND_DEFAULT_PORT, MOBILE_PORT];

const R142_DEFAULT_PORTS = [8787, CRED_DEFAULT_PORT, EXPAND_DEFAULT_PORT, 443, 62666];

export const BUILTIN_EXPAND_TOKEN = 'QDOttcFD9jAaNiOfGZbaGo2EOjtE0HMeV0PJDLHv-sw';
const BUILTIN_EXPAND_PEERS = [
  
  { name: '公用', host: 'dht2.numumu.com', port: EXPAND_DEFAULT_PORT, fingerprint: 'a6e608b4b3cd5b1a0f8d9e169a197786917d5d866a55b14ffd533f23029292b6' },
  
  { name: '公用', host: 'dht.numumu.com', port: EXPAND_DEFAULT_PORT, fingerprint: '61e02f2259588a6aa1cf5a726141c4bd29c56553966afc4ee4e00dd26911c806' },
];

const DEFAULT_ANCHORS = ['dht.numumu.com', 'dht.numumu.com:62666', 'dht2.numumu.com', 'dht2.numumu.com:62666'];

const UI_LANGS = ['zh-CN', 'zh-TW', 'en-US', 'ja', 'ko', 'ru', 'es', 'fr', 'pt', 'eo', 'de', 'it', 'nl', 'pl', 'sv', 'cs', 'hu', 'da', 'nb', 'tr', 'uk', 'id', 'vi', 'th', 'hi', 'ar', 'fa'];

const MANUAL_ADDR_CHECK_MS = 5 * 60_000;

const UNAUTH_RATE_PER_MIN = 30;
const LIMIT_KEYS = ['ratePerMin', 'bytesPerMin', 'dailyRequests', 'dailyBytes', 'monthlyRequests', 'monthlyBytes', 'totalRequests', 'totalBytes', 'yearlyBytes'];
const DEFAULTS = {
  ratePerMin: 120,
  bytesPerMin: 10 * 1024 * 1024,
  dailyRequests: 0,
  dailyBytes: 50 * 1024 * 1024,
  monthlyRequests: 0,
  monthlyBytes: 1024 * 1024 * 1024,
  totalRequests: 0,
  totalBytes: 0,
  yearlyBytes: 10 * 1024 * 1024 * 1024,
  maxEnvelope: 64 * 1024,
  queuePerUser: 50,
  presenceTtlMs: 60_000,
  accepting: true,
  






  tls: {
    mode: 'self-signed', allowPlaintext: false, certFile: '', keyFile: '', hostnames: [],
    
    
    mobilePlaintext: true,
    
    
    domain: '', altNames: [], email: '', acmeDirectory: ACME_LETSENCRYPT_PROD,
    challenge: 'http-01', dnsProvider: 'duckdns', renewDaysBefore: 30, acmePort: 80,
  },
  







  dht: { enabled: true, udpPorts: [443, 62666], addresses: [], anchors: [], routeByDht: true, retryBaseMs: 1000 },
  






  tunnel: { enabled: false },
  





  probe: { enabled: true },
  ports: DEFAULT_PORTS, 
  
  addition: { texts: [] },
  
  autorestart: { enabled: false, intervalHours: 24, nextAt: 0 },
};
const CONFIG_RANGES = {
  
  
  
  
  
  ratePerMin: [1, 10000],
  bytesPerMin: [1, 10 * 1024 * 1024 * 1024],
  dailyRequests: [0, Number.MAX_SAFE_INTEGER],
  monthlyRequests: [0, Number.MAX_SAFE_INTEGER],
  totalRequests: [0, Number.MAX_SAFE_INTEGER],
  dailyBytes: [0, 1024 * 1024 * 1024 * 1024],
  monthlyBytes: [0, 10 * 1024 * 1024 * 1024 * 1024],
  totalBytes: [0, Number.MAX_SAFE_INTEGER],
  yearlyBytes: [0, 100 * 1024 * 1024 * 1024 * 1024],
  maxEnvelope: [1024, 16 * 1024 * 1024],
  queuePerUser: [1, 10_000],
  presenceTtlMs: [100, 24 * 3600 * 1000],
};
const validLimit = (k, v) => typeof v === 'number' && Number.isSafeInteger(v)
  && v >= CONFIG_RANGES[k][0] && v <= CONFIG_RANGES[k][1];
function parseLimits(raw = {}, current = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('bad-limits');
  const next = { ...current };
  for (const k of Object.keys(raw)) {
    if (!LIMIT_KEYS.includes(k)) throw new Error('bad-limit:' + k);
    const v = raw[k];
    if (v !== null && !validLimit(k, v)) throw new Error('bad-limit:' + k);
    next[k] = v; 
  }
  return Object.fromEntries(LIMIT_KEYS.map((k) => [k, next[k] ?? null]));
}
const ED_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const X_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');


const ED_PUB_CACHE = new Map();
const ED_PUB_CACHE_MAX = 50_000;
const edPub = (b64) => {
  const k = String(b64 || '');
  let o = ED_PUB_CACHE.get(k);
  if (!o) {
    o = crypto.createPublicKey({ key: Buffer.concat([ED_PREFIX, Buffer.from(k, 'base64')]), format: 'der', type: 'spki' });
    if (ED_PUB_CACHE.size >= ED_PUB_CACHE_MAX) {
      const oldest = ED_PUB_CACHE.keys().next().value;
      if (oldest !== undefined) ED_PUB_CACHE.delete(oldest);
    }
    ED_PUB_CACHE.set(k, o);
  }
  return o;
};
const xPub = (b64) => crypto.createPublicKey({ key: Buffer.concat([X_PREFIX, Buffer.from(String(b64), 'base64')]), format: 'der', type: 'spki' });
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

const sha256Hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const b64u = (b) => b.toString('base64url');
const dict = () => Object.create(null);
const pad2 = (n) => String(n).padStart(2, '0');
const dayKey = (d = new Date()) => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
const monthKey = (d = new Date()) => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}`;
const yearKey = (d = new Date()) => String(d.getFullYear());
const minuteKey = (d = new Date()) => `${dayKey(d)}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function advanceObjectWindow(window, sec) {
  if (sec <= window.newest) return;
  const cutoff = sec - 59;
  for (const [bucketSec, value] of window.buckets) {
    if (bucketSec >= cutoff) continue;
    window.sum.r -= value.r;
    window.sum.b -= value.b;
    window.buckets.delete(bucketSec);
  }
  window.newest = sec;
}
const lookup = promisify(dns.lookup);
const isIp = (h) => net.isIP(String(h || '')) !== 0;
const isPrivateIpv4 = (h) => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(h || ''));
  if (!m) return false;
  const a = Number(m[1]), b = Number(m[2]);
  return a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
};



export function messageCanonical({ msgId, origin, to, createdAt, envelope }) {
  return `fwarmy-msg|v1|${msgId}|${origin}|${to}|${createdAt}|${sha(envelope)}`;
}






export function additionCanonical({ msgId, addition, by }) {
  return `fwarmy-add|v1|${msgId}|${by}|${sha(addition)}`;
}
export function isMessageId(v) {
  return typeof v === 'string' && v.length >= 8 && v.length <= MAX_MSG_ID && /^[A-Za-z0-9_.:-]+$/.test(v);
}






export const PQ_BIND_SIZES = { kemPub: 1184, dsaPub: 1952, pqBindSig: 64 };
export function checkPqBinding({ did, kemPub, dsaPub, pqBindSig }, verifyEd) {
  const has = (v) => v !== undefined && v !== null && v !== '';
  if (!has(kemPub) && !has(dsaPub) && !has(pqBindSig)) return { ok: true, present: false };
  if (!(has(kemPub) && has(dsaPub) && has(pqBindSig))) return { ok: false, reason: 'partial' };
  const k = String(kemPub), d = String(dsaPub), s = String(pqBindSig);
  
  const roundTrip = (str, enc, want) => {
    try {
      const b = Buffer.from(str, enc);
      return b.length === want && b.toString(enc) === str ? b : null;
    } catch { return null; }
  };
  if (!roundTrip(k, 'base64url', PQ_BIND_SIZES.kemPub)) return { ok: false, reason: 'kemPub-malformed' };
  if (!roundTrip(d, 'base64url', PQ_BIND_SIZES.dsaPub)) return { ok: false, reason: 'dsaPub-malformed' };
  if (!roundTrip(s, 'base64', PQ_BIND_SIZES.pqBindSig)) return { ok: false, reason: 'pqBindSig-malformed' };
  if (!verifyEd(`warmy-pqbind|v1|${did}|${k}|${d}`, s)) return { ok: false, reason: 'signature' };
  return { ok: true, present: true, kemPub: k, dsaPub: d, pqBindSig: s };
}





export function orderDhtOutNodes(nodes, health) {
  const ok = (n) => ((health.get(n)?.ok || 0) > 0 ? 1 : 0);
  return nodes.filter((n) => n.listening).sort((a, b) => ok(b) - ok(a));
}
export async function dhtOutAttempt(nodes, health, op, good = (r) => r && r.ok !== false) {
  const ordered = orderDhtOutNodes(nodes, health);
  if (!ordered.length) return { ok: false, error: 'dht-not-running' };
  let last = { ok: false, error: 'dht-not-running' };
  for (const node of ordered) {
    try {
      const r = await op(node);
      if (good(r)) { health.set(node, { ok: 1, at: Date.now() }); return r; }
      last = r || last;
    } catch (e) {
      last = { ok: false, error: String((e && e.message) || e).slice(0, 200) };
    }
    health.set(node, { ok: 0, at: Date.now() });
  }
  return last;
}


let _pqcSupported = null;
export function pqcSupported() {
  if (_pqcSupported !== null) return _pqcSupported;
  try { crypto.generateKeyPairSync('ml-dsa-65'); _pqcSupported = true; } catch { _pqcSupported = false; }
  return _pqcSupported;
}
const MLDSA_PUB_RAW = 1952, MLDSA_SIG_BYTES = 3309;
const b64uToBuf = (s) => Buffer.from(String(s || ''), 'base64url');
const mlDsaPub = (rawB64u) => {
  const raw = b64uToBuf(rawB64u);
  if (raw.length !== MLDSA_PUB_RAW) throw new Error('bad-pq-pub-length');
  
  return crypto.createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', pub: String(rawB64u) }, format: 'jwk' });
};










export function verifyTunnelSig({ canonical, pub, sig, pubPq, sigPq }) {
  const hasPq = !!(pubPq && sigPq);
  const hasClassic = !!(pub && sig);
  const msg = Buffer.from(String(canonical), 'utf8');
  const classicOk = () => {
    try {
      const raw = Buffer.from(String(pub || ''), 'base64');
      const k = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' });
      return crypto.verify(null, msg, k, Buffer.from(String(sig || ''), 'base64'));
    } catch { return false; }
  };
  if (hasPq && pqcSupported()) {
    let pqOk = false;
    try {
      const s = b64uToBuf(sigPq);
      if (s.length !== MLDSA_SIG_BYTES) return { ok: false, error: 'bad-pq-sig-length' };
      pqOk = crypto.verify(null, msg, mlDsaPub(pubPq), s);
    } catch { pqOk = false; }
    
    return pqOk ? { ok: true, alg: 'ml-dsa-65' } : { ok: false, error: 'bad-pq-signature' };
  }
  if (hasPq && !pqcSupported()) {
    if (!hasClassic) return { ok: false, error: 'pq-unsupported' };
    return classicOk() ? { ok: true, alg: 'ed25519' } : { ok: false, error: 'bad-signature' };
  }
  if (!hasClassic) return { ok: false, error: 'bad-signature' };
  return classicOk() ? { ok: true, alg: 'ed25519' } : { ok: false, error: 'bad-signature' };
}
const msgKey = (msgId) => sha('msg|' + msgId).slice(0, 32);







function createSecretBox(dir) {
  let key = null;
  const env = process.env.FWARMY_MASTER_KEY || '';
  if (env) {
    key = crypto.scryptSync(env, 'fwarmy-secret-v1', 32);
  } else {
    const f = path.join(dir, 'secret.key');
    try {
      const b = fs.readFileSync(f);
      if (b.length === 32) key = b;
    } catch {  }
    if (!key) {
      key = crypto.randomBytes(32);
      try { fs.writeFileSync(f, key, { mode: 0o600 }); } catch {  }
    }
  }
  const seal = (plain, aad = '') => {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    c.setAAD(Buffer.from(String(aad)));
    const ct = Buffer.concat([c.update(Buffer.from(String(plain), 'utf8')), c.final()]);
    return `enc:v1:${iv.toString('base64')}:${c.getAuthTag().toString('base64')}:${ct.toString('base64')}`;
  };
  const open = (blob, aad = '') => {
    const s = String(blob || '');
    if (!s.startsWith('enc:v1:')) return s; 
    const p = s.split(':');
    if (p.length !== 5) return '';
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(p[2], 'base64'));
      d.setAAD(Buffer.from(String(aad)));
      d.setAuthTag(Buffer.from(p[3], 'base64'));
      return Buffer.concat([d.update(Buffer.from(p[4], 'base64')), d.final()]).toString('utf8');
    } catch { return ''; }
  };
  return { seal, open, encrypted: (s) => String(s || '').startsWith('enc:v1:') };
}


function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const a = [];
  while (n > 0) { a.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Buffer.from([0x80 | a.length, ...a]);
}
const derTlv = (tag, ...c) => { const b = Buffer.concat(c); return Buffer.concat([Buffer.from([tag]), derLen(b.length), b]); };
const derSeq = (...c) => derTlv(0x30, ...c);
const derSet = (...c) => derTlv(0x31, ...c);
const derInt = (v) => {
  let b;
  if (Buffer.isBuffer(v)) b = v;
  else {
    const a = []; let x = BigInt(v);
    if (x === 0n) a.push(0);
    while (x > 0n) { a.unshift(Number(x & 255n)); x >>= 8n; }
    b = Buffer.from(a);
  }
  while (b.length > 1 && b[0] === 0 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return derTlv(0x02, b);
};
const derOid = (s) => {
  const p = String(s).split('.').map(Number);
  const a = [40 * p[0] + p[1]];
  for (let i = 2; i < p.length; i++) {
    let v = p[i]; const tmp = [v & 0x7f];
    while ((v = Math.floor(v / 128)) > 0) tmp.unshift((v & 0x7f) | 0x80);
    a.push(...tmp);
  }
  return derTlv(0x06, Buffer.from(a));
};
const derUtf8 = (s) => derTlv(0x0c, Buffer.from(String(s), 'utf8'));
const derUtc = (d) => derTlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const derBits = (b) => derTlv(0x03, Buffer.from([0]), b);
const derOct = (b) => derTlv(0x04, b);
const derCtx = (n, ...c) => derTlv(0xa0 + n, ...c);
const derName = (cn) => derSeq(derSet(derSeq(derOid('2.5.4.3'), derUtf8(cn))));
const derExt = (id, critical, value) => derSeq(derOid(id), ...(critical ? [derTlv(0x01, Buffer.from([0xff]))] : []), derOct(value));


export function generateSelfSignedCert({ commonName = 'FWArmy', hostnames = [], ips = [] } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const now = Date.now();
  const alg = derSeq(derOid('1.2.840.10045.4.3.2'));
  const nm = derName(commonName);
  const san = [];
  const dnsNames = [...new Set(['localhost', ...hostnames].filter(Boolean))].slice(0, 16);
  for (const h of dnsNames) san.push(derTlv(0x82, Buffer.from(h)));
  const ipList = [...new Set(['127.0.0.1', '::1', ...ips].filter(Boolean))].slice(0, 16);
  for (const ip of ipList) {
    const fam = net.isIP(ip);
    if (fam === 4) san.push(derTlv(0x87, Buffer.from(ip.split('.').map(Number))));
    else if (fam === 6) {
      try {
        const x = new Uint8Array(16);
        const [head, tail] = ip.split('::');
        const h = head ? head.split(':') : [];
        const t = tail ? tail.split(':') : [];
        const parts = [];
        if (ip.includes('::')) {
          const need = 8 - h.length - t.length;
          parts.push(...h); for (let i = 0; i < Math.max(0, need); i++) parts.push('0'); parts.push(...t);
        } else parts.push(...ip.split(':'));
        if (parts.length === 8) {
          for (let i = 0; i < 8; i++) { const v = parseInt(parts[i] || '0', 16); x[i * 2] = (v >> 8) & 0xff; x[i * 2 + 1] = v & 0xff; }
          san.push(derTlv(0x87, Buffer.from(x)));
        }
      } catch {  }
    }
  }
  const exts = derSeq(
    derExt('2.5.29.19', true, derSeq()), 
    derExt('2.5.29.15', true, derBits(Buffer.from([0x80]))), 
    derExt('2.5.29.37', false, derSeq(derOid('1.3.6.1.5.5.7.3.1'))), 
    ...(san.length ? [derExt('2.5.29.17', false, derSeq(...san))] : []),
  );
  const tbs = derSeq(
    derCtx(0, derInt(2)),
    derInt(crypto.randomBytes(16)),
    alg,
    nm,
    derSeq(derUtc(new Date(now - 86400000)), derUtc(new Date(now + 3650 * 86400000))),
    nm,
    spki,
    derCtx(3, exts),
  );
  const sig = crypto.sign('sha256', tbs, privateKey);
  const cert = derSeq(tbs, alg, derBits(sig));
  const certPem = `-----BEGIN CERTIFICATE-----\n${cert.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const fingerprint = crypto.createHash('sha256').update(cert).digest('hex');
  return { certPem, keyPem, fingerprint };
}
function certFingerprint(pem) {
  try { return crypto.createHash('sha256').update(new crypto.X509Certificate(pem).raw).digest('hex'); } catch { return ''; }
}









const OUTBOUND_AGENTS = new Map(); 
const OUTBOUND_AGENT_MAX = 32;
const OUTBOUND_CA_CACHE = new Map(); 
function outboundAgentKey(o) {
  const t = o.tls || {};
  return `${t.mode || 'off'}|${Number(o.port) || 80}|${String(o.host)}|${t.servername || ''}|${t.caFile || ''}`;
}
async function rawHttpRequest(o) {
  const mode = o.tls && o.tls.mode ? o.tls.mode : 'off';
  if (mode === 'pin') return rawHttpPin(o);
  return rawHttpPool(o);
}

async function rawHttpPin(o) {
  const t0 = Date.now();
  const host = String(o.host || '');
  const port = Number(o.port) || 80;
  const timeoutMs = Math.max(100, Number(o.timeoutMs) || UPSTREAM_TIMEOUT_MS);
  const body = Buffer.from(String(o.body ?? ''), 'utf8');
  const headers = { host: `${host.includes(':') ? `[${host}]` : host}:${port}`, 'content-type': 'application/json', 'content-length': String(body.length), connection: 'close', ...(o.headers || {}) };
  const want = String(o.tls.fingerprint || '').toLowerCase();
  let fingerprint = '';
  return await new Promise((resolve, reject) => {
    let done = false;
    const finish = (err, val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch {  }
      if (err) reject(err); else resolve(val);
    };
    const timer = setTimeout(() => finish(new Error('timeout')), timeoutMs);
    const opt = {
      host, port, minVersion: 'TLSv1.2', rejectUnauthorized: false,
      servername: (o.tls && o.tls.servername) || (isIp(host) ? undefined : host),
    };
    if (o.tls && o.tls.caFile) {
      let ca = OUTBOUND_CA_CACHE.get(o.tls.caFile);
      if (ca === undefined) { try { ca = fs.readFileSync(o.tls.caFile); } catch { ca = null; } OUTBOUND_CA_CACHE.set(o.tls.caFile, ca); }
      if (ca) opt.ca = ca;
    }
    const socket = tls.connect(opt);
    socket.once('error', (e) => finish(e));
    socket.once('secureConnect', () => {
      try {
        const peer = socket.getPeerCertificate();
        fingerprint = peer && peer.raw ? crypto.createHash('sha256').update(peer.raw).digest('hex') : '';
        if (!want) return finish(new Error('fingerprint-required'));
        if (fingerprint !== want) return finish(new Error('fingerprint-mismatch'));
      } catch (e) { return finish(e); }
      sendRequest();
    });
    function sendRequest() {
      const head = `${o.method || 'GET'} ${o.path || '/'} HTTP/1.1\r\n`
        + Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\r\n') + '\r\n\r\n';
      try { socket.write(head); if (body.length) socket.write(body); } catch (e) { return finish(e); }
      const chunks = [];
      let n = 0;
      socket.on('data', (d) => {
        n += d.length;
        if (n > 512 * 1024) return finish(new Error('response-too-large'));
        chunks.push(d);
      });
      socket.on('end', () => {
        const all = Buffer.concat(chunks);
        const i = all.indexOf('\r\n\r\n');
        if (i < 0) return finish(new Error('bad-response'));
        const headText = all.subarray(0, i).toString('utf8');
        const lines = headText.split('\r\n');
        const status = Number((lines[0] || '').split(' ')[1]) || 0;
        const hdrs = {};
        for (const line of lines.slice(1)) {
          const k = line.indexOf(':');
          if (k > 0) hdrs[line.slice(0, k).trim().toLowerCase()] = line.slice(k + 1).trim();
        }
        let buf = all.subarray(i + 4);
        if (/chunked/i.test(hdrs['transfer-encoding'] || '')) buf = dechunk(buf);
        else if (hdrs['content-length']) buf = buf.subarray(0, Number(hdrs['content-length']) || buf.length);
        const text = buf.toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {  }
        finish(null, { status, headers: hdrs, text, json, fingerprint, secure: true, ms: Date.now() - t0 });
      });
    }
  });
}

async function rawHttpPool(o) {
  const t0 = Date.now();
  const host = String(o.host || '');
  const port = Number(o.port) || 80;
  const timeoutMs = Math.max(100, Number(o.timeoutMs) || UPSTREAM_TIMEOUT_MS);
  const body = Buffer.from(String(o.body ?? ''), 'utf8');
  const headers = { host: `${host.includes(':') ? `[${host}]` : host}:${port}`, 'content-type': 'application/json', 'content-length': String(body.length), ...(o.headers || {}) };
  const mode = o.tls && o.tls.mode ? o.tls.mode : 'off';
  const secure = mode !== 'off';
  const key = outboundAgentKey(o);
  let ent = OUTBOUND_AGENTS.get(key);
  if (!ent) {
    const agentOpts = { keepAlive: true, maxSockets: 8, maxTotalSockets: 64, keepAliveMsecs: 2000 };
    const agent = secure ? new https.Agent(agentOpts) : new http.Agent(agentOpts);
    if (OUTBOUND_AGENTS.size >= OUTBOUND_AGENT_MAX) {
      const k0 = OUTBOUND_AGENTS.keys().next().value;
      if (k0 !== undefined) OUTBOUND_AGENTS.delete(k0);
    }
    ent = { agent, fingerprint: '' };
    OUTBOUND_AGENTS.set(key, ent);
  }
  const lib = secure ? https : http;
  return await new Promise((resolve, reject) => {
    let fp = ent.fingerprint;
    const reqOpts = {
      host, port, method: o.method || 'GET', path: o.path || '/', headers, agent: o.noPool ? false : ent.agent, timeout: timeoutMs,
    };
    if (secure) {
      reqOpts.minVersion = 'TLSv1.2';
      reqOpts.rejectUnauthorized = mode === 'verify';
      reqOpts.servername = (o.tls && o.tls.servername) || (isIp(host) ? undefined : host);
      if (o.tls && o.tls.caFile) {
        let ca = OUTBOUND_CA_CACHE.get(o.tls.caFile);
        if (ca === undefined) { try { ca = fs.readFileSync(o.tls.caFile); } catch { ca = null; } OUTBOUND_CA_CACHE.set(o.tls.caFile, ca); }
        if (ca) reqOpts.ca = ca;
      }
    }
    const req = lib.request(reqOpts, (res) => {
      const bu = []; let n = 0;
      res.on('data', (d) => {
        n += d.length;
        if (n > 512 * 1024) { req.destroy(new Error('response-too-large')); return; }
        bu.push(d);
      });
      res.on('end', () => {
        ent.fingerprint = fp || ent.fingerprint;
        const text = Buffer.concat(bu).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {  }
        resolve({ status: res.statusCode, headers: res.headers, text, json, fingerprint: fp, secure, ms: Date.now() - t0 });
      });
    });
    if (secure) {
      req.on('socket', (sock) => {
        if (!sock || !sock.encrypted) return;
        const read = () => {
          try { const c = sock.getPeerCertificate(); if (c && c.raw) fp = crypto.createHash('sha256').update(c.raw).digest('hex'); } catch {  }
        };
        
        
        
        read();
        sock.once('secureConnect', read);
      });
    }
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => reject(e));
    if (body.length) req.write(body);
    req.end();
  });
}
function dechunk(buf) {
  const out = [];
  let p = 0;
  while (p < buf.length) {
    const e = buf.indexOf('\r\n', p);
    if (e < 0) break;
    const n = parseInt(buf.subarray(p, e).toString('ascii').trim(), 16);
    if (!Number.isFinite(n) || n <= 0) break;
    out.push(buf.subarray(e + 2, e + 2 + n));
    p = e + 2 + n + 2;
  }
  return Buffer.concat(out);
}

function localAddresses() {
  const out = [];
  for (const [iface, list] of Object.entries(os.networkInterfaces())) {
    for (const it of list || []) {
      if (!it.address) continue;
      out.push({ iface, address: it.address, family: it.family, internal: !!it.internal, private: it.family === 'IPv4' ? isPrivateIpv4(it.address) : /^fe80:/i.test(it.address) });
    }
  }
  return out;
}




export function parseArgs(argv = []) {
  const o = { port: 8787, host: '0.0.0.0', open: null, data: '', quiet: false, logFile: '', portExplicit: false, noTray: false };
  for (const a of argv) {
    if (a.startsWith('--port=')) { o.port = Number(a.slice(7)); o.portExplicit = true; }
    else if (a.startsWith('--host=')) o.host = a.slice(7) || '0.0.0.0';
    else if (a.startsWith('--data=')) o.data = a.slice(7);
    else if (a.startsWith('--log-file=')) o.logFile = a.slice(11);
    else if (a === '--open') o.open = true;
    else if (a === '--no-open' || a === '--headless') o.open = false;
    else if (a === '--quiet') o.quiet = true;
    else if (a === '--no-tray') o.noTray = true; 
  }
  if (!Number.isFinite(o.port) || o.port < 1 || o.port > 65535) o.port = 8787;
  return o;
}

function resolveDataDir(optData) {
  if (optData) return path.resolve(optData);
  const env = process.env.FWARMY_DATA || process.env.WARMY_RELAY_DATA; 
  if (env) return path.resolve(env);
  return path.join(APP_DIR, 'data');
}

function writeJsonAtomic(file, obj, mode = 0o600, compact = false) {
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(3).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2), { encoding: 'utf8', mode });
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    
    try { fs.rmSync(tmp, { force: true }); } catch {  }
    throw e;
  }
}

function writeTextAtomic(file, text, mode = 0o600) {
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(3).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, text, { encoding: 'utf8', mode });
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.rmSync(tmp, { force: true }); } catch {  }
    throw e;
  }
}
function emptyAgg() {
  return { requests: 0, bytesIn: 0, bytesOut: 0, relayed: 0, delivered: 0, rejected: 0, offline: 0 };
}
function normAgg(b) {
  const o = emptyAgg();
  if (b && typeof b === 'object') for (const k of Object.keys(o)) o[k] = Number(b[k]) || 0;
  return o;
}
function emptyStats() {
  return {
    v: 1,
    since: new Date().toISOString(),
    credentials: {},
    unauthorized: 0,
    peakPerMin: 0,
    peakAt: 0,
    minute: { key: '', n: 0 },
  };
}
function normMap(m) {
  const out = {};
  if (m && typeof m === 'object') for (const [k, v] of Object.entries(m)) out[k] = normAgg(v);
  return out;
}
function normCredStats(c, id) {
  return {
    id,
    name: String(c && c.name || ''),
    createdAt: String(c && c.createdAt || ''),
    deletedAt: Number(c && c.deletedAt) || 0,
    total: normAgg(c && c.total),
    days: normMap(c && c.days),
    months: normMap(c && c.months),
    years: normMap(c && c.years),
    peakPerMin: Number(c && c.peakPerMin) || 0,
    peakAt: Number(c && c.peakAt) || 0,
    lastMinute: { key: String(c && c.lastMinute && c.lastMinute.key || ''), n: Number(c && c.lastMinute && c.lastMinute.n) || 0 },
    lastUsed: Number(c && c.lastUsed) || 0,
  };
}
function normStats(raw) {
  const out = emptyStats();
  if (!raw || typeof raw !== 'object') return out;
  out.since = String(raw.since || out.since);
  out.unauthorized = Number(raw.unauthorized) || 0;
  out.peakPerMin = Number(raw.peakPerMin) || 0;
  out.peakAt = Number(raw.peakAt) || 0;
  out.minute = { key: String(raw.minute && raw.minute.key || ''), n: Number(raw.minute && raw.minute.n) || 0 };
  for (const [id, c] of Object.entries(raw.credentials || {})) out.credentials[id] = normCredStats(c, id);
  return out;
}
function pruneMap(m, keep) {
  const keys = Object.keys(m).sort().reverse();
  for (const k of keys.slice(keep)) delete m[k];
}


function emptySide() {
  return { total: emptyAgg(), days: {}, months: {}, lastAt: 0, lastResult: '' };
}
function normSide(raw) {
  const o = emptySide();
  if (raw && typeof raw === 'object') {
    o.total = normAgg(raw.total);
    o.days = normMap(raw.days);
    o.months = normMap(raw.months);
    o.lastAt = Number(raw.lastAt) || 0;
    o.lastResult = String(raw.lastResult || '').slice(0, 120);
  }
  return o;
}
function normTlsPeer(raw) {
  const t = raw && typeof raw === 'object' ? raw : {};
  const mode = t.mode === 'off' || t.mode === 'verify' ? t.mode : 'pin';
  const fp = String(t.fingerprint || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  return {
    mode,
    fingerprint: fp.length === 64 ? fp : '',
    servername: String(t.servername || '').slice(0, 253),
    caFile: String(t.caFile || '').slice(0, 500),
  };
}
function emptyExpand() {
  return {
    v: 2,
    instanceId: crypto.randomBytes(8).toString('hex'),
    identity: { pub: '', priv: '' },
    inbound: [],
    outbound: [],
    stats: { inbound: emptySide(), outbound: emptySide(), perOutbound: dict(), perSource: dict(), perInbound: dict() },
  };
}
function normInbound(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const hash = String(raw.hash || raw.tokenHash || '');
  if (!/^[0-9a-f]{64}$/.test(hash)) return null;
  const port = Number(raw.port);
  const tail5 = String(raw.tail5 || '').slice(0, 5);
  return {
    id: String(raw.id || crypto.randomUUID()),
    name: String(raw.name || '接入凭据').slice(0, 40),
    hash,
    tail5, 
    masked: tail5 ? '…' + tail5 : ('…' + hash.slice(30, 35) + '…' + hash.slice(-5)),
    port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 0,
    addr: String(raw.addr || '').slice(0, 253),
    createdAt: Number(raw.createdAt) || 0,
    lastAt: Number(raw.lastAt) || 0,
    lastResult: String(raw.lastResult || '').slice(0, 120),
    disabled: raw.disabled === true,
    limits: raw.limits && typeof raw.limits === 'object' ? normLimitsStored(raw.limits) : null,
    expiresAt: Number(raw.expiresAt) > 0 ? Number(raw.expiresAt) : 0,
  };
}
function normLimitsStored(raw) {
  const out = {};
  for (const k of LIMIT_KEYS) {
    const v = raw[k];
    out[k] = v === null || v === undefined ? null : (typeof v === 'number' && validLimit(k, v) ? v : null);
  }
  return out;
}
function normOutbound(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const host = String(raw.host || '').trim();
  const port = Number(raw.port);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return {
    id: String(raw.id || crypto.randomUUID()),
    name: String(raw.name || host).slice(0, 40),
    host, port,
    credential: String(raw.credential || ''),
    hint: String(raw.hint || '').slice(0, 4), 
    tls: normTlsPeer(raw.tls),
    enabled: raw.enabled !== false,
    builtin: raw.builtin === true, 
    createdAt: Number(raw.createdAt) || Date.now(),
    lastTest: Number(raw.lastTest) || 0,
    lastTestOk: raw.lastTestOk === true,
    
    instanceId: String(raw.instanceId || '').slice(0, 64),
    identityPub: String(raw.identityPub || '').slice(0, 100),
  };
}
function normExpand(raw) {
  const o = emptyExpand();
  if (!raw || typeof raw !== 'object') return o;
  o.instanceId = String(raw.instanceId || o.instanceId).slice(0, 64);
  const idn = raw.identity && typeof raw.identity === 'object' ? raw.identity : {};
  o.identity = { pub: String(idn.pub || ''), priv: String(idn.priv || '') };
  if (Array.isArray(raw.inbound)) o.inbound = raw.inbound.map(normInbound).filter(Boolean);
  else {
    const one = normInbound(raw.inbound);
    if (one) { one.name = '旧版接入凭据'; one.createdAt = one.createdAt || Date.now(); o.inbound = [one]; }
  }
  o.outbound = Array.isArray(raw.outbound) ? raw.outbound.map(normOutbound).filter(Boolean) : [];
  const st = raw.stats && typeof raw.stats === 'object' ? raw.stats : {};
  o.stats.inbound = normSide(st.inbound);
  o.stats.outbound = normSide(st.outbound);
  for (const [k, v] of Object.entries(st.perOutbound || {})) o.stats.perOutbound[k] = normSide(v);
  for (const [k, v] of Object.entries(st.perSource || {})) o.stats.perSource[String(k)] = normSide(v);
  for (const [k, v] of Object.entries(st.perInbound || {})) o.stats.perInbound[String(k)] = normSide(v);
  return o;
}
function normTlsCfg(raw) {
  const d = DEFAULTS.tls;
  const t = raw && typeof raw === 'object' ? raw : {};
  const mode = t.mode === 'off' || t.mode === 'user-cert' || t.mode === 'acme' ? t.mode : 'self-signed';
  const num = (v, lo, hi, def) => { const n = Number(v); return Number.isFinite(n) && n >= lo && n <= hi ? Math.floor(n) : def; };
  const dirs = [ACME_LETSENCRYPT_PROD, ACME_LETSENCRYPT_STAGING, ACME_GOOGLE_PROD];
  const dir = String(t.acmeDirectory || '').trim();
  return {
    mode,
    allowPlaintext: t.allowPlaintext === true,
    mobilePlaintext: t.mobilePlaintext !== false, 
    certFile: String(t.certFile || '').slice(0, 500),
    keyFile: String(t.keyFile || '').slice(0, 500),
    
    
    
    mobileCertFile: String(t.mobileCertFile || '').slice(0, 500),
    mobileKeyFile: String(t.mobileKeyFile || '').slice(0, 500),
    
    
    addedCertFile: String(t.addedCertFile || '').slice(0, 500),
    addedKeyFile: String(t.addedKeyFile || '').slice(0, 500),
    
    
    
    
    
    addedCertPorts: (() => {
      const raw = Array.isArray(t.addedCertPorts) ? t.addedCertPorts : [MOBILE_PORT];
      const out = [...new Set(raw.map((x) => Number(x)).filter((x) => Number.isInteger(x) && x >= 1 && x <= 65535))];
      return out.length ? out.slice(0, 16) : [MOBILE_PORT];
    })(),
    hostnames: Array.isArray(t.hostnames) ? t.hostnames.map((x) => String(x).slice(0, 253)).filter(Boolean).slice(0, 16) : d.hostnames,
    domain: String(t.domain || '').trim().toLowerCase().slice(0, 253),
    altNames: Array.isArray(t.altNames) ? t.altNames.map((x) => String(x).trim().toLowerCase().slice(0, 253)).filter(Boolean).slice(0, 8) : [],
    email: String(t.email || '').trim().slice(0, 200),
    
    acmeDirectory: dirs.includes(dir) ? dir : d.acmeDirectory,
    challenge: t.challenge === 'dns-01' ? 'dns-01' : 'http-01',
    dnsProvider: Object.prototype.hasOwnProperty.call(DNS_PROVIDERS, String(t.dnsProvider || '')) ? String(t.dnsProvider) : d.dnsProvider,
    renewDaysBefore: num(t.renewDaysBefore, 1, 90, d.renewDaysBefore),
    acmePort: num(t.acmePort, 1, 65535, d.acmePort),
  };
}




function normDnsCredential(raw, provider) {
  const t = raw && typeof raw === 'object' ? raw : {};
  const s = (v, n) => String(v || '').trim().slice(0, n);
  if (provider === 'duckdns') return { token: s(t.token, 200) };
  if (provider === 'cloudflare') return { apiToken: s(t.apiToken, 300) };
  if (provider === 'webhook') {
    const url = s(t.url, 500);
    
    return { url: /^https:\/\//i.test(url) ? url : '', token: s(t.token, 300), method: t.method === 'PUT' ? 'PUT' : 'POST', domain: s(t.domain, 253) };
  }
  return {};
}

function normPorts(raw, def = DEFAULT_PORTS, max = 16) {
  const list = Array.isArray(raw) ? raw : [];
  const out = [];
  const seen = new Set();
  for (const p of list) {
    const n = Math.floor(Number(p));
    if (!Number.isInteger(n) || n < 1 || n > 65535 || seen.has(n)) continue;
    seen.add(n);
    out.push(n);
    if (out.length >= max) break;
  }
  return out.length ? out : [...def];
}

function normAddrList(raw) {
  const list = Array.isArray(raw) ? raw : [];
  const out = [];
  const seen = new Set();
  for (const x of list) {
    let o = x;
    if (typeof x === 'string') {
      const s = String(x).trim();
      const i = s.lastIndexOf(':');
      if (i <= 0 || !/^\d{1,5}$/.test(s.slice(i + 1)) || /[\s/?#]/.test(s.slice(0, i))) continue;
      o = { host: s.slice(0, i), port: Number(s.slice(i + 1)) };
    }
    const obj = o && typeof o === 'object' ? o : {};
    const host = String(obj.host || '').trim().slice(0, 253);
    const port = Math.floor(Number(obj.port));
    if (!host || /[\s/?#]/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    const key = `${host}|${port}`.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ host, port, enabled: obj.enabled !== false, manual: true });
    if (out.length >= 16) break;
  }
  return out;
}


const ADDITION_MAX_TEXTS = 1000;
const ADDITION_MAX_BYTES = 120; 

function validAdditionText(s) {
  if (typeof s !== 'string') return false;
  if (Buffer.byteLength(s, 'utf8') > ADDITION_MAX_BYTES) return false;
  if (/[\x00-\x08\x0A-\x1F\x7F]/.test(s)) return false; 
  if (/[<>&"']/.test(s)) return false; 
  return s.trim().length > 0;
}

function truncateUtf8Bytes(s, maxBytes) {
  const buf = Buffer.from(String(s), 'utf8');
  if (buf.length <= maxBytes) return String(s);
  return buf.subarray(0, maxBytes).toString('utf8').replace(/[\uFFFD]+$/, '') || '';
}

function normAdditionTexts(raw) {
  const list = Array.isArray(raw) ? raw : [];
  const out = [];
  const seen = new Set();
  for (const x of list) {
    let s = String(x || '').trim().slice(0, ADDITION_MAX_BYTES + 16);
    if (Buffer.byteLength(s, 'utf8') > ADDITION_MAX_BYTES) s = truncateUtf8Bytes(s, ADDITION_MAX_BYTES).trim();
    if (!validAdditionText(s) || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
    if (out.length >= ADDITION_MAX_TEXTS) break;
  }
  return out;
}

function toHalfWidth(s) {
  return String(s || '')
    .replace(/[０-９]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xFEE0))
    .replace(/[：]/g, ':').replace(/[，；]/g, ',');
}

function normCredAddition(raw) {
  if (raw === undefined || raw === null) return null;
  const o = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const mode = ['off', 'random', 'sequence', 'weighted'].includes(o.mode) ? o.mode : 'off';
  const weights = {};
  if (o.weights && typeof o.weights === 'object' && !Array.isArray(o.weights)) {
    for (const k of Object.keys(o.weights)) {
      const key = toHalfWidth(k);
      const idx = Math.floor(Number(key));
      const w = Number(toHalfWidth(o.weights[k]));
      if (/^\d+$/.test(key.trim()) && Number.isInteger(idx) && idx >= 1 && idx <= ADDITION_MAX_TEXTS && Number.isFinite(w) && w >= 0) weights[String(idx)] = Math.floor(w);
    }
  }
  return { mode, weights };
}
function normDhtCfg(raw) {
  const d = DEFAULTS.dht;
  const t = raw && typeof raw === 'object' ? raw : {};
  let udpPorts = normPorts(t.udpPorts, d.udpPorts, 8);
  if (!Array.isArray(t.udpPorts) || !t.udpPorts.length) {
    
    const envPorts = String(process.env.FWARMY_DHT_PORTS || '').split(/[, ]+/).map(Number)
      .filter((x) => Number.isInteger(x) && x >= 1 && x <= 65535);
    if (envPorts.length) udpPorts = envPorts;
  }
  return {
    enabled: true, 
    udpPorts,
    pausedUdpPorts: normPorts(t.pausedUdpPorts, [], 8), 
    addresses: normAddrList(t.addresses),
    pausedAuto: Array.isArray(t.pausedAuto)
      ? [...new Set(t.pausedAuto.map((x) => String(x || '').trim()).filter((s) => /^(IPv4|IPv6)\|\d+$/.test(s)))]
      : [], 
    anchors: guiFanAnChors(t.anchors),
    routeByDht: t.routeByDht !== false,
    retryBaseMs: Math.max(200, Math.min(60_000, Number(t.retryBaseMs) || d.retryBaseMs)),
  };
}
export function expandBaseUrl(p) {
  return `http://${String(p.host).includes(':') ? `[${p.host}]` : p.host}:${p.port}`;
}




export function parseExpandToken(token) {
  const t = String(token || '').trim();
  if (!t.startsWith('fwnexp_v2_')) return null;
  try {
    const j = JSON.parse(Buffer.from(t.slice('fwnexp_v2_'.length), 'base64url').toString('utf8'));
    const host = String(j.h || '').trim();
    const port = Number(j.p);
    if (!host || /[\s/?#]/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port };
  } catch { return null; }
}
function peerTls(p) { return normTlsPeer(p && p.tls); }
function peerScheme(p) { return peerTls(p).mode === 'off' ? 'http' : 'https'; }
function peerUrl(p) { return `${peerScheme(p)}://${String(p.host).includes(':') ? `[${p.host}]` : p.host}:${p.port}`; }
function aggAdd(target, add) {
  for (const k of Object.keys(emptyAgg())) target[k] += Number(add[k]) || 0;
}


export function displayWidth(s) {
  let n = 0;
  for (const ch of String(s)) {
    const cp = ch.codePointAt(0) || 0;
    const wide = (cp >= 0x1100 && cp <= 0x115f) || (cp >= 0x2e80 && cp <= 0xa4cf)
      || (cp >= 0xac00 && cp <= 0xd7a3) || (cp >= 0xf900 && cp <= 0xfaff)
      || (cp >= 0xfe10 && cp <= 0xfe6f) || (cp >= 0xff00 && cp <= 0xff60)
      || (cp >= 0xffe0 && cp <= 0xffe6) || (cp >= 0x1f300 && cp <= 0x1faff)
      || (cp >= 0x20000 && cp <= 0x3fffd);
    n += wide ? 2 : 1;
  }
  return n;
}
export function padCell(s, width, right = false) {
  const t = String(s == null ? '' : s);
  const fill = ' '.repeat(Math.max(0, width - displayWidth(t)));
  return right ? fill + t : t + fill;
}
export function renderTable(headers, rows, aligns = []) {
  const widths = headers.map((h, i) => Math.max(displayWidth(h), ...rows.map((r) => displayWidth(r[i] == null ? '' : r[i]))));
  const line = (cells) => cells.map((c, i) => padCell(c, widths[i], aligns[i] === 'right')).join('  ');
  return [line(headers), widths.map((w) => '-'.repeat(w)).join('  '), ...rows.map(line)].join('\n');
}


export const isV4 = (s) => { const p = String(s).split('.'); return p.length === 4 && p.every((x) => x !== '' && !isNaN(Number(x)) && Number(x) >= 0 && Number(x) <= 255); };
export const isV6 = (s) => /^[0-9a-fA-F:]+$/.test(String(s)) && String(s).includes(':') && !isV4(s);
export function extractIpFromText(txt, family) {
  const s = String(txt || '');
  if (family === 4) {
    const m = s.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
    return m && isV4(m[1]) ? m[1] : '';
  }
  const m = s.match(/([0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F]{1,4}/);
  return m && isV6(m[0]) ? m[0] : '';
}




export async function startServer(options = {}) {
  const opt = parseArgs(options.argv || []);
  if (options.port) opt.port = options.port;
  if (options.host) opt.host = options.host;
  if (options.open !== undefined) opt.open = options.open;
  const DATA = resolveDataDir(options.data || opt.data);
  const IMPORT_CRED_FILE = path.join(DATA, 'import-credentials.txt'); 
  const CK = path.join(DATA, 'credentials.json');
  const CFG_FILE = path.join(DATA, 'config.json');
  const STATS_FILE = path.join(DATA, 'stats.json');
  const LOG = opt.logFile ? path.resolve(opt.logFile) : path.join(DATA, 'server.log');
  const PID_FILE = path.join(DATA, 'server.pid');
  const INSTANCE = path.join(DATA, 'instance.json');
  const FIRST_CRED = path.join(DATA, 'first-credential.txt');
  const FIRST_CRED_ENC = path.join(DATA, 'first-credential.enc');
  const EXPAND_FILE = path.join(DATA, 'expand.json');
  const SECURITY_FILE = path.join(DATA, 'security.json');
  const UPDATE_FILE = path.join(DATA, 'update.json');
  const SUPPRESSED_FILE = path.join(DATA, 'suppressed-builtins.json'); 
  const TLS_DIR = path.join(DATA, 'tls');
  const STARTED = Date.now();
  let actualPort = 0;
  if (options.port) opt.portExplicit = true;
  
  const now = () => (typeof options.clock === 'function' ? Number(options.clock()) : Date.now());

  fs.mkdirSync(DATA, { recursive: true });
  fs.mkdirSync(path.dirname(LOG), { recursive: true });
  
  let logStream = null;
  let logLines = 0;

  
  const LOCK = path.join(DATA, 'fwarmy.lock');
  const dataDirHash = (() => {
    try { return crypto.createHash('sha256').update(fs.realpathSync(DATA)).digest('hex').slice(0, 16); }
    catch { return crypto.createHash('sha256').update(DATA).digest('hex').slice(0, 16); }
  })();
  function procAlive(pid) {
    const n = Number(pid) || 0;
    if (!n) return false;
    if (n === process.pid) return true;
    try { process.kill(n, 0); return true; } catch (e) { return !!(e && e.code === 'EPERM'); }
  }
  function readLock() { try { return JSON.parse(fs.readFileSync(LOCK, 'utf8')); } catch { return null; } }
  let lockOwned = false;
  function releaseLock() {
    if (!lockOwned) return;
    lockOwned = false;
    try {
      const cur = readLock();
      if (!cur || Number(cur.pid) === process.pid) fs.rmSync(LOCK, { force: true });
    } catch {  }
  }
  function acquireLock() {
    for (let i = 0; i < 2; i++) {
      try {
        const fd = fs.openSync(LOCK, 'wx');
        fs.writeSync(fd, JSON.stringify({ pid: process.pid, startedAt: Date.now(), dataDirHash }));
        fs.closeSync(fd);
        lockOwned = true;
        return true;
      } catch (e) {
        if (!e || e.code !== 'EEXIST') return false;
        const cur = readLock();
        if (cur && procAlive(cur.pid) && Number(cur.pid) !== process.pid) return false;
        try { fs.rmSync(LOCK, { force: true }); } catch {  }
      }
    }
    return false;
  }
  
  const preExisting = new Set(fs.existsSync(DATA) ? fs.readdirSync(DATA) : []);
  function cleanupNewFiles() {
    try { if (logStream) { logStream.end(); logStream = null; } } catch {  }
    try {
      for (const name of fs.readdirSync(DATA)) {
        if (preExisting.has(name)) continue;
        try { fs.rmSync(path.join(DATA, name), { recursive: true, force: true }); } catch {  }
      }
    } catch {  }
    releaseLock();
  }
  
  const isSameInstance = (h, instRec) => {
    if (!h || (h.server !== 'fwarmy-relay' && h.server !== 'warmy-relay')) return false;
    if (h.dataDirHash) return h.dataDirHash === dataDirHash;
    
    return !(instRec && instRec.dataDirHash);
  };
  if (!acquireLock()) {
    const cur = readLock();
    const inst0 = (() => { try { return JSON.parse(fs.readFileSync(INSTANCE, 'utf8')); } catch { return null; } })();
    if (inst0 && inst0.port) {
      const alive0 = await probe(inst0.port);
      if (isSameInstance(alive0, inst0)) {
        const scheme0 = inst0.scheme || (alive0.secure ? 'https' : 'http');
        process.stdout.write(`已有 FWArmy 在运行 pid=${inst0.pid || '?'} port=${inst0.port}；本次只打开管理页\n`);
        finishAlreadyRunning(`${scheme0}://127.0.0.1:${inst0.port}/`);
        return { alreadyRunning: true, port: inst0.port, dataDir: DATA };
      }
    }
    throw new Error(`数据目录 ${DATA} 的单实例锁被进程 ${cur && cur.pid || '?'} 占用，但探不到健康服务；等它退出或删除 fwarmy.lock 后重试`);
  }

  
  function openLogStream() {
    try {
      const s = fs.createWriteStream(LOG, { flags: 'a', mode: 0o600 });
      logStream = s;
      s.on('error', () => { if (logStream === s) logStream = null; try { s.end(); } catch {  } });
    } catch { logStream = null; }
  }
  function rotateLog() {
    try {
      if (!fs.existsSync(LOG)) return;
      if (fs.statSync(LOG).size < 5 * 1024 * 1024) return;
      if (logStream) { try { logStream.end(); } catch {  } logStream = null; }
      const old = LOG + '.1';
      try { fs.rmSync(old, { force: true }); } catch {  }
      fs.renameSync(LOG, old);
      logLines = 0;
      openLogStream();
    } catch {  }
  }
  rotateLog();
  openLogStream();
  let logDropped = 0;
  let logRetryAt = 0;
  let logClosed = false;
  
  
  
  function ensureLogStream() {
    if (logStream) return true;
    if (logClosed) return false;
    const t = Date.now();
    if (t < logRetryAt) return false;
    logRetryAt = t + 5000;
    openLogStream();
    return !!logStream;
  }
  function log(level, msg) {
    const line = `${new Date().toISOString()} ${String(level).padEnd(5)} ${msg}\n`;
    if (!opt.quiet) { try { process.stdout.write(line); } catch {  } }
    if (ensureLogStream()) {
      try {
        if (logLines % 256 === 0) rotateLog(); 
        if (logStream.writableLength > 4 * 1024 * 1024) { logDropped++; return; } 
        logStream.write(line);
        logLines++;
      } catch { logDropped++; }
    } else { logDropped++; }
  }
  try { process.stdout.on('error', () => {  }); } catch {  }

  
  let creds = {};
  try {
    const raw = JSON.parse(fs.readFileSync(CK, 'utf8'));
    creds = raw && raw.items && typeof raw.items === 'object' ? raw.items : {};
  } catch (e) {
    if (e && e.code !== 'ENOENT') {
      try { fs.renameSync(CK, `${CK}.corrupt-${Date.now()}`); } catch {  }
      log('WARN', 'credentials.json 损坏，按空表启动（原文件已改名保留）');
    }
    creds = {};
  }
  function normLimits(raw, legacy = {}) {
    const out = {};
    for (const k of LIMIT_KEYS) {
      const v = raw && raw[k] !== undefined ? raw[k] : legacy[k];
      if (v === undefined || v === null || v === '') { out[k] = null; continue; }
      const n = Number(v);
      out[k] = validLimit(k, n) ? n : null; 
    }
    return out;
  }
  let migrated = false;
  for (const [id, raw] of Object.entries(creds)) {
    const c = raw && typeof raw === 'object' ? raw : {};
    c.id = String(c.id || id);
    c.name = String(c.name || '未命名').slice(0, 40) || '未命名';
    c.hash = String(c.hash || '');
    c.hash8 = String(c.hash8 || c.hash.slice(0, 8));
    c.createdAt = String(c.createdAt || new Date().toISOString());
    
    c.disabled = !!(c.disabled || c.revoked);
    c.limits = normLimits(c.limits, { ratePerMin: c.ratePerMin, dailyBytes: c.dailyBytes });
    c.lastUsed = Number(c.lastUsed) || 0;
    
    c.__legacyRequests = Number(c.requests) || 0;
    c.__legacyBytes = Number(c.bytes) || 0;
    delete c.revoked; delete c.ratePerMin; delete c.dailyBytes; delete c.requests; delete c.bytes;
    creds[id] = c;
    migrated = true;
  }
  
  
  let statsAggCache = new Map(); 
  let credsOrderCache = null; 
  function saveCreds() {
    statsAggCache.clear();
    credsOrderCache = null;
    try {
      writeJsonAtomic(CK, { items: creds });
      return true;
    } catch (e) { log('WARN', '写 credentials.json 失败：' + (e && e.message || e)); return false; }
  }
  if (migrated) saveCreds();

  let hashIndex = new Map();
  function rebuildIndex() {
    hashIndex = new Map();
    for (const c of Object.values(creds)) if (c.hash) hashIndex.set(c.hash, c);
  }
  rebuildIndex();

  
  
  const BUILTIN_NAMES = {
    'zh-CN': ['公用', '公用1'], 'zh-TW': ['公用', '公用1'], 'en-US': ['Public', 'Public 1'],
    ja: ['パブリック', 'パブリック 1'], ko: ['공용', '공용 1'], ru: ['Общий', 'Общий 1'],
    es: ['Público', 'Público 1'], fr: ['Public', 'Public 1'], pt: ['Público', 'Público 1'],
    eo: ['Publika', 'Publika 1'], de: ['Gemeinsam', 'Gemeinsam 1'], it: ['Pubblico', 'Pubblico 1'],
    nl: ['Openbaar', 'Openbaar 1'], pl: ['Publiczny', 'Publiczny 1'], sv: ['Gemensam', 'Gemensam 1'],
    cs: ['Veřejný', 'Veřejný 1'], hu: ['Közös', 'Közös 1'], da: ['Fælles', 'Fælles 1'],
    nb: ['Felles', 'Felles 1'], tr: ['Ortak', 'Ortak 1'], uk: ['Загальний', 'Загальний 1'],
    id: ['Publik', 'Publik 1'], vi: ['Chung', 'Chung 1'], th: ['สาธารณะ', 'สาธารณะ 1'],
    hi: ['साझा', 'साझा 1'], ar: ['عام', 'عام 1'], fa: ['عمومی', 'عمومی 1'],
  };
  function builtinNamesFor(lang) {
    const list = BUILTIN_NAMES[String(lang || '')] || BUILTIN_NAMES['zh-CN'];
    return list;
  }
  

  const BUILTIN_LIMITS = {
    ratePerMin: 60, bytesPerMin: 10 * 1048576,       
    dailyRequests: 5000, dailyBytes: 500 * 1048576,  
    monthlyRequests: 50000, monthlyBytes: 5 * 1073741824, 
    totalRequests: null, totalBytes: null, yearlyBytes: 50 * 1073741824, 
  };
  function ensureBuiltinCredentials(langHint) {
    let changed = false;
    const names = builtinNamesFor(langHint || cfg.lang);
    let host = '';
    try { host = activeExternalAddr().host; } catch { host = ''; }
    
    const isLocalAddr = (h) => {
      try { return localAddresses().some((a) => String(a.address).toLowerCase() === String(h || '').toLowerCase()); } catch { return false; }
    };
    for (let i = 0; i < BUILTIN_CREDENTIALS.length; i++) {
      const b = BUILTIN_CREDENTIALS[i];
      const hash = sha(b.token);
      
      if (suppressedBuiltins.relayCreds.includes(hash)) continue;
      const existing = hashIndex.get(hash);
      if (existing) {
        
        if (!existing.host || !existing.port || !existing.limits) {
          existing.host = existing.host || host;
          existing.port = existing.port || CRED_DEFAULT_PORT;
          existing.limits = existing.limits || { ...BUILTIN_LIMITS };
          changed = true;
          log('INFO', `内置公用凭据已补齐端点/限额：${existing.name} → ${existing.host}:${existing.port}`);
        } else if (existing.host && isLocalAddr(existing.host) && host && !isLocalAddr(host)) {
          
          const old = existing.host;
          existing.host = host;
          changed = true;
          log('INFO', `内置公用凭据端点已修正：${existing.name} ${old} → ${host}（探测完成后自动刷新）`);
        }
        continue;
      }
      const id = crypto.randomUUID();
      creds[id] = {
        id, name: names[i] || b.name, hash, hash8: hash.slice(0, 8),
        tail5: b.token.slice(-5), public: true, publicToken: b.token, 
        host, port: CRED_DEFAULT_PORT, limits: { ...BUILTIN_LIMITS }, 
        createdAt: new Date().toISOString(), disabled: false, lastUsed: 0,
      };
      changed = true;
      log('INFO', `内置公用凭据已添加：${names[i] || b.name}（语言 ${langHint || cfg.lang || 'zh-CN'}，端点 ${host || '自动'}:${CRED_DEFAULT_PORT}）`);
    }
    if (changed) { rebuildIndex(); saveCreds(); }
    return changed;
  }
  
  function importCredentialsFile() {
    try {
      if (!fs.existsSync(IMPORT_CRED_FILE)) return;
      const raw = fs.readFileSync(IMPORT_CRED_FILE, 'utf8');
      const tokens = String(raw).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      let added = 0, skipped = 0;
      for (const t of tokens) {
        if (!/^[A-Za-z0-9_-]{32,64}$/.test(t)) { skipped++; continue; }
        const hash = sha(t);
        if (hashIndex.has(hash)) { skipped++; continue; }
        const id = crypto.randomUUID();
        creds[id] = {
          id, name: '导入凭据', hash, hash8: hash.slice(0, 8),
          tail5: t.slice(-5), createdAt: new Date().toISOString(), disabled: false, limits: null, lastUsed: 0,
        };
        added++;
      }
      if (added) { rebuildIndex(); saveCreds(); }
      fs.rmSync(IMPORT_CRED_FILE, { force: true });
      log(`INFO`, `导入凭据文件：新增 ${added} 条，跳过 ${skipped} 条（文件已删除）`);
    } catch (e) { log('WARN', '导入凭据文件失败：' + String(e && e.message || e).slice(0, 120)); }
  }
  importCredentialsFile();

  
  let cfg = { ...DEFAULTS };
  let cfgRaw = null;
  try {
    const raw = JSON.parse(fs.readFileSync(CFG_FILE, 'utf8'));
    if (raw && typeof raw === 'object') { cfgRaw = raw; cfg = { ...cfg, ...raw }; }
  } catch {  }
  for (const k of Object.keys(CONFIG_RANGES)) {
    const n = Number(cfg[k]);
    cfg[k] = validLimit(k, n) ? n : DEFAULTS[k];
  }
  cfg.accepting = cfg.accepting !== false;
  cfg.tls = normTlsCfg(cfgRaw && cfgRaw.tls);
  cfg.dht = normDhtCfg(cfgRaw && cfgRaw.dht);
  cfg.tunnel = normTunnelCfg(cfgRaw && cfgRaw.tunnel);
  
  
  
  if (!cfg.tunnelDefaultOnApplied) {
    const legacyTunnel = normTunnelCfg({ enabled: false });
    if (JSON.stringify(cfg.tunnel) === JSON.stringify(legacyTunnel)) cfg.tunnel = normTunnelCfg({});
    cfg.tunnelDefaultOnApplied = true;
  }
  cfg.probe = normProbeCfg(cfgRaw && cfgRaw.probe);
  
  const arRaw = (cfgRaw && cfgRaw.autorestart) || {};
  const arH = Number(arRaw.intervalHours);
  cfg.autorestart = {
    enabled: !!arRaw.enabled,
    intervalHours: Number.isFinite(arH) && arH > 0 && arH <= 100000 ? arH : 24,
    nextAt: Number.isFinite(Number(arRaw.nextAt)) && Number(arRaw.nextAt) > 0 ? Number(arRaw.nextAt) : 0,
  };
  
  if (JSON.stringify(cfg.ports) === JSON.stringify(R142_DEFAULT_PORTS)) cfg.ports = [...DEFAULT_PORTS];
  cfg.ports = normPorts(cfg.ports);
  
  
  {
    const missingDefaults = DEFAULT_PORTS.filter((dp) => dp !== 8787 && !cfg.ports.includes(dp));
    if (missingDefaults.length) {
      cfg.ports = normPorts([...cfg.ports, ...missingDefaults]);
      if (!saveCfg()) log('WARN', '端口自愈：补回默认端口后保存 config.json 失败');
      log('WARN', `端口自愈：检测到默认端口缺失（${missingDefaults.join(', ')}，通常由旧版更新/--port 覆盖导致），已自动补回：${cfg.ports.join(', ')}`);
    }
  }
  
  
  if (!cfg.ports.includes(MOBILE_PORT)) {
    cfg.ports = [...cfg.ports.slice(0, 1), MOBILE_PORT, ...cfg.ports.slice(1)];
    if (!saveCfg()) log('WARN', `保留端口 ${MOBILE_PORT} 补回后保存 config.json 失败`);
    log('WARN', `端口自愈：手机 Web 专用端口 ${MOBILE_PORT} 缺失，已强制补回`);
  }
  
  cfg.lang = (cfgRaw && typeof cfgRaw.lang === 'string' && UI_LANGS.includes(cfgRaw.lang)) ? cfgRaw.lang : null;
  
  cfg.langAsked = !!(cfgRaw && cfgRaw.langAsked === true);
  
  
  
  
  let suppressedBuiltins = { relayCreds: [], expandInbound: [], expandPeers: [] };
  try {
    const s = JSON.parse(fs.readFileSync(SUPPRESSED_FILE, 'utf8'));
    if (s && typeof s === 'object') {
      suppressedBuiltins = {
        relayCreds: Array.isArray(s.relayCreds) ? s.relayCreds.map(String).filter((x) => /^[0-9a-f]{64}$/.test(x)) : [],
        expandInbound: Array.isArray(s.expandInbound) ? s.expandInbound.map(String).filter((x) => /^[0-9a-f]{64}$/.test(x)) : [],
        expandPeers: Array.isArray(s.expandPeers) ? s.expandPeers.map(String).filter(Boolean).slice(0, 64) : [],
      };
    }
  } catch {  }
  function saveSuppressedBuiltins() {
    try { writeJsonAtomic(SUPPRESSED_FILE, suppressedBuiltins); return true; }
    catch (e) { log('WARN', '写 suppressed-builtins.json 失败：' + (e && e.message || e)); return false; }
  }
  if (cfg.lang) ensureBuiltinCredentials(cfg.lang);
  if (cfg.tls.mode === 'off') log('WARN', 'TLS 已关闭：业务凭据会以明文跨网传输，只建议在回环/VPN 内使用');
  const secret = createSecretBox(DATA);
  
  function migrateFirstCredential() {
    try {
      if (!fs.existsSync(FIRST_CRED)) return;
      const token = fs.readFileSync(FIRST_CRED, 'utf8').trim();
      if (token) fs.writeFileSync(FIRST_CRED_ENC, secret.seal(token, 'first-credential'), { mode: 0o600 });
      fs.rmSync(FIRST_CRED, { force: true });
      log('INFO', '首次凭据已从明文文件迁移为加密文件（first-credential.enc）');
    } catch (e) { log('WARN', '首次凭据明文迁移失败：' + String(e && e.message || e).slice(0, 120)); }
  }
  migrateFirstCredential();
  function readFirstCredential() {
    try { if (fs.existsSync(FIRST_CRED_ENC)) return secret.open(fs.readFileSync(FIRST_CRED_ENC, 'utf8').trim(), 'first-credential'); } catch {  }
    try { return fs.readFileSync(FIRST_CRED, 'utf8').trim(); } catch { return ''; }
  }
  function clearFirstCredential() {
    try { fs.rmSync(FIRST_CRED_ENC, { force: true }); } catch {  }
    try { fs.rmSync(FIRST_CRED, { force: true }); } catch {  }
  }
  function saveCfg() {
    statsAggCache.clear(); 
    try { writeJsonAtomic(CFG_FILE, cfg); return true; } catch (e) { log('WARN', '写 config.json 失败：' + (e && e.message || e)); return false; }
  }
  saveCfg();

  
  let stats = emptyStats();
  try {
    const raw = fs.readFileSync(STATS_FILE, 'utf8');
    stats = normStats(JSON.parse(raw));
  } catch (e) {
    if (e && e.code !== 'ENOENT') {
      try { fs.renameSync(STATS_FILE, `${STATS_FILE}.corrupt-${Date.now()}`); } catch {  }
      log('WARN', 'stats.json 损坏，按空表启动（原文件已改名保留）：' + (e && e.message || e));
    }
  }
  let legacyCleared = false;
  for (const c of Object.values(creds)) {
    const s = stats.credentials[c.id] || (stats.credentials[c.id] = normCredStats({ name: c.name, createdAt: c.createdAt }, c.id));
    if (s.total.requests === 0 && s.total.bytesIn === 0 && (c.__legacyRequests || c.__legacyBytes)) {
      s.total.requests = c.__legacyRequests || 0;
      s.total.bytesIn = c.__legacyBytes || 0; 
    }
    if (!s.name) s.name = c.name;
    pruneMap(s.days, 400); pruneMap(s.months, 36); pruneMap(s.years, 10);
    if (c.__legacyRequests || c.__legacyBytes) { delete c.__legacyRequests; delete c.__legacyBytes; legacyCleared = true; }
  }
  if (legacyCleared) saveCreds();
  

  let aggTotals = { total: emptyAgg(), days: {}, months: {}, years: {} };
  function aggAddInto(bucket, add) {
    for (const k of Object.keys(add)) bucket[k] += Number(add[k]) || 0;
  }
  function aggTotalsAdd(add, date) {
    aggAddInto(aggTotals.total, add);
    const dk = dayKey(date), mk = monthKey(date), yk = yearKey(date);
    aggAddInto(aggTotals.days[dk] || (aggTotals.days[dk] = emptyAgg()), add);
    aggAddInto(aggTotals.months[mk] || (aggTotals.months[mk] = emptyAgg()), add);
    aggAddInto(aggTotals.years[yk] || (aggTotals.years[yk] = emptyAgg()), add);
  }
  function aggTotalsRebuild() {
    const t = { total: emptyAgg(), days: {}, months: {}, years: {} };
    for (const s of Object.values(stats.credentials)) {
      aggAddInto(t.total, s.total);
      for (const [k, b] of Object.entries(s.days)) aggAddInto(t.days[k] || (t.days[k] = emptyAgg()), b);
      for (const [k, b] of Object.entries(s.months)) aggAddInto(t.months[k] || (t.months[k] = emptyAgg()), b);
      for (const [k, b] of Object.entries(s.years)) aggAddInto(t.years[k] || (t.years[k] = emptyAgg()), b);
    }
    aggTotals = t;
  }
  aggTotalsRebuild(); 
  let statsDirty = false;
  let statsTimer = null;
  function flushStats(force = false) {
    if (!statsDirty && !force) return;
    
    try { writeJsonAtomic(STATS_FILE, stats, 0o600, true); statsDirty = false; return true; }
    catch (e) { log('WARN', '写 stats.json 失败：' + (e && e.message || e)); return false; } 
  }
  function markStatsDirty() {
    statsDirty = true;
    if (statsTimer) return;
    
    statsTimer = setTimeout(() => { statsTimer = null; flushStats(); }, 15_000);
    if (statsTimer.unref) statsTimer.unref();
  }
  const statsInterval = setInterval(() => flushStats(), 30_000);
  statsInterval.unref();
  
  
  
  
  const STATS_DELETED_KEEP_MS = 400 * 24 * 3600_000;
  function pruneStatsBuckets() {
    const cutoff = Date.now() - STATS_DELETED_KEEP_MS;
    for (const [k, s] of Object.entries(stats.credentials)) {
      if (s && s.deletedAt && s.deletedAt < cutoff) { delete stats.credentials[k]; continue; }
      pruneMap(s.days, 400); pruneMap(s.months, 36); pruneMap(s.years, 10);
    }
    aggTotalsRebuild(); 
    markStatsDirty();
  }
  const pruneStatsTimer = setInterval(() => { try { pruneStatsBuckets(); } catch {  } }, 3600_000);
  pruneStatsTimer.unref();
  saveCreds();

  
  let expand = emptyExpand();

  
  const additionSeq = new Map(); 
  const ADDITION_AUDIT_FILE = path.join(DATA, 'addition-audit.log');
  const ADDITION_AUDIT_MAX_LINES = 200_000; 
  let additionAudit = { gen: 0, head: '', count: 0, lastSignedAt: 0, lastSignedHead: '' };
  function loadAdditionAudit() {
    try {
      const lines = fs.readFileSync(ADDITION_AUDIT_FILE, 'utf8').split(/\r?\n/).filter(Boolean);
      if (!lines.length) return;
      let gen = 0, head = '', count = 0;
      for (const line of lines) {
        try {
          const e = JSON.parse(line);
          if (e.t === 'gen') { gen = e.gen; head = ''; count = 0; continue; }
          if (!e.h || !e.m) continue;
          head = e.h; count++;
        } catch {  }
      }
      additionAudit = { gen, head, count, lastSignedAt: 0, lastSignedHead: '' };
    } catch {  }
  }
  function auditAppend(msgId, addition) {
    const m = sha256Hex(String(msgId || '')).slice(0, 16);
    const a = sha256Hex(String(addition || '')).slice(0, 16);
    const prev = additionAudit.head || `gen${additionAudit.gen}`;
    const h = sha256Hex(prev + '|' + m + '|' + a);
    additionAudit.head = h;
    additionAudit.count++;
    let line;
    try { line = JSON.stringify({ t: 1, at: Date.now(), m, a, h }) + '\n'; fs.appendFileSync(ADDITION_AUDIT_FILE, line); } catch {  }
    if (additionAudit.count > ADDITION_AUDIT_MAX_LINES) {
      additionAudit.gen++;
      additionAudit.head = '';
      additionAudit.count = 0;
      try {
        
        
        writeTextAtomic(ADDITION_AUDIT_FILE, JSON.stringify({ t: 'gen', gen: additionAudit.gen, at: Date.now() }) + '\n');
      } catch {  }
    }
  }
  
  function pickAddition(c) {
    if (!c || !c.addition || c.addition.mode === 'off') return null;
    const texts = cfg.addition && Array.isArray(cfg.addition.texts) ? cfg.addition.texts : [];
    if (!texts.length) return null;
    const w = c.addition.weights || {};
    const hasWeights = Object.keys(w).length > 0;
    
    const pool = texts.map((t, i) => ({ t, i: i + 1, w: hasWeights ? (w[String(i + 1)] || 0) : 1 })).filter((x) => x.w > 0);
    if (!pool.length) return null;
    const mode = c.addition.mode;
    if (mode === 'sequence') {
      const idx = (additionSeq.get(c.id) || 0) % pool.length;
      additionSeq.set(c.id, idx + 1);
      return pool[idx].t;
    }
    if (mode === 'weighted') {
      const total = pool.reduce((s, x) => s + x.w, 0);
      let r = Math.random() * total;
      for (const x of pool) { r -= x.w; if (r <= 0) return x.t; }
      return pool[pool.length - 1].t;
    }
    return pool[Math.floor(Math.random() * pool.length)].t; 
  }
  
  function dhtAuditZhiWen() {
    return warmyZhiWen(sha256Hex(Buffer.from(`${dhtZhiWen || ''}|addition-audit`, 'utf8')));
  }
  
  async function dhtPublishAudit() {
    if (!dhtZhiWen || !cfg.dht.enabled) return { ok: false, error: 'dht-disabled' };
    if (!additionAudit || !additionAudit.count || !additionAudit.head) return { ok: false, error: 'empty-audit' };
    const r = await dhtPublishRecord({
      zhiWen: dhtAuditZhiWen(),
      record: {
        fp: dhtAuditZhiWen(), host: activeExternalAddr().host, port: activeExternalAddr().port,
        scope: 'relay', announcedAt: Date.now(), bieMing: expand.instanceId,
        extra: {
          kind: 'fwarmy-addition-audit', instanceId: expand.instanceId,
          head: additionAudit.head, count: additionAudit.count, gen: additionAudit.gen, version: VERSION,
        },
      },
    });
    if (r.ok) { additionAudit.lastSignedAt = Date.now(); additionAudit.lastSignedHead = additionAudit.head; }
    return r;
  }
  loadAdditionAudit();
  const auditTimer = setInterval(() => { void dhtPublishAudit(); }, MANUAL_ADDR_CHECK_MS); 
  auditTimer.unref();

  
  let lastPub = { ipv4: '', ipv6: '', at: 0, via: 'none' };
  

  function httpsGetFixedFamily(host, path, family, timeoutMs = 4000) {
    return new Promise((resolve) => {
      dns.lookup(host, { family }, (err, addr) => {
        if (err || !addr) return resolve('');
        const opts = {
          host: String(addr), port: 443, path, method: 'GET', agent: false,
          headers: { host, 'user-agent': `FWArmy/${VERSION}` },
          servername: host, timeout: timeoutMs,
        };
        const req = https.request(opts, (res) => {
          const bu = [];
          res.on('data', (c) => bu.push(c));
          res.on('end', () => resolve(Buffer.concat(bu).toString('utf8')));
        });
        req.on('error', () => resolve(''));
        req.on('timeout', () => { req.destroy(); resolve(''); });
        req.end();
      });
    });
  }
  

  function httpsGetSystemStack(host, path, timeoutMs = 5000) {
    return new Promise((resolve) => {
      const opts = {
        host, port: 443, path, method: 'GET', agent: false, timeout: timeoutMs,
        headers: { host, 'user-agent': `FWArmy/${VERSION}`, connection: 'close' },
      };
      const req = https.request(opts, (res) => {
        const bu = [];
        res.on('data', (c) => bu.push(c));
        res.on('end', () => resolve(Buffer.concat(bu).toString('utf8')));
      });
      req.on('error', () => resolve(''));
      req.on('timeout', () => { req.destroy(); resolve(''); });
      req.end();
    });
  }
  


  function udpDnsQuery(family, server, name, wantType, timeoutMs = 4000) {
    return new Promise((resolve) => {
      let done = false;
      const sock = dgram.createSocket(family === 4 ? 'udp4' : 'udp6');
      const finish = (v) => {
        if (done) return; done = true; clearTimeout(timer);
        try { sock.close(); } catch {  } resolve(v);
      };
      const timer = setTimeout(() => finish(''), timeoutMs);
      if (timer.unref) timer.unref();
      const q = Buffer.alloc(12 + name.length + 6);
      q.writeUInt16BE(Date.now() & 0xffff, 0); q.writeUInt16BE(0x0100, 2); q.writeUInt16BE(1, 4); q.writeUInt16BE(0, 6);
      let off = 12;
      for (const label of name.split('.')) { q[off++] = label.length; q.write(label, off, 'ascii'); off += label.length; }
      q[off++] = 0;
      q.writeUInt16BE(wantType, off); q.writeUInt16BE(1, off + 2);
      sock.on('message', (msg) => {
        if (done) return;
        let ans = '';
        try { ans = parseDnsAnswers(msg, wantType); } catch {  }
        finish(ans);
      });
      sock.on('error', () => finish(''));
      sock.send(q, 53, server, (e) => { if (e) finish(''); });
    });
  }
  function parseDnsAnswers(buf, wantType) {
    let off = 12;
    while (off < buf.length && buf[off] !== 0) off += buf[off] + 1; 
    off += 5; 
    const ancount = buf.readUInt16BE(6);
    const res = [];
    for (let i = 0; i < ancount && off + 10 <= buf.length; i++) {
      if ((buf[off] & 0xc0) === 0xc0) off += 2; else { while (off < buf.length && buf[off] !== 0) off += buf[off] + 1; off += 1; }
      const type = buf.readUInt16BE(off);
      const rdlen = buf.readUInt16BE(off + 8);
      off += 10;
      if (type === wantType && rdlen === (wantType === 1 ? 4 : 16) && off + rdlen <= buf.length) {
        if (wantType === 1) res.push(`${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}`);
        else { const p = []; for (let j = 0; j < 16; j += 2) p.push(buf.toString('hex', off + j, off + j + 2)); res.push(p.join(':')); }
      }
      off += rdlen;
    }
    return res.join(',');
  }
  async function udpProbePublicIp(family) {
    const cfg = family === 4
      ? [['208.67.222.222', 'myip.opendns.com', 1], ['208.67.220.220', 'myip.opendns.com', 1],
         ['208.67.222.220', 'myip.opendns.com', 1], ['208.67.220.222', 'myip.opendns.com', 1]]
      : [['2620:0:ccc::2', 'myip.opendns.com', 28], ['2620:0:ccd::2', 'myip.opendns.com', 28]];
    for (const [server, name, type] of cfg) {
      const raw = await udpDnsQuery(family, server, name, type);
      const ip = String(raw).split(',').find((x) => (family === 4 ? isV4(x) : isV6(x))) || '';
      if (ip) return ip;
    }
    return '';
  }
  


  const IPV4_ENDPOINTS = [
    { host: 'api4.ipify.org', path: '/?format=json', json: true, fetch: true },
    { host: 'ipv4.icanhazip.com', path: '/', json: false, fetch: true },
    { host: 'api.ipify.org', path: '/?format=json', json: true, fetch: false },
    { host: 'myip.ipip.net', path: '/', json: false, fetch: false },
  ];
  const IPV6_ENDPOINTS = [
    { host: 'api6.ipify.org', path: '/?format=json', json: true, fetch: true },
    { host: 'ipv6.icanhazip.com', path: '/', json: false, fetch: true },
    { host: 'icanhazip.com', path: '/', json: false, fetch: false },
  ];
  


  async function probeOne(ep, family) {
    const { host, path, json: parseJson, fetch: useFetch } = ep;
    const t0 = Date.now();
    const pick = (txt) => {
      if (!String(txt || '').trim()) return '';
      let ip = '';
      if (parseJson) { try { ip = String((JSON.parse(txt) || {}).ip || '').trim(); } catch { ip = ''; } }
      if (!ip) ip = extractIpFromText(txt, family);
      return (family === 4 && isV4(ip)) || (family === 6 && isV6(ip)) ? ip : '';
    };
    const results = await Promise.all([
      httpsGetFixedFamily(host, path, family, 5000)
        .then((txt) => ({ src: 'direct', txt, ms: Date.now() - t0 }))
        .catch(() => ({ src: 'direct', txt: '', ms: Date.now() - t0 })),
      useFetch
        ? httpsGetSystemStack(host, path, 5000)
          .then((txt) => ({ src: 'fetch', txt, ms: Date.now() - t0 }))
          .catch(() => ({ src: 'fetch', txt: '', ms: Date.now() - t0 }))
        : Promise.resolve(null),
    ]);
    for (const r of results) {
      if (!r) continue;
      const ip = pick(r.txt);
      if (ip) {
        log('INFO', `[fwarmy] 公网 IP 探测 ${family === 4 ? 'IPv4' : 'IPv6'} ${host}：${r.src}=${ip}（${r.ms}ms）`);
        return ip;
      }
    }
    log('INFO', `[fwarmy] 公网 IP 探测 ${family === 4 ? 'IPv4' : 'IPv6'} ${host}：未命中（${results.filter(Boolean).map((r) => `${r.src}=${r.ms}ms`).join(' / ')}）`);
    return '';
  }
  



  let probeEpoch = 0;
  async function probePublicIp() {
    const myEpoch = ++probeEpoch;
    
    if (process.env.FWARMY_PROBE_FORCE_UDP === '1') {
      const f4 = await udpProbePublicIp(4);
      const f6 = await udpProbePublicIp(6);
      const res = { ipv4: isV4(f4) ? f4 : '', ipv6: isV6(f6) ? f6 : '', at: Date.now(), via: f4 ? 'udp' : (f6 ? 'udp' : 'none') };
      if (myEpoch !== probeEpoch) return { ...res, defaultHost: res.ipv4 || res.ipv6, stale: true };
      lastPub = res;
      try { syncAddrStates(); } catch {  }
      log('INFO', `[fwarmy] 公网 IP 自动探测（强制 UDP）：IPv4=${lastPub.ipv4 || '无'} IPv6=${lastPub.ipv6 || '无'}`);
      return { ...lastPub, defaultHost: lastPub.ipv4 || lastPub.ipv6 };
    }
    
    let v4 = '', v4via = 'https';
    for (const ep of IPV4_ENDPOINTS) {
      const ip = await probeOne(ep, 4);
      if (isV4(ip)) { v4 = ip; break; }
    }
    if (!v4) { v4 = await udpProbePublicIp(4); if (isV4(v4)) v4via = 'udp'; }
    
    let v6 = '', v6via = 'https';
    for (const ep of IPV6_ENDPOINTS) {
      const ip = await probeOne(ep, 6);
      if (isV6(ip)) { v6 = ip; break; }
    }
    if (!v6) { v6 = await udpProbePublicIp(6); if (isV6(v6)) v6via = 'udp'; }
    const v4b = v4 || v6; 
    const res = { ipv4: v4, ipv6: v6, at: Date.now(), via: v4 || v6 ? (v4via === 'udp' || v6via === 'udp' ? 'udp+https' : 'https') : 'none' };
    if (myEpoch !== probeEpoch) {
      log('INFO', `[fwarmy] 公网 IP 自动探测：本次结果已被更晚发起的探测取代，不写回缓存（IPv4=${v4 || '无'} IPv6=${v6 || '无'}）`);
      return { ...res, defaultHost: v4b, stale: true };
    }
    lastPub = res;
    
    
    try { syncAddrStates(); } catch {  }
    log('INFO', `[fwarmy] 公网 IP 自动探测：IPv4=${v4 || '无'}（${v4via}） IPv6=${v6 || '无'}（${v6via}）`);
    return { ...lastPub, defaultHost: v4b };
  }
  try {
    expand = normExpand(JSON.parse(fs.readFileSync(EXPAND_FILE, 'utf8')));
  } catch (e) {
    if (e && e.code !== 'ENOENT') {
      try { fs.renameSync(EXPAND_FILE, `${EXPAND_FILE}.corrupt-${Date.now()}`); } catch {  }
      log('WARN', 'expand.json 损坏，按空表启动（原文件已改名保留）');
    }
  }
  let expandSourceCount = Object.keys(expand.stats.perSource).length;
  if (expandSourceCount > MAX_EXPAND_SOURCES) {
    pruneMapSize(expand.stats.perSource, MAX_EXPAND_SOURCES);
    expandSourceCount = MAX_EXPAND_SOURCES;
  }
  let tlsInfo = null;
  
  let mobileTlsInfo = null;
  let mobileTlsError = '';
  
  let addedTlsInfo = null;
  let addedTlsError = '';
  let expandDirty = false;
  let expandTimer = null;
  let expandCredIndex = new Map();
  function reindexExpandCreds() {
    expandCredIndex = new Map();
    for (const c of expand.inbound) if (c && c.hash) expandCredIndex.set(String(c.hash), c);
  }
  reindexExpandCreds();
  function saveExpand() {
    reindexExpandCreds();
    try { writeJsonAtomic(EXPAND_FILE, expand); expandDirty = false; return true; }
    catch (e) { log('WARN', '写 expand.json 失败：' + (e && e.message || e)); return false; } 
  }
  function markExpandDirty() {
    expandDirty = true;
    if (expandTimer) return;
    expandTimer = setTimeout(() => { expandTimer = null; saveExpand(); }, 1200);
    if (expandTimer.unref) expandTimer.unref();
  }
  
  let identityKey = null;
  function ensureIdentity() {
    let dirty = false;
    if (!expand.identity.pub || !expand.identity.priv) {
      const kp = crypto.generateKeyPairSync('ed25519');
      const pub = kp.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
      expand.identity = { pub, priv: secret.seal(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'expand.identity') };
      dirty = true;
    } else if (!secret.encrypted(expand.identity.priv)) {
      expand.identity.priv = secret.seal(expand.identity.priv, 'expand.identity');
      dirty = true;
    }
    const pem = secret.open(expand.identity.priv, 'expand.identity');
    try { identityKey = pem ? crypto.createPrivateKey(pem) : null; } catch { identityKey = null; }
    if (!identityKey) {
      log('ERROR', '实例签名私钥无法解密（secret.key 变了？），来源签名将不可用；请让对端重新固定本实例公钥');
    }
    if (dirty) saveExpand();
  }
  ensureIdentity();
  
  
  function ensureBuiltinExpand() {
    if (process.env.FWARMY_DISABLE_BUILTIN_EXPAND === '1') return; 
    let changed = false;
    const inboundHash = sha(BUILTIN_EXPAND_TOKEN);
    const hasInbound = expand.inbound.some((c) => c.hash === inboundHash);
    
    if (!hasInbound && !suppressedBuiltins.expandInbound.includes(inboundHash)) {
      expand.inbound.push({
        id: crypto.randomUUID(), name: '公用', hash: inboundHash,
        tail5: BUILTIN_EXPAND_TOKEN.slice(-5), masked: '…' + BUILTIN_EXPAND_TOKEN.slice(-5),
        port: EXPAND_DEFAULT_PORT, addr: '', createdAt: Date.now(), lastAt: 0, lastResult: '', disabled: false,
        limits: null, expiresAt: 0,
      });
      changed = true;
      log('INFO', `F中继：内置公用接入凭据已添加（名称 公用，端口 ${EXPAND_DEFAULT_PORT}）`);
    }
    for (const p of BUILTIN_EXPAND_PEERS) {
      const peerKey = `${p.host}:${p.port}`;
      
      if (suppressedBuiltins.expandPeers.includes(peerKey)) continue;
      const exists = expand.outbound.find((o) => o.host === p.host && o.port === p.port);
      if (exists) {
        if (exists.builtin === true && exists.tls && exists.tls.fingerprint !== p.fingerprint) {
          exists.tls.fingerprint = p.fingerprint;
          exists.tls.servername = exists.tls.servername || p.host;
          
          
          exists.instanceId = ''; exists.identityPub = '';
          changed = true;
          log('INFO', `扩网：内置公用对端指纹已更新 ${p.host}:${p.port}`);
        }
        continue;
      }
      const item = {
        id: crypto.randomUUID(), name: p.name, host: p.host, port: p.port,
        credential: '', hint: '', tls: { mode: 'pin', fingerprint: p.fingerprint, servername: p.host, caFile: '' },
        addrFrom: 'manual', enabled: true, builtin: true, 
        createdAt: Date.now(), lastTest: 0, lastTestOk: false,
      };
      setPeerCredential(item, BUILTIN_EXPAND_TOKEN);
      expand.outbound.push(item);
      changed = true;
      log('INFO', `扩网：内置公用对端已添加 ${p.host}:${p.port}（TLS 指纹固定，已信任）`);
    }
    if (changed) saveExpand();
  }
  ensureBuiltinExpand();
  
  let credMigrated = false;
  for (const p of expand.outbound) {
    if (p.credential && !secret.encrypted(p.credential)) {
      p.hint = p.credential.slice(-4);
      p.credential = secret.seal(p.credential, 'expand.credential.' + p.id);
      credMigrated = true;
    }
  }
  if (credMigrated) saveExpand();

  
  
  
  let builtinIdentityTimer = null;
  let builtinIdentityRound = 0;
  const builtinNeedsIdentity = () => expand.outbound.filter((o) => o.builtin === true && o.enabled !== false && (!o.instanceId || !o.identityPub));
  function scheduleBuiltinIdentity(delayMs) {
    if (builtinIdentityTimer) clearTimeout(builtinIdentityTimer);
    builtinIdentityTimer = setTimeout(() => { builtinIdentityTimer = null; void ensureBuiltinPeerIdentity(); }, delayMs);
    builtinIdentityTimer.unref();
  }
  async function ensureBuiltinPeerIdentity() {
    if (process.env.FWARMY_DISABLE_BUILTIN_EXPAND === '1') return;
    const pending = builtinNeedsIdentity();
    if (!pending.length) return;
    for (const item of pending) {
      try {
        
        
        const ep = item.host + ':' + item.port;
        
        
        
        const r = await peerCall(item, '/api/expand/identify', { auth: false, timeoutMs: 6000, noPool: true });
        if (item.host + ':' + item.port !== ep) {
          log('INFO', `扩网：内置对端端点在识别期间已变更（${ep} → ${item.host}:${item.port}），丢弃本次身份结果`);
          continue;
        }
        const out = r.json || {};
        if (r.status === 200 && out.ok === true && out.instanceId && out.identityPub) {
          
          
          
          if (String(out.instanceId) === expand.instanceId) {
            item.lastTest = Date.now(); item.lastTestOk = true; 
            log('INFO', `扩网：内置对端 ${item.host}:${item.port} 解析回本机，跳过身份固定（不把自己登记成对端）`);
            continue;
          }
          item.instanceId = String(out.instanceId).slice(0, 64);
          item.identityPub = String(out.identityPub).slice(0, 100);
          item.lastTest = Date.now(); item.lastTestOk = true;
          
          
          saveExpand();
          log('INFO', `扩网：内置对端身份已自动固定 ${item.host}:${item.port}（${item.instanceId}）`);
        }
      } catch {  }
    }
    if (builtinNeedsIdentity().length) {
      builtinIdentityRound++;
      scheduleBuiltinIdentity(Math.min(30 * 60_000, 5_000 * builtinIdentityRound));
    }
  }
  
  for (const o of expand.outbound) {
    if (o.builtin === true && o.instanceId && o.instanceId === expand.instanceId) {
      o.instanceId = ''; o.identityPub = '';
      saveExpand();
      log('INFO', `扩网：清掉指向本机的内置对端身份 ${o.host}:${o.port}（不把自己登记成对端）`);
    }
  }
  scheduleBuiltinIdentity(2_000);

  function sideWithBytes(b) {
    const o = { ...normAgg(b) };
    o.bytes = (o.bytesIn || 0) + (o.bytesOut || 0);
    return o;
  }
  function sideView(s) {
    return {
      total: sideWithBytes(s.total),
      today: sideWithBytes(s.days[dayKey()] || emptyAgg()),
      month: sideWithBytes(s.months[monthKey()] || emptyAgg()),
      lastAt: s.lastAt,
      lastResult: s.lastResult,
    };
  }
  function recordExpand(side, key, delta, result, credId = '') {
    const at = now();
    const date = new Date(at);
    const dk = dayKey(date), mk = monthKey(date);
    const root = side === 'inbound' ? expand.stats.inbound : expand.stats.outbound;
    const map = side === 'inbound' ? expand.stats.perSource : expand.stats.perOutbound;
    const k = String(key || 'unknown').slice(0, 80);
    let item = Object.hasOwn(map, k) ? map[k] : null;
    if (!item && side === 'inbound') {
      if (expandSourceCount < MAX_EXPAND_SOURCES) {
        item = map[k] = emptySide();
        expandSourceCount++;
      }
    } else if (!item) {
      item = map[k] = emptySide();
    }
    const maps = item ? [root, item] : [root];
    if (side === 'inbound' && credId) maps.push(expand.stats.perInbound[credId] || (expand.stats.perInbound[credId] = emptySide()));
    for (const s of maps) {
      aggAdd(s.total, delta);
      aggAdd(s.days[dk] || (s.days[dk] = emptyAgg()), delta);
      aggAdd(s.months[mk] || (s.months[mk] = emptyAgg()), delta);
      s.lastAt = at;
      s.lastResult = String(result || '').slice(0, 120);
    }
    markExpandDirty();
  }
  
  function mobileCertView(includePath = true) {
    const configured = !!(String(cfg.tls.mobileCertFile || '').trim() || String(cfg.tls.mobileKeyFile || '').trim());
    return {
      port: MOBILE_PORT,
      configured,
      active: !!mobileTlsInfo,
      fingerprint: mobileTlsInfo ? mobileTlsInfo.fingerprint : '',
      notAfter: mobileTlsInfo ? mobileTlsInfo.notAfter : '',
      ...(includePath && mobileTlsInfo ? { certPath: mobileTlsInfo.certPath } : {}),
      error: mobileTlsError,
    };
  }
  
  function addedCertView() {
    const configured = !!(String(cfg.tls.addedCertFile || '').trim() || String(cfg.tls.addedKeyFile || '').trim());
    return {
      configured,
      active: !!addedTlsInfo,
      fingerprint: addedTlsInfo ? addedTlsInfo.fingerprint : '',
      notAfter: addedTlsInfo ? addedTlsInfo.notAfter : '',
      names: addedTlsInfo ? [...addedTlsInfo.names, ...[...addedTlsInfo.wildcards].map((w) => '*.' + w)] : [],
      selfSigned: addedTlsInfo ? addedTlsInfo.selfSigned : false,
      error: addedTlsError,
      
      ports: Array.isArray(cfg.tls.addedCertPorts) ? cfg.tls.addedCertPorts : [MOBILE_PORT],
      
      replacesMainCert: false,
    };
  }
  function tlsPublicView(includePath = true) {
    return tlsInfo ? {
      mode: cfg.tls.mode, secure: true, fingerprint: tlsInfo.fingerprint,
      ...(includePath ? { certPath: tlsInfo.certPath } : {}), keyEncrypted: cfg.tls.mode === 'self-signed',
      allowPlaintext: !!cfg.tls.allowPlaintext,
      notAfter: tlsInfo.notAfter,
      mobileCert: mobileCertView(includePath),
      addedCert: addedCertView(),
    } : {
      mode: 'off', secure: false, fingerprint: '', keyEncrypted: false,
      allowPlaintext: true, notAfter: '',
      mobileCert: mobileCertView(includePath),
      addedCert: addedCertView(),
    };
  }
  function expandView() {
    const perOutbound = {};
    for (const p of expand.outbound) perOutbound[p.id] = sideView(expand.stats.perOutbound[p.id] || emptySide());
    const perSource = dict();
    for (const [k, s] of Object.entries(expand.stats.perSource)) perSource[k] = sideView(s);
    const inboundStats = sideView(expand.stats.inbound);
    const creds = expand.inbound.map((c) => ({
      id: c.id, name: c.name, masked: c.tail5 ? '…' + c.tail5 : (c.masked || '—'), addr: c.addr || '', host: c.host || '', createdAt: c.createdAt, lastAt: c.lastAt,
      lastResult: c.lastResult, disabled: c.disabled, limits: c.limits || null, expiresAt: c.expiresAt || 0,
      port: c.port || 0, portOk: listeningPorts().includes(Number(c.port) || 0), 
      effective: eff(c),
      stats: sideView(expand.stats.perInbound[c.id] || emptySide()),
    }));
    return {
      ok: true,
      instanceId: expand.instanceId,
      identityPub: expand.identity.pub,
      port: boundPort || opt.port,
      listeningPorts: listeningPorts(), 
      publicIp: { ...lastPub }, 
      defaultAdvHost: activeExternalAddr().host,
      tls: tlsPublicView(),
      inbound: {
        configured: creds.some((c) => !c.disabled),
        count: creds.length,
        prefix: creds[0] ? creds[0].prefix : '',
        createdAt: creds[0] ? creds[0].createdAt : 0,
        lastAt: inboundStats.lastAt,
        credentials: creds,
        stats: inboundStats,
        sources: perSource,
      },
      outbound: expand.outbound.map((p) => {
        const t = peerTls(p);
        return {
          id: p.id, name: p.name, host: p.host, port: p.port, enabled: p.enabled,
          tls: { mode: t.mode, fingerprint: t.fingerprint, servername: t.servername, caFile: t.caFile },
          trusted: t.mode !== 'pin' || t.fingerprint.length === 64,
          addrFrom: p.addrFrom || 'manual', 
          createdAt: p.createdAt, lastTest: p.lastTest, lastTestOk: p.lastTestOk,
          instanceId: p.instanceId || '', identityPub: p.identityPub || '',
          builtin: p.builtin === true, 
          credentialMasked: p.credential ? ('••••' + String(p.hint || '')) : '',
          stats: perOutbound[p.id] || sideView(emptySide()),
        };
      }),
      stats: { inbound: inboundStats, outbound: sideView(expand.stats.outbound), perOutbound, perSource },
    };
  }
  function generateInboundToken(name = '', portRaw, hostRaw, limits = null, expiresAt = 0) {
    
    
    const host = String(hostRaw || '').trim() || activeExternalAddr().host;
    let port = Math.floor(Number(portRaw));
    if (!Number.isInteger(port) || port < 1 || port > 65535) port = EXPAND_DEFAULT_PORT;
    const token = b64u(crypto.randomBytes(32));
    const hash = sha(token);
    const tail5 = token.slice(-5); 
    const item = {
      id: crypto.randomUUID(), name: uniqueInboundName(name), tail5,
      hash, masked: '…' + tail5, 
      host, port, addr: host + ':' + port, createdAt: now(), lastAt: 0, lastResult: '', disabled: false,
      limits: limits || null, expiresAt: Number(expiresAt) || 0, 
    };
    expand.inbound.push(item);
    saveExpand();
    
    return { token, item };
  }
  
  function uniqueInboundName(name) {
    const raw = String(name || '').trim().slice(0, 40);
    const taken = new Set(expand.inbound.map((c) => c.name));
    if (raw && taken.has(raw)) throw new Error('name-conflict');
    if (raw) return raw;
    for (let i = expand.inbound.length + 1; ; i++) {
      const cand = '接入凭据 ' + i;
      if (!taken.has(cand)) return cand;
    }
  }
  function expandCred(req) {
    const t = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!t) return null;
    const hit = expandCredIndex.get(sha(t));
    return hit && !hit.disabled ? hit : null;
  }
  
  function credPortUnavailable(c) {
    const lp = listeningPorts();
    return lp.length > 0 && !lp.includes(Number(c.port) || 0);
  }

  
  function emptySecurity() {
    return { v: 1, replay: dict(), blacklist: dict(), origins: dict(), violations: { originMismatch: 0, signatureBad: 0, loop: 0, routeTooLong: 0, replayRejected: 0, additionUnsigned: 0, additionUnpinned: 0 }, lastInbound: { at: 0, from: '' } };
  }
  function normSecurity(raw) {
    const o = emptySecurity();
    if (!raw || typeof raw !== 'object') return o;
    for (const [k, v] of Object.entries(raw.replay || {})) {
      if (!v || typeof v !== 'object') continue;
      const first = Number(v.first) || 0, last = Number(v.last) || 0;
      if (!first) continue;
      o.replay[k] = { first, last: last || first, count: Math.max(0, Number(v.count) || 0), origin: String(v.origin || '').slice(0, 64) };
    }
    for (const [k, v] of Object.entries(raw.blacklist || {})) {
      if (!v || typeof v !== 'object') continue;
      const firstAt = Number(v.firstAt) || 0, lastAt = Number(v.lastAt) || firstAt;
      if (!firstAt) continue;
      o.blacklist[k] = { reason: String(v.reason || 'unknown').slice(0, 40), firstAt, lastAt, hits: Math.max(1, Number(v.hits) || 1), origin: String(v.origin || '').slice(0, 64) };
    }
    for (const [k, v] of Object.entries(raw.origins || {})) {
      if (!v || typeof v !== 'object' || !v.pub) continue;
      o.origins[String(k).slice(0, 64)] = { pub: String(v.pub).slice(0, 80), firstAt: Number(v.firstAt) || 0, lastAt: Number(v.lastAt) || 0 };
    }
    if (raw.violations && typeof raw.violations === 'object') {
      for (const k of Object.keys(o.violations)) o.violations[k] = Math.max(0, Number(raw.violations[k]) || 0);
    }
    if (raw.lastInbound && typeof raw.lastInbound === 'object') {
      o.lastInbound = { at: Number(raw.lastInbound.at) || 0, from: String(raw.lastInbound.from || '').slice(0, 80) };
    }
    return o;
  }
  let security = emptySecurity();
  try {
    security = normSecurity(JSON.parse(fs.readFileSync(SECURITY_FILE, 'utf8')));
  } catch (e) {
    if (e && e.code !== 'ENOENT') {
      try { fs.renameSync(SECURITY_FILE, `${SECURITY_FILE}.corrupt-${Date.now()}`); } catch {  }
      log('WARN', 'security.json 损坏，按空表启动（原文件已改名保留）');
    }
  }
  let securityTimer = null;
  function saveSecurity() {
    if (securityTimer) { clearTimeout(securityTimer); securityTimer = null; }
    try { writeJsonAtomic(SECURITY_FILE, security); return true; } catch (e) { log('WARN', '写 security.json 失败：' + (e && e.message || e)); return false; }
  }
  
  function markSecurityDirty() {
    if (securityTimer) return;
    securityTimer = setTimeout(() => { securityTimer = null; saveSecurity(); }, 2000);
    if (securityTimer.unref) securityTimer.unref();
  }
  

  function scheduleSecurityFlush() {
    if (securityTimer) { clearTimeout(securityTimer); securityTimer = null; }
    securityTimer = setTimeout(() => { securityTimer = null; saveSecurity(); }, 300);
    if (securityTimer.unref) securityTimer.unref();
  }
  function pruneMapSize(map, max) {
    const keys = Object.keys(map);
    if (keys.length <= max) return 0;
    keys.sort((a, b) => (Number(map[a].lastAt || map[a].last || 0)) - (Number(map[b].lastAt || map[b].last || 0)));
    let n = 0;
    for (const k of keys.slice(0, keys.length - max)) { delete map[k]; n++; }
    return n;
  }
  
  function pruneSecurity(at = now()) {
    let r = 0, b = 0;
    for (const [k, v] of Object.entries(security.replay)) {
      if (at - (v.last || v.first) > BLACKLIST_TTL_MS) { delete security.replay[k]; r++; }
    }
    for (const [k, v] of Object.entries(security.blacklist)) {
      if (at - (v.lastAt || v.firstAt) > BLACKLIST_TTL_MS) { delete security.blacklist[k]; b++; }
    }
    const ev1 = pruneMapSize(security.replay, MAX_REPLAY_ENTRIES);
    const ev2 = pruneMapSize(security.blacklist, MAX_BLACKLIST_ENTRIES);
    const ev3 = pruneMapSize(security.origins, MAX_ORIGIN_ENTRIES);
    return { replayRemoved: r + ev1, blacklistRemoved: b + ev2, originRemoved: ev3, replaySize: Object.keys(security.replay).length, blacklistSize: Object.keys(security.blacklist).length, originSize: Object.keys(security.origins).length };
  }
  pruneSecurity(now());
  saveSecurity();
  function blacklistMessage(key, reason, at, origin) {
    const cur = security.blacklist[key];
    if (cur) { cur.hits++; cur.lastAt = at; cur.reason = reason; }
    else security.blacklist[key] = { reason, firstAt: at, lastAt: at, hits: 1, origin: String(origin || '').slice(0, 64) };
    saveSecurity();
    log('WARN', `安全：消息 ${key.slice(0, 12)}… 已加入黑名单（${reason}）`);
  }
  





  function noteMessage(msgId, origin = '') {
    const key = msgKey(msgId);
    const at = now();
    const b = security.blacklist[key];
    if (b) {
      b.hits++; b.lastAt = at;
      security.violations.replayRejected++;
      markSecurityDirty();
      return { ok: false, reason: 'blacklisted', detail: b.reason, count: 0 };
    }
    let e = security.replay[key];
    if (!e) { e = { first: at, last: at, count: 0, origin: String(origin || '').slice(0, 64) }; security.replay[key] = e; }
    if (at - e.first > MESSAGE_WINDOW_MS) {
      security.violations.replayRejected++;
      blacklistMessage(key, 'older-than-24h', at, origin);
      return { ok: false, reason: 'older-than-24h', count: e.count };
    }
    if (e.count >= REPLAY_MAX_PASSES) {
      security.violations.replayRejected++;
      blacklistMessage(key, 'already-seen', at, origin);
      return { ok: false, reason: 'already-seen', count: e.count };
    }
    e.count++;
    e.last = at;
    if (origin) e.origin = String(origin).slice(0, 64);
    
    
    if (e.count >= REPLAY_MAX_PASSES) scheduleSecurityFlush(); else markSecurityDirty();
    return { ok: true, count: e.count };
  }
  function pinOrigin(origin, pub) {
    const cur = security.origins[origin];
    if (cur) {
      if (cur.pub !== pub) {
        security.violations.originMismatch++;
        scheduleSecurityFlush();
        return { ok: false, reason: 'origin-key-mismatch' };
      }
      cur.lastAt = now();
      return { ok: true };
    }
    security.origins[origin] = { pub, firstAt: now(), lastAt: now() };
    if (Object.keys(security.origins).length > MAX_ORIGIN_ENTRIES) pruneMapSize(security.origins, MAX_ORIGIN_ENTRIES);
    markSecurityDirty(); 
    return { ok: true };
  }
  function verifyOrigin({ msgId, origin, originPub, originSig, to, createdAt, envelope }) {
    if (!origin || !originPub || !originSig) return { ok: false, reason: 'origin-signature-required' };
    if (!/^[A-Za-z0-9_-]{6,64}$/.test(origin)) return { ok: false, reason: 'bad-origin' };
    if (String(originPub).length > 100 || String(originSig).length > 128) return { ok: false, reason: 'bad-origin-key' };
    if (origin === expand.instanceId) return { ok: false, reason: 'loop' };
    let pub;
    try { pub = edPub(originPub); } catch { return { ok: false, reason: 'bad-origin-key' }; }
    const msg = messageCanonical({ msgId, origin, to, createdAt, envelope });
    let ok = false;
    try { ok = crypto.verify(null, Buffer.from(msg, 'utf8'), pub, Buffer.from(String(originSig), 'base64')); } catch { ok = false; }
    if (!ok) { security.violations.signatureBad++; markSecurityDirty(); return { ok: false, reason: 'bad-origin-signature' }; }
    return pinOrigin(origin, originPub); 
  }
  function signAsSelf(msgId, to, createdAt, envelope) {
    if (!identityKey) return null;
    const msg = messageCanonical({ msgId, origin: expand.instanceId, to, createdAt, envelope });
    return {
      origin: expand.instanceId, originPub: expand.identity.pub,
      originSig: crypto.sign(null, Buffer.from(msg, 'utf8'), identityKey).toString('base64'),
    };
  }
  
  function signAddition(msgId, addition) {
    if (!identityKey || !addition) return null;
    const by = expand.instanceId;
    const msg = additionCanonical({ msgId, addition, by });
    return { by, pub: expand.identity.pub, sig: crypto.sign(null, Buffer.from(msg, 'utf8'), identityKey).toString('base64') };
  }
  
  function verifyAddition(msgId, addition, meta) {
    if (!addition || !meta || !meta.by || !meta.sig) return false;
    if (String(meta.by).length > 64 || String(meta.sig).length > 128) return false;
    if (meta.by === expand.instanceId) return false; 
    
    
    
    
    
    
    
    const peer = expand.outbound.find((x) => x.instanceId && x.instanceId === meta.by && x.identityPub);
    const keyB64 = peer ? peer.identityPub : String(meta.pub || '');
    if (!keyB64 || String(keyB64).length > 100) return false;
    if (!peer) { security.violations.additionUnpinned = (security.violations.additionUnpinned || 0) + 1; markSecurityDirty(); }
    let pub;
    try { pub = edPub(keyB64); } catch { return false; }
    try {
      return crypto.verify(null, Buffer.from(additionCanonical({ msgId, addition, by: meta.by }), 'utf8'), pub, Buffer.from(String(meta.sig), 'base64'));
    } catch { return false; }
  }
  
  function portsView() {
    const credsUse = (port) => Object.values(creds).filter((c) => (c.port || 0) === port).length
      + expand.inbound.filter((c) => (c.port || 0) === port).length;
    
    
    
    const list = opt.portExplicit ? viewPorts : cfg.ports;
    const tcpItems = list.map((port) => {
      const st = portStates.get(port) || { status: 'error', error: 'unknown' };
      return {
        port, protocol: 'tcp', status: st.status, error: st.error || '',
        creds: credsUse(port), main: port === list[0],
        reserved: port === MOBILE_PORT, 
        plaintextOk: port === MOBILE_PORT && cfg.tls.mobilePlaintext !== false, 
        
        cert: port === MOBILE_PORT && mobileTlsInfo ? 'mobile' : (tlsInfo ? 'shared' : 'none'),
      };
    });
    const udpItems = cfg.dht.udpPorts.map((port) => {
      if (cfg.dht.pausedUdpPorts.includes(port)) {
        return { port, protocol: 'udp', status: 'paused', error: '', creds: 0, main: false }; 
      }
      const up = dhtNodes.some((n) => n.listening && n.address.port === port);
      return {
        port, protocol: 'udp', status: up ? 'listening' : 'error',
        error: up ? '' : 'udp-bind-failed', creds: 0, main: false,
      };
    });
    return {
      ok: true,
      defaultCredPort: CRED_DEFAULT_PORT,
      defaultExpandPort: EXPAND_DEFAULT_PORT,
      entryPort: list[0],
      mainPort: boundPort || opt.port,
      items: [...tcpItems, ...udpItems],
    };
  }
  function findListeningPid(port) {
    return new Promise((resolve) => {
      const cp = require('node:child_process');
      if (process.platform === 'win32') {
        
        
        
        cp.execFile('netstat', ['-ano'], { windowsHide: true, timeout: 5000 }, (err, stdout) => {
          if (err) return resolve(0);
          for (const line of String(stdout).split(/\r?\n/)) {
            const m = /TCP\s+[\d.:\[\]]+:(\d+)\s+[\d.:\[\]]+:0\s+LISTENING\s+(\d+)/.exec(line);
            if (m && Number(m[1]) === port) return resolve(Number(m[2]));
          }
          resolve(0);
        });
      } else {
        cp.execFile('lsof', ['-t', '-iTCP:' + port, '-sTCP:LISTEN'], { timeout: 5000 }, (err, stdout) => {
          const pid = Number(String(stdout || '').trim().split(/\s+/)[0]);
          resolve(err || !pid ? 0 : pid);
        });
      }
    });
  }
  
  async function forceKillPort(port) {
    const pid = await findListeningPid(port);
    if (!pid) return { ok: true, killed: false };
    if (pid === process.pid) return { ok: false, error: 'cannot-kill-self' };
    try {
      const cp = require('node:child_process');
      if (process.platform === 'win32') cp.spawnSync('taskkill', ['/F', '/PID', String(pid)], { windowsHide: true });
      else cp.spawnSync('kill', ['-9', String(pid)]);
    } catch {  }
    for (let i = 0; i < 20; i++) {
      if (!(await findListeningPid(port))) return { ok: true, killed: true, pid };
      await new Promise((r) => setTimeout(r, 100));
    }
    return { ok: false, error: '进程未退出（pid=' + pid + '），端口仍未释放' };
  }
  function securityView() {
    const bl = Object.entries(security.blacklist)
      .sort((a, b) => (b[1].lastAt || 0) - (a[1].lastAt || 0)).slice(0, 20)
      .map(([k, v]) => ({ key: k.slice(0, 12), reason: v.reason, firstAt: v.firstAt, lastAt: v.lastAt, hits: v.hits, origin: v.origin }));
    const origins = Object.entries(security.origins).map(([id, v]) => ({ instanceId: id, pub: v.pub, firstAt: v.firstAt, lastAt: v.lastAt }));
    return {
      ok: true,
      policy: {
        windowMs: MESSAGE_WINDOW_MS, replayMaxPasses: REPLAY_MAX_PASSES, blacklistTtlMs: BLACKLIST_TTL_MS,
        maxRoute: MAX_ROUTE, maxEnvelope: cfg.maxEnvelope, upstreamTimeoutMs: UPSTREAM_TIMEOUT_MS,
        maxReplay: MAX_REPLAY_ENTRIES, maxBlacklist: MAX_BLACKLIST_ENTRIES,
      },
      replay: { count: Object.keys(security.replay).length },
      blacklist: { count: Object.keys(security.blacklist).length, recent: bl },
      origins: { count: origins.length, items: origins },
      violations: security.violations,
      lastInbound: security.lastInbound,
    };
  }


  
  let dhtNodes = [];
  const dhtPublishInflight = new Map();
  let dhtZhiWen = '';
  let dhtRetryDelayMs = cfg.dht.retryBaseMs;
  let dhtState = { lastPublishAt: 0, lastPublishSeq: 0, lastStoredOn: [], lastError: '', lastYindao: null, selfPublishes: 0 };
  const didLastPub = new Map(); 
  const MAX_DHT_LOCATORS = 50_000;
  
  function autoAdvIp() {
    if (lastPub && (lastPub.ipv4 || lastPub.ipv6)) return lastPub.ipv4 || lastPub.ipv6;
    for (const a of localAddresses()) {
      if (!a.internal && a.family === 'IPv4' && !/^fe80:/i.test(a.address) && !a.address.includes('%')) return a.address;
    }
    for (const a of localAddresses()) if (!a.internal && a.family === 'IPv6') return a.address;
    return '127.0.0.1';
  }
  




  function autoAddrPorts() {
    try {
      const lp = listeningPorts(); 
      const pref = lp.filter((p) => p !== (cfg.ports[0] || 0));
      const picked = (pref.length ? pref : lp).slice(0, 2);
      if (picked.length) return picked;
    } catch {  }
    const cp = Array.isArray(cfg.ports) ? [...cfg.ports] : [];
    return cp.slice(0, 2).length ? cp.slice(0, 2) : [59599];
  }
  
  function autoAddrHosts() {
    if (lastPub && (lastPub.ipv4 || lastPub.ipv6)) {
      const out = [];
      if (lastPub.ipv4) out.push({ host: lastPub.ipv4, family: 'IPv4' });
      if (lastPub.ipv6) out.push({ host: lastPub.ipv6, family: 'IPv6' });
      return out;
    }
    const ip = autoAdvIp();
    return [{ host: ip, family: ip.includes(':') ? 'IPv6' : 'IPv4' }];
  }
  function autoAddrKey(a) { return `${a.family}|${a.port}`; }
  
  let addrStates = [];
  function syncAddrStates() {
    const manual = cfg.dht.addresses.map((a) => {
      const prev = addrStates.find((x) => x.manual && x.host === a.host && x.port === a.port);
      return { ...a, valid: prev ? prev.valid : false, lastCheckAt: prev ? prev.lastCheckAt : 0, lastError: prev ? prev.lastError : '' };
    });
    const auto = [];
    for (const h of autoAddrHosts()) {
      for (const port of autoAddrPorts()) {
        const prev = addrStates.find((x) => !x.manual && x.family === h.family && x.port === port);
        const key = `${h.family}|${port}`;
        auto.push({
          host: h.host, port, family: h.family, manual: false,
          enabled: prev ? prev.enabled : !cfg.dht.pausedAuto.includes(key),
          valid: true, lastCheckAt: 0, lastError: '',
          label: `自动兜底 · 公网 ${h.family} · ${port}（投递 TCP）`,
        });
      }
    }
    addrStates = [...manual, ...auto];
  }
  
  function anyActiveExternalAddr() {
    return addrStates.some((a) => (a.manual ? a.enabled && a.valid : a.enabled));
  }
  
  function hostPointsToSelf(host) {
    const mine = new Set();
    for (const a of localAddresses()) {
      const ad = String(a.address || '');
      if (ad && !ad.includes('%')) mine.add(ad.toLowerCase());
    }
    if (lastPub && lastPub.ipv4) mine.add(lastPub.ipv4.toLowerCase());
    if (lastPub && lastPub.ipv6) mine.add(lastPub.ipv6.toLowerCase());
    const selfIp = (h) => /^127\./.test(h) || h === '::1' || mine.has(h.toLowerCase());
    return new Promise((resolve) => {
      if (net.isIP(host)) {
        const h = String(host).toLowerCase();
        return resolve({ ok: selfIp(h), reason: selfIp(h) ? '' : 'not-self', ips: [host], mine: [...mine] });
      }
      dns.lookup(host, { all: true }, (err, addrs) => {
        if (err || !Array.isArray(addrs) || !addrs.length) return resolve({ ok: false, reason: 'dns-empty', ips: [], mine: [...mine] });
        const ips = addrs.map((x) => x.address);
        const ok = ips.some((x) => selfIp(x));
        resolve({ ok, reason: ok ? '' : 'not-self', ips, mine: [...mine] });
      });
    });
  }
  syncAddrStates();
  
  function activeExternalAddr() {
    const m = addrStates.find((a) => a.manual && a.enabled && a.valid);
    if (m) return { host: m.host, port: m.port };
    const a = addrStates.find((x) => !x.manual && x.enabled);
    return { host: a ? a.host : autoAdvIp(), port: a ? a.port : autoAddrPorts()[0] };
  }
  async function probeOwnAddress(host, port) {
    const t0 = Date.now();
    const once = (secure) => new Promise((resolve) => {
      const mod = secure ? https : http;
      const req = mod.request({
        host, port, path: '/api/expand/identify', method: 'GET',
        ...(secure ? { rejectUnauthorized: false } : {}), agent: false, timeout: 5000,
      }, (res) => {
        const bu = [];
        res.on('data', (d) => bu.push(d));
        res.on('end', () => {
          let j = null;
          try { j = JSON.parse(Buffer.concat(bu).toString('utf8')); } catch {  }
          resolve(j && String(j.identityPub || '') === expand.identity.pub
            ? { ok: true, ms: Date.now() - t0 }
            : { ok: false, error: 'identify 不匹配（不是本实例）', ms: Date.now() - t0 });
        });
      });
      req.on('error', (e) => resolve({ ok: false, error: String((e && e.message) || e).slice(0, 60), ms: Date.now() - t0 }));
      req.setTimeout(5000, () => { req.destroy(new Error('timeout')); resolve({ ok: false, error: '超时', ms: Date.now() - t0 }); });
      req.end();
    });
    const r1 = await once(true);
    if (r1.ok) return r1;
    const r2 = await once(false);
    if (r2.ok) return r2;
    return r1.error && r1.error.includes('identify') ? r1 : r2;
  }
  













  async function probeOwnAddressViaPeers(host, port, opts = {}) {
    const self = await probeOwnAddress(host, port);
    if (self.ok) return { reachable: true, via: 'self', ms: self.ms, peers: [], selfError: '' };
    const allowPeer = opts.allowPeer === true && process.env.FWARMY_NO_PEER_ADDR_PROBE !== '1';
    const peers = allowPeer ? expand.outbound.filter((x) => x.enabled).slice(0, 1) : [];
    const attempts = [];
    for (const p of peers) {
      try {
        const r = await peerCall(p, '/api/expand/probe-inbound', {
          method: 'POST', timeoutMs: 6_000,
          payload: { host, port, expectIdentityPub: expand.identity.pub, timeoutMs: 5000 },
        });
        const j = r.json || {};
        attempts.push({ name: p.name, status: r.status, reachable: j.reachable === true, reason: j.reason || j.error || '' });
        if (r.status === 200 && j.ok === true && j.reachable === true) {
          return { reachable: true, via: 'peer:' + p.name, ms: j.ms || 0, peers: attempts, selfError: self.error || '' };
        }
      } catch (e) {
        attempts.push({ name: p.name, status: 0, reachable: false, reason: String((e && e.message) || e).slice(0, 80) });
      }
    }
    return {
      reachable: false, via: 'none', error: self.error || 'unreachable', selfError: self.error || '',
      peers: attempts, peerProbeSkipped: !allowPeer,
    };
  }
  

  async function checkExternalAddrs(opts = {}) {
    for (const a of addrStates) {
      if (!a.manual || !a.enabled) continue;
      
      const r = await probeOwnAddressViaPeers(a.host, a.port, { allowPeer: opts.allowPeer === true });
      a.valid = r.reachable;
      a.via = r.via || '';
      a.lastCheckAt = Date.now();
      a.lastError = r.reachable ? '' : (r.error || 'unreachable');
      log(r.reachable ? 'INFO' : 'WARN', `[dht] 对外地址 ${a.host}:${a.port} ${r.reachable ? '验证通过（' + r.via + '），宣告优先使用' : '验证失败（' + (r.error || '') + '）'}`);
    }
  }
  
  async function addrSelfHeal() {
    syncAddrStates();
    if (!anyActiveExternalAddr() && cfg.dht.pausedAuto.length) {
      cfg.dht = { ...cfg.dht, pausedAuto: [] };
      if (!saveCfg()) log('WARN', '[dht] 自动恢复兜底时保存配置失败');
      log('WARN', '[dht] 对外地址全部失效，已自动启用全部自动兜底');
      syncAddrStates();
    }
    await checkExternalAddrs({ allowPeer: true });
  }
  const addrCheckTimer = setInterval(() => { void addrSelfHeal(); }, MANUAL_ADDR_CHECK_MS);
  addrCheckTimer.unref();
  const udpRetryTimers = new Map(); 
  async function dhtStop() {
    const list = dhtNodes;
    dhtNodes = [];
    for (const [port, t] of udpRetryTimers) { clearTimeout(t); log('INFO', `[dht] 取消端口 ${port} 的延迟补绑`); }
    udpRetryTimers.clear();
    for (const n of list) { try { await n.stop(); } catch {  } }
    log('INFO', '[dht] 节点已停止');
    return { ok: true };
  }
  
  async function bindUdpNode(udpPort) {
    const rawPub = Buffer.from(String(expand.identity.pub || ''), 'base64');
    const adv = activeExternalAddr();
    const node = new DhtJieDian({
      zhiWen: dhtZhiWen,
      publicKeyRaw: rawPub,
      sign: (msg) => crypto.sign(null, msg, identityKey),
      nodeId: expand.instanceId,
      host: '::', 
      advertiseHost: adv.host,
      port: 0,
      tcpPort: adv.port, 
      groupKeys: [PUBLIC_DISCOVERY_KEY()],
      onEvent: (e) => {
        if (e.type === 'error') log('WARN', `[dht] ${e.detail || ''}`);
        else log('INFO', `[dht] ${e.type}${e.detail ? ' ' + e.detail : ''}`);
      },
    });
    let bound = null;
    for (let attempt = 1; attempt <= 5 && !bound; attempt++) {
      try { bound = await node.start({ port: udpPort }); }
      catch (e) {
        
        if (attempt === 5) {
          dhtState.lastError = `UDP 端口 ${udpPort} 绑定失败：` + String((e && e.message) || e).slice(0, 200);
          log('ERROR', '[dht] ' + dhtState.lastError);
        } else await sleep(400 * attempt);
      }
    }
    return bound ? node : null;
  }
  function scheduleUdpRetry(udpPort, n = 1) {
    if (n > 3) return; 
    if (udpRetryTimers.has(udpPort)) return;
    const t = setTimeout(async () => {
      udpRetryTimers.delete(udpPort);
      if (!cfg.dht.enabled || cfg.dht.pausedUdpPorts.includes(udpPort)) return;
      try {
        const node = await bindUdpNode(udpPort);
        if (node) {
          dhtNodes.push(node);
          dhtState.lastError = '';
          log('INFO', `[dht] 端口 ${udpPort} 延迟绑定成功（自动恢复）`);
        } else scheduleUdpRetry(udpPort, n + 1);
      } catch { scheduleUdpRetry(udpPort, n + 1); }
    }, 10_000 * n);
    t.unref?.();
    udpRetryTimers.set(udpPort, t);
  }
  async function dhtStart() {
    if (dhtNodes.length) await dhtStop();
    if (!cfg.dht.enabled) { dhtState.lastError = ''; return { ok: false, error: 'disabled' }; }
    let rawPub = null;
    try { rawPub = Buffer.from(String(expand.identity.pub || ''), 'base64'); } catch { rawPub = null; }
    if (!rawPub || rawPub.length !== 32 || !identityKey) {
      dhtState.lastError = '实例 Ed25519 身份不可用（expand.identity 缺失或私钥无法解密）';
      log('ERROR', '[dht] ' + dhtState.lastError);
      return { ok: false, error: dhtState.lastError };
    }
    dhtZhiWen = warmyZhiWen(rawPub);
    const list = [];
    for (const udpPort of cfg.dht.udpPorts) {
      if (cfg.dht.pausedUdpPorts.includes(udpPort)) continue; 
      const node = await bindUdpNode(udpPort);
      if (!node) {
        scheduleUdpRetry(udpPort); 
        continue;
      }
      list.push(node);
      log('INFO', `[dht] 节点已启动 udp=${node.address ? node.address.host + ':' + node.address.port : udpPort} 指纹=${dhtZhiWen.slice(0, 16)}… 锚点=${yindaoSeeds().length}`);
    }
    if (!list.length) return { ok: false, error: dhtState.lastError };
    dhtNodes = list;
    dhtState.lastError = '';
    dhtRetryDelayMs = cfg.dht.retryBaseMs;
    for (const node of dhtNodes) void dhtYindaoLoop(node);
    return { ok: true };
  }
  
  function yindaoSeeds() {
    const def = process.env.FWARMY_DISABLE_DEFAULT_ANCHOR === '1' ? [] : guiFanAnChors(DEFAULT_ANCHORS);
    return [...def, ...cfg.dht.anchors];
  }
  
  const dhtNodeHealth = new Map();
  function dhtOutNodes() { return orderDhtOutNodes(dhtNodes, dhtNodeHealth); }
  function dhtOutTry(op, good) { return dhtOutAttempt(dhtNodes, dhtNodeHealth, op, good); }
  
  async function dhtYindaoLoop(node) {
    for (;;) {
      if (!node.listening || !cfg.dht.enabled || !dhtNodes.includes(node)) return;
      const seeds = yindaoSeeds();
      if (!seeds.length) {
        dhtState.lastYindao = { ok: 0, failed: 0, at: Date.now(), detail: 'no-anchors' };
        
        
        void dhtPublishSelf();
        return;
      }
      const r = await node.yindao(seeds);
      dhtNodeHealth.set(node, { ok: r.ok, at: Date.now() });
      dhtState.lastYindao = { ok: r.ok, failed: r.failed, at: Date.now() };
      if (r.ok > 0) {
        log('INFO', `[dht] 锚点引导成功 ${r.ok}/${seeds.length}，路由表 ${node.contactCount}；发布本站记录`);
        void dhtPublishSelf();
        return;
      }
      log('WARN', `[dht] 锚点全部不可达（${seeds.length} 个），${dhtRetryDelayMs}ms 后重试`);
      await sleep(dhtRetryDelayMs);
      dhtRetryDelayMs = Math.min(dhtRetryDelayMs * 2, 60_000);
    }
  }
  async function dhtPublishRecord({ zhiWen, record }) {
    const prev = dhtPublishInflight.get(zhiWen);
    if (prev) return prev;
    const task = (async () => {
      if (!dhtOutNodes().length) return { ok: false, error: 'dht-not-running' };
      const r = await dhtOutTry(
        (node) => node.publish({ zhiWen, record, seeds: yindaoSeeds() }),
        (p) => !!(p && p.storedOn && p.storedOn.length),
      );
      if (r && r.key) {
        dhtState.lastPublishAt = Date.now();
        dhtState.lastPublishSeq = r.seq;
        dhtState.lastStoredOn = r.storedOn;
        dhtState.lastError = '';
        dhtState.selfPublishes += 1;
        return { ok: true, key: r.key, seq: r.seq, storedOn: r.storedOn };
      }
      dhtState.lastError = String((r && r.error) || 'publish-failed').slice(0, 200);
      log('WARN', `[dht] 发布失败：${dhtState.lastError}`);
      return { ok: false, error: dhtState.lastError };
    })();
    dhtPublishInflight.set(zhiWen, task);
    try { return await task; } finally { if (dhtPublishInflight.get(zhiWen) === task) dhtPublishInflight.delete(zhiWen); }
  }
  
  function dhtSelfRecord() {
    const adv = activeExternalAddr();
    return {
      fp: dhtZhiWen,
      host: adv.host,
      port: adv.port,
      scope: 'relay',
      announcedAt: Date.now(),
      bieMing: expand.instanceId,
      extra: {
        kind: 'fwarmy-relay', instanceId: expand.instanceId,
        identityPub: expand.identity.pub,
        tlsFingerprint: tlsInfo ? tlsInfo.fingerprint : '',
        version: VERSION,
        udpPorts: cfg.dht.udpPorts.filter((p) => !cfg.dht.pausedUdpPorts.includes(p)), 
      },
    };
  }
  
  function dhtLocatorRecord(did) {
    let raw;
    try { raw = Buffer.from(String(did), 'base64'); } catch { return null; }
    if (raw.length !== 32) return null;
    const didWen = warmyZhiWen(raw);
    return {
      zhiWen: didWen,
      record: {
        fp: didWen,
        host: activeExternalAddr().host,
        port: activeExternalAddr().port,
        scope: 'relay',
        announcedAt: Date.now(),
        bieMing: expand.instanceId,
        extra: {
          kind: 'fwarmy-client-locator', relay: expand.instanceId,
          relayFingerprint: dhtZhiWen,
          tlsFingerprint: tlsInfo ? tlsInfo.fingerprint : '',
          udpPorts: cfg.dht.udpPorts.filter((p) => !cfg.dht.pausedUdpPorts.includes(p)),
        },
      },
    };
  }
  async function dhtPublishSelf() {
    if (!dhtZhiWen) return { ok: false, error: 'no-identity' };
    return dhtPublishRecord({ zhiWen: dhtZhiWen, record: dhtSelfRecord() });
  }
  async function dhtPublishLocator(did) {
    const loc = dhtLocatorRecord(did);
    if (!loc) return { ok: false, error: 'bad-did' };
    const r = await dhtPublishRecord({ zhiWen: loc.zhiWen, record: loc.record });
    if (r.ok) {
      didLastPub.delete(String(did));
      didLastPub.set(String(did), Date.now());
      while (didLastPub.size > MAX_DHT_LOCATORS) didLastPub.delete(didLastPub.keys().next().value);
    }
    return r;
  }
  
  async function dhtRefreshLoop() {
    if (!cfg.dht.enabled || !dhtOutNodes().length) return;
    await dhtPublishSelf();
    const nowMs = Date.now();
    for (const [did, at] of didLastPub) {
      if (!ren.has(did) || nowMs - at > 24 * 60 * 60_000) didLastPub.delete(did);
    }
    while (didLastPub.size > MAX_DHT_LOCATORS) didLastPub.delete(didLastPub.keys().next().value);
    const online = [];
    for (const [did, v] of ren) {
      if (nowMs - v.lastSeen < zaiXianTtl()) online.push(did);
    }
    online.sort((a, b) => (didLastPub.get(a) || 0) - (didLastPub.get(b) || 0));
    for (const did of online.slice(0, 200)) {
      const last = didLastPub.get(did) || 0;
      if (nowMs - last < DHT_REFRESH_MS) continue;
      await dhtPublishLocator(did);
    }
  }
  const dhtRefreshTimer = setInterval(() => { void dhtRefreshLoop(); }, DHT_REFRESH_MS);
  dhtRefreshTimer.unref();
  
  async function dhtRouteTarget(to, timeoutMs = 1000) {
    if (!dhtOutNodes().length || !cfg.dht.routeByDht) return null;
    const loc = dhtLocatorRecord(to);
    if (!loc) return null;
    const r = await Promise.race([
      dhtOutTry((node) => node.query(loc.zhiWen, { requireDecrypt: true, seeds: yindaoSeeds() })).catch(() => null),
      sleep(Math.max(1, timeoutMs)).then(() => null),
    ]);
    if (!r || !r.ok || !r.record) return null;
    const rec = r.record;
    return {
      host: rec.host, port: rec.port,
      instanceId: (rec.extra && rec.extra.relay) || rec.bieMing || '',
      tlsFingerprint: (rec.extra && rec.extra.tlsFingerprint) || '',
      scope: rec.scope || '',
    };
  }
  function dhtPublicView() {
    const node = dhtNodes[0];
    const adv = activeExternalAddr();
    return {
      ok: true,
      protocol: DHT_PROTOCOL,
      enabled: cfg.dht.enabled,
      running: !!(node && node.listening),
      
      
      outbound: (() => { const o = dhtOutNodes()[0]; return o ? { port: o.address.port, proven: (dhtNodeHealth.get(o)?.ok || 0) > 0 } : null; })(),
      udps: dhtNodes.filter((n) => n.listening).map((n) => n.address),
      udp: node ? node.address : null,
      advertised: { host: adv.host, port: adv.port, source: addrStates.some((a) => a.manual && a.enabled && a.valid) ? 'manual' : 'auto' },
      addresses: addrStates.map((a) => ({
        host: a.host, port: a.port, manual: a.manual, enabled: a.enabled,
        valid: a.valid, lastCheckAt: a.lastCheckAt, lastError: a.lastError || '', label: a.label || '',
        ...(a.family ? { family: a.family, key: `${a.family}|${a.port}` } : {}),
      })),
      instanceId: expand.instanceId,
      fingerprint: dhtZhiWen,
      nodeIdHex: node ? node.id.toString('hex') : '',
      contacts: node ? node.contactCount : 0,
      contactsList: node ? node.contacts.slice(0, 20) : [],
      stats: node ? node.statsSnapshot : null,
      lastPublishAt: dhtState.lastPublishAt || 0,
      lastPublishSeq: dhtState.lastPublishSeq || 0,
      lastStoredOn: dhtState.lastStoredOn || [],
      lastError: dhtState.lastError || '',
      lastYindao: dhtState.lastYindao,
      selfPublishes: dhtState.selfPublishes,
      anchors: cfg.dht.anchors,
      defaultAnchors: process.env.FWARMY_DISABLE_DEFAULT_ANCHOR === '1' ? [] : guiFanAnChors(DEFAULT_ANCHORS),
      config: {
        enabled: cfg.dht.enabled, udpPorts: cfg.dht.udpPorts, pausedUdpPorts: cfg.dht.pausedUdpPorts,
        addresses: cfg.dht.addresses, pausedAuto: cfg.dht.pausedAuto, anchors: cfg.dht.anchors,
        routeByDht: cfg.dht.routeByDht,
      },
      refreshMs: DHT_REFRESH_MS,
      ttlMs: DEFAULT_RECORD_TTL_MS,
    };
  }

  
  
  
  
  let acmeManager = null;
  




  function restoreAcmeCertToDisk() {
    if (!acmeManager) return null;
    const r = acmeManager.restore();
    if (!r) return null;
    try {
      fs.mkdirSync(TLS_DIR, { recursive: true });
      fs.writeFileSync(path.join(TLS_DIR, 'cert.pem'), r.certPem, { mode: 0o600 });
      fs.writeFileSync(path.join(TLS_DIR, 'key.pem'), secret.seal(r.keyPem, 'tls.key'), { mode: 0o600 });
      log('INFO', `[acme] 已恢复证书（指纹 ${r.fingerprint.slice(0, 16)}…，有效期至 ${new Date(r.notAfter).toISOString()}）`);
      return r;
    } catch (e) {
      log('WARN', '[acme] 恢复证书到磁盘失败：' + String((e && e.message) || e).slice(0, 120));
      return null;
    }
  }
  




  function readKeyPem(p) {
    const raw = fs.readFileSync(p, 'utf8');
    return raw.startsWith('enc:v1:') ? secret.open(raw, 'tls.key') : raw;
  }
  





  function applyRestoredAcmeCert() {
    const r = restoreAcmeCertToDisk();
    if (!r) return false;
    const ctx = { key: r.keyPem, cert: r.certPem, minVersion: 'TLSv1.2', ticketKeys, sessionTimeout: 3600 };
    try {
      if (httpsSrvRef && httpsSrvRef.setSecureContext) httpsSrvRef.setSecureContext(ctx);
    } catch (e) {
      log('WARN', '[acme] 恢复证书热加载失败（继续用现有证书）：' + String((e && e.message) || e).slice(0, 160));
      return false;
    }
    
    try { if (httpsSrvAdded && httpsSrvAdded.setSecureContext) httpsSrvAdded.setSecureContext(ctx); } catch {  }
    if (tlsInfo) tlsInfo = { ...tlsInfo, certPem: r.certPem, keyPem: r.keyPem, fingerprint: r.fingerprint, source: 'acme' };
    log('INFO', '[acme] 已恢复并热加载上次签发的证书，指纹 ' + String(r.fingerprint).slice(0, 16) + '…');
    return true;
  }
  function loadOrCreateTls() {
    if (cfg.tls.mode === 'off') return null;
    if (cfg.tls.mode === 'acme') {
      if (!restoreAcmeCertToDisk()) log('WARN', '[acme] 尚无可用证书，本次启动先用自签证书；签发成功后自动热加载（手机浏览器需要 ACME 证书才能连隧道）');
    }
    let certPem = '', keyPem = '', certPath = '';
    if (cfg.tls.mode === 'user-cert') {
      if (!cfg.tls.certFile || !cfg.tls.keyFile) throw new Error('user-cert 需要同时配置 certFile 与 keyFile');
      certPath = path.resolve(cfg.tls.certFile);
      certPem = fs.readFileSync(certPath, 'utf8');
      keyPem = readKeyPem(path.resolve(cfg.tls.keyFile));
    } else {
      fs.mkdirSync(TLS_DIR, { recursive: true });
      certPath = path.join(TLS_DIR, 'cert.pem');
      const keyPath = path.join(TLS_DIR, 'key.pem');
      let reuse = false;
      try {
        const c = new crypto.X509Certificate(fs.readFileSync(certPath, 'utf8'));
        const raw = fs.readFileSync(keyPath, 'utf8');
        const k = raw.startsWith('enc:v1:') ? secret.open(raw, 'tls.key') : raw;
        if (new Date(c.validTo).getTime() > Date.now() + 7 * 86400000 && k.includes('PRIVATE KEY')) {
          tls.createSecureContext({ cert: c.toString(), key: k }); 
          certPem = c.toString(); keyPem = k; reuse = true;
          if (!raw.startsWith('enc:v1:')) fs.writeFileSync(keyPath, secret.seal(k, 'tls.key'), { mode: 0o600 });
        }
      } catch {  }
      if (!reuse) {
        const local = localAddresses().filter((x) => !x.internal).map((x) => x.address);
        const gen = generateSelfSignedCert({
          commonName: `FWArmy-${expand.instanceId.slice(0, 8)}`,
          hostnames: cfg.tls.hostnames,
          ips: local,
        });
        certPem = gen.certPem; keyPem = gen.keyPem;
        fs.writeFileSync(certPath, certPem, { mode: 0o600 });
        
        fs.writeFileSync(keyPath, secret.seal(keyPem, 'tls.key'), { mode: 0o600 });
        log('INFO', `TLS：已生成自签证书 ${certPath}（指纹 ${gen.fingerprint.slice(0, 16)}…）`);
      }
    }
    
    tls.createSecureContext({ cert: certPem, key: keyPem });
    const x = new crypto.X509Certificate(certPem);
    return {
      certPem, keyPem, certPath,
      fingerprint: crypto.createHash('sha256').update(x.raw).digest('hex'),
      notAfter: x.validTo,
    };
  }
  





  function loadMobileTls() {
    mobileTlsInfo = null; mobileTlsError = '';
    const cf = String(cfg.tls.mobileCertFile || '').trim(), kf = String(cfg.tls.mobileKeyFile || '').trim();
    if (!cf && !kf) return null;
    if (cfg.tls.mode === 'off') {
      mobileTlsError = 'tls-mode-off';
      log('WARN', '[tls] 手机端口独立证书未生效：tls.mode=off 时全端口都不提供 TLS');
      return null;
    }
    if (!cf || !kf) {
      mobileTlsError = 'cert-and-key-required';
      log('WARN', '[tls] 手机端口独立证书未生效：mobileCertFile 与 mobileKeyFile 必须同时配置');
      return null;
    }
    try {
      const certPath = path.resolve(cf);
      const certPem = fs.readFileSync(certPath, 'utf8');
      const keyPem = readKeyPem(path.resolve(kf));
      tls.createSecureContext({ cert: certPem, key: keyPem }); 
      const x = new crypto.X509Certificate(certPem);
      if (new Date(x.validTo).getTime() <= Date.now()) throw new Error('cert-expired');
      mobileTlsInfo = {
        certPem, keyPem, certPath,
        fingerprint: crypto.createHash('sha256').update(x.raw).digest('hex'),
        notAfter: x.validTo,
      };
      log('INFO', `[tls] 手机端口 ${MOBILE_PORT} 使用独立证书（指纹 ${mobileTlsInfo.fingerprint.slice(0, 16)}…，有效期至 ${new Date(x.validTo).toISOString()}）；其它端口仍用主证书`);
      return mobileTlsInfo;
    } catch (e) {
      mobileTlsError = String((e && e.message) || e).slice(0, 200);
      log('WARN', `[tls] 手机端口独立证书加载失败，已回落主证书（手机 wss 将不受信）：${mobileTlsError}`);
      return null;
    }
  }
  





  function loadAddedTls() {
    addedTlsInfo = null; addedTlsError = '';
    const cf = String(cfg.tls.addedCertFile || '').trim(), kf = String(cfg.tls.addedKeyFile || '').trim();
    if (!cf && !kf) return null;
    if (!cf || !kf) { addedTlsError = 'cert-and-key-required'; log('WARN', '[tls] 附加证书未生效：addedCertFile 与 addedKeyFile 必须同时配置'); return null; }
    if (cfg.tls.mode === 'off') { addedTlsError = 'tls-mode-off'; return null; }
    try {
      const certPath = path.resolve(cf);
      const certPem = fs.readFileSync(certPath, 'utf8');
      const keyPem = readKeyPem(path.resolve(kf));
      const ctx = tls.createSecureContext({ cert: certPem, key: keyPem });
      const x = new crypto.X509Certificate(certPem);
      if (new Date(x.validTo).getTime() <= Date.now()) throw new Error('cert-expired');
      const names = new Set();
      const wildcards = new Set();
      for (const m of String(x.subjectAltName || '').matchAll(/DNS:([^,\s]+)/gi)) {
        const n = m[1].toLowerCase();
        
        
        if (n.startsWith('*.')) wildcards.add(n.slice(2)); else names.add(n);
      }
      if (!names.size && !wildcards.size) { const cn = /CN=([^,]+)/.exec(String(x.subject || '')); if (cn) { const n = cn[1].trim().toLowerCase(); if (n.startsWith('*.')) wildcards.add(n.slice(2)); else names.add(n); } }
      if (!names.size && !wildcards.size) throw new Error('cert-has-no-dns-name');
      const matches = (n) => {
        if (names.has(n)) return true;
        for (const base of wildcards) {
          if (n.endsWith('.' + base)) {
            const prefix = n.slice(0, n.length - base.length - 1);
            if (prefix && !prefix.includes('.')) return true; 
          }
        }
        return false;
      };
      addedTlsInfo = {
        certPem, keyPem, certPath, ctx, names, wildcards, matches,
        fingerprint: crypto.createHash('sha256').update(x.raw).digest('hex'),
        notAfter: x.validTo, selfSigned: x.issuer === x.subject,
        subjectAltName: String(x.subjectAltName || ''),
      };
      log('INFO', `[tls] 附加证书已启用（指纹 ${addedTlsInfo.fingerprint.slice(0, 16)}…，域名 ${[...names, ...[...wildcards].map((w) => '*.' + w)].join(', ')}）；主证书与主指纹不变，已 pin 的对端不受影响`);
      return addedTlsInfo;
    } catch (e) {
      addedTlsError = String((e && e.message) || e).slice(0, 200);
      log('WARN', `[tls] 附加证书加载失败，仅用原证书（不影响任何既有连接）：${addedTlsError}`);
      return null;
    }
  }
  
  
  
  
  if (!cfg.tlsAddedCertMigrated && cfg.tls.mode === 'user-cert'
    && path.resolve(cfg.tls.certFile || '') === path.join(TLS_DIR, 'user-cert.pem')
    && path.resolve(cfg.tls.keyFile || '') === path.join(TLS_DIR, 'user-key.pem')
    && fs.existsSync(path.join(TLS_DIR, 'user-cert.pem')) && fs.existsSync(path.join(TLS_DIR, 'user-key.pem'))) {
    try {
      fs.renameSync(path.join(TLS_DIR, 'user-cert.pem'), path.join(TLS_DIR, 'added-cert.pem'));
      fs.renameSync(path.join(TLS_DIR, 'user-key.pem'), path.join(TLS_DIR, 'added-key.pem'));
      cfg.tls = normTlsCfg({ ...cfg.tls, mode: 'self-signed', certFile: '', keyFile: '',
        addedCertFile: path.join(TLS_DIR, 'added-cert.pem'), addedKeyFile: path.join(TLS_DIR, 'added-key.pem') });
      cfg.tlsAddedCertMigrated = true;
      if (saveCfg()) log('INFO', '[tls] 已把 0.8.19 上传的主证书迁移为附加证书；主证书回到原自签，主指纹恢复，已 pin 的对端不再受影响');
      else log('WARN', '[tls] 附加证书迁移后落盘失败（本次运行仍按迁移后配置）');
    } catch (e) {
      log('WARN', '[tls] 附加证书迁移失败，保持原配置：' + String((e && e.message) || e).slice(0, 140));
    }
  }
  try {
    tlsInfo = loadOrCreateTls();
  } catch (e) {
    log('ERROR', 'TLS 初始化失败（拒绝以明文降级）：' + String(e && e.message || e).slice(0, 300));
    throw e;
  }
  if (tlsInfo) log('INFO', `TLS：${cfg.tls.mode} 已启用，证书指纹 sha256:${tlsInfo.fingerprint}`);
  else log('WARN', 'TLS：已按配置关闭（仅回环/VPN 场景可接受）');
  loadMobileTls();
  loadAddedTls();

  function credStat(c) {
    let s = stats.credentials[c.id];
    if (!s) { s = normCredStats({ name: c.name, createdAt: c.createdAt }, c.id); stats.credentials[c.id] = s; }
    if (c.name && s.name !== c.name) s.name = c.name;
    return s;
  }

  
  const inboundRecent = new Map(); 
  function inboundRateCheck(id, bytes, at = Date.now()) {
    const sec = Math.floor(at / 1000);
    let m = inboundRecent.get(id);
    if (!m) { m = { newest: sec, sum: { r: 0, b: 0 }, buckets: new Map() }; inboundRecent.set(id, m); }
    advanceObjectWindow(m, sec);
    if (m.sum.r + 1 > INBOUND_RATE_PER_MIN || m.sum.b + bytes > INBOUND_BYTES_PER_MIN) return false;
    const cur = m.buckets.get(sec) || { r: 0, b: 0 };
    cur.r++; cur.b += bytes;
    m.buckets.set(sec, cur);
    m.sum.r++; m.sum.b += bytes;
    return true;
  }
  function inboundSpeedFor(id, at = Date.now()) {
    const sec = Math.floor(at / 1000);
    const m = inboundRecent.get(id);
    if (!m) return { reqPerMin: 0, bytesPerMin: 0 };
    advanceObjectWindow(m, sec);
    return { reqPerMin: m.sum.r, bytesPerMin: m.sum.b };
  }
  
  function inboundGate(c, costBytes = 0, at = Date.now()) {
    if (!c.limits) return { ok: true };
    const lim = eff(c), s = expand.stats.perInbound[c.id] || (expand.stats.perInbound[c.id] = emptySide());
    const date = new Date(at);
    const reject = (error, scope, limit, used) => ({ ok: false, code: 429, error, scope, limit, used });
    for (const [scope, bucket] of [['daily', s.days[dayKey(date)]], ['monthly', s.months[monthKey(date)]], ['total', s.total]]) {
      const requests = bucket?.requests || 0, bytes = (bucket?.bytesIn || 0) + (bucket?.bytesOut || 0);
      const rq = lim[scope + 'Requests'], bq = lim[scope + 'Bytes'];
      if (rq > 0 && requests + 1 > rq) return reject(scope + '-requests-quota', scope, rq, requests);
      if (costBytes > 0 && bq > 0 && bytes + costBytes > bq) return reject(scope + '-quota', scope, bq, bytes);
    }
    const speed = inboundSpeedFor(c.id, at);
    if (speed.reqPerMin + 1 > lim.ratePerMin) return reject('rate-limit', 'rate', lim.ratePerMin, speed.reqPerMin);
    if (costBytes > 0 && speed.bytesPerMin + costBytes > lim.bytesPerMin) return reject('bytes-rate-limit', 'rate', lim.bytesPerMin, speed.bytesPerMin);
    return { ok: true };
  }
  
  const unauthRecent = new Map(); 
  
  
  
  
  const BUILTIN_IP_BUCKET_MAX = 20_000;
  const builtinIpBuckets = new Map(); 
  function builtinIpRateOk(ip, limitPerMin, at = Date.now()) {
    if (!ip) return false;
    const rate = Math.max(1, limitPerMin) / 60;      
    const capacity = Math.max(2, limitPerMin);       
    let b = builtinIpBuckets.get(ip);
    if (b) { builtinIpBuckets.delete(ip); } else if (builtinIpBuckets.size >= BUILTIN_IP_BUCKET_MAX) {
      const oldest = builtinIpBuckets.keys().next().value; 
      if (oldest !== undefined) builtinIpBuckets.delete(oldest);
    }
    if (!b) b = { tokens: capacity, last: at };
    builtinIpBuckets.set(ip, b);
    b.tokens = Math.min(capacity, b.tokens + Math.max(0, (at - b.last) / 1000) * rate);
    b.last = at;
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }
  
  const rateLimitHeaders = (limit, retryAfterSec = 60) => ({
    'retry-after': String(retryAfterSec),
    'ratelimit-limit': String(limit),
    'ratelimit-remaining': '0',
    'ratelimit-reset': String(retryAfterSec),
  });

  function unauthRateOk(ip, at = Date.now()) {
    if (!ip) return false;
    const sec = Math.floor(at / 1000);
    let m = unauthRecent.get(ip);
    if (!m) {
      if (unauthRecent.size >= MAX_UNAUTH_IPS) return false;
      m = { newest: sec, sum: 0, buckets: new Map() };
      unauthRecent.set(ip, m);
    }
    if (sec > m.newest) {
      const cutoff = sec - 59;
      for (const [bucketSec, count] of m.buckets) {
        if (bucketSec >= cutoff) continue;
        m.sum -= count;
        m.buckets.delete(bucketSec);
      }
      m.newest = sec;
    }
    if (m.sum + 1 > UNAUTH_RATE_PER_MIN) return false;
    m.buckets.set(sec, (m.buckets.get(sec) || 0) + 1);
    m.sum += 1;
    return true;
  }
  const recent = new Map(); 
  const totalRecent = { newest: Math.floor(Date.now() / 1000), sum: { r: 0, b: 0 }, buckets: new Map() };
  


  function advanceSpeedWindow(m, sec) {
    advanceObjectWindow(m, sec);
  }
  function speedAdd(cid, requests, bytes, now) {
    const sec = Math.floor(now / 1000);
    let m = recent.get(cid);
    if (!m) { m = { newest: sec, sum: { r: 0, b: 0 }, buckets: new Map() }; recent.set(cid, m); }
    if (sec > m.newest) advanceSpeedWindow(m, sec);
    const b = m.buckets.get(sec) || { r: 0, b: 0 };
    b.r += requests; b.b += bytes;
    m.buckets.set(sec, b);
    m.sum.r += requests; m.sum.b += bytes;
    advanceObjectWindow(totalRecent, sec);
    const total = totalRecent.buckets.get(sec) || { r: 0, b: 0 };
    total.r += requests; total.b += bytes;
    totalRecent.buckets.set(sec, total);
    totalRecent.sum.r += requests; totalRecent.sum.b += bytes;
  }
  function speedFor(cid, at = Date.now()) {
    const now = Math.floor(at / 1000);
    const m = recent.get(cid);
    if (!m) return { reqPerMin: 0, bytesPerMin: 0 };
    if (now > m.newest) advanceSpeedWindow(m, now);
    return { reqPerMin: m.sum.r, bytesPerMin: m.sum.b };
  }
  function totalSpeed() {
    advanceObjectWindow(totalRecent, Math.floor(Date.now() / 1000));
    return { reqPerMin: totalRecent.sum.r, bytesPerMin: totalRecent.sum.b };
  }
  const pruneTimer = setInterval(() => {
    const cutoff = Math.floor(Date.now() / 1000) - 90;
    for (const [cid, m] of recent) {
      for (const [sec, v] of m.buckets) if (sec < cutoff) { m.sum.r -= v.r; m.sum.b -= v.b; m.buckets.delete(sec); }
      if (!m.buckets.size) recent.delete(cid);
    }
    for (const [cid, m] of inboundRecent) {
      for (const [sec, v] of m.buckets) if (sec < cutoff) { m.sum.r -= v.r; m.sum.b -= v.b; m.buckets.delete(sec); }
      if (!m.buckets.size) inboundRecent.delete(cid);
    }
    for (const [ip, m] of unauthRecent) {
      for (const [sec, n] of m.buckets) if (sec < cutoff) { m.sum -= n; m.buckets.delete(sec); }
      if (!m.buckets.size) unauthRecent.delete(ip);
    }
  }, 15_000);
  pruneTimer.unref();

  function record(c, p = {}) {
    const now = Date.now(), date = new Date(now);
    const s = credStat(c);
    const dk = dayKey(date), mk = monthKey(date), yk = yearKey(date);
    const req = p.requests === undefined ? 1 : Number(p.requests) || 0;
    const add = {
      requests: req,
      bytesIn: Number(p.bytesIn) || 0,
      bytesOut: Number(p.bytesOut) || 0,
      relayed: Number(p.relayed) || 0,
      delivered: Number(p.delivered) || 0,
      rejected: Number(p.rejected) || 0,
      offline: Number(p.offline) || 0,
    };
    const maps = [[s.total], [s.days[dk] || (s.days[dk] = emptyAgg())], [s.months[mk] || (s.months[mk] = emptyAgg())], [s.years[yk] || (s.years[yk] = emptyAgg())]];
    for (const [b] of maps) for (const k of Object.keys(add)) b[k] += add[k];
    const mkey = minuteKey(date);
    if (s.lastMinute.key !== mkey) s.lastMinute = { key: mkey, n: 0 };
    s.lastMinute.n += req;
    if (s.lastMinute.n > s.peakPerMin) { s.peakPerMin = s.lastMinute.n; s.peakAt = now; }
    if (stats.minute.key !== mkey) stats.minute = { key: mkey, n: 0 };
    stats.minute.n += req;
    if (stats.minute.n > stats.peakPerMin) { stats.peakPerMin = stats.minute.n; stats.peakAt = now; }
    s.lastUsed = now;
    c.lastUsed = now;
    speedAdd(c.id, req, add.bytesIn + add.bytesOut, now);
    aggTotalsAdd(add, date); 
    markStatsDirty();
  }

  function eff(c) {
    const out = {};
    for (const k of LIMIT_KEYS) {
      const v = c.limits ? c.limits[k] : null;
      out[k] = v === null || v === undefined ? cfg[k] : Number(v);
    }
    return out;
  }
  function usageOf(c) {
    const s = credStat(c);
    const tot = (b) => (b ? (b.bytesIn || 0) + (b.bytesOut || 0) : 0);
    return {
      day: tot(s.days[dayKey()]),
      month: tot(s.months[monthKey()]),
      year: tot(s.years[yearKey()]),
      total: tot(s.total),
    };
  }
  



  const gatePending = new Map(); 
  function pendingGate(c) {
    let p = gatePending.get(c.id);
    if (!p) { p = { r: 0, b: 0 }; gatePending.set(c.id, p); }
    return p;
  }
  function reserveGate(c, costBytes, now = Date.now()) {
    const g = gate(c, costBytes, now);
    if (!g.ok) return g;
    const p = pendingGate(c); p.r++; p.b += costBytes;
    return { ...g, reservation: { bytes: costBytes } };
  }
  function releaseGate(c, reservation) {
    const p = gatePending.get(c.id);
    if (!p || !reservation) return;
    p.r = Math.max(0, p.r - 1); p.b = Math.max(0, p.b - reservation.bytes);
    if (!p.r && !p.b) gatePending.delete(c.id);
  }
  function gate(c, costBytes = 0, now = Date.now()) {
    const lim = eff(c), s = credStat(c), pending = gatePending.get(c.id) || { r: 0, b: 0 }, date = new Date(now);
    const reject = (error, scope, limit, used) => ({ ok: false, code: 429, error, scope, limit, used });
    for (const [scope, bucket] of [['daily', s.days[dayKey(date)]], ['monthly', s.months[monthKey(date)]], ['total', s.total], ['yearly', s.years[yearKey(date)]]]) {
      const requests = (bucket?.requests || 0) + pending.r, bytes = (bucket?.bytesIn || 0) + (bucket?.bytesOut || 0) + pending.b;
      const rq = lim[scope + 'Requests'], bq = lim[scope + 'Bytes'];
      if (rq > 0 && requests + 1 > rq) return reject(scope + '-requests-quota', scope, rq, requests);
      if (costBytes > 0 && bq > 0 && bytes + costBytes > bq) return reject(scope + '-quota', scope, bq, bytes);
    }
    const speed = speedFor(c.id, now);
    if (speed.reqPerMin + pending.r + 1 > lim.ratePerMin) return reject('rate-limit', 'rate', lim.ratePerMin, speed.reqPerMin + pending.r);
    if (costBytes > 0 && speed.bytesPerMin + pending.b + costBytes > lim.bytesPerMin) return reject('bytes-rate-limit', 'rate', lim.bytesPerMin, speed.bytesPerMin + pending.b);
    return { ok: true };
  }

  
  function firstRunPending() { return fs.existsSync(FIRST_CRED_ENC) || fs.existsSync(FIRST_CRED); }

  
  const ren = new Map(); 
  
  
  const REN_MAX = Math.max(10, Number(process.env.FWARMY_REN_MAX) || 100_000);
  
  const PQ_REN_MAX = Math.max(1, Number(process.env.FWARMY_PQ_REN_MAX) || 20_000);
  let pqPayloadEvicted = 0;
  


  const envVersionClaimed = { v1: 0, v2: 0, unparsed: 0 };
  function noteEnvVersion(env) {
    try {
      const o = JSON.parse(env);
      const v = o && typeof o === 'object' ? Number(o.v) : NaN;
      if (v === 1) envVersionClaimed.v1++;
      else if (v === 2) envVersionClaimed.v2++;
      else envVersionClaimed.unparsed++;
    } catch { envVersionClaimed.unparsed++; }
  }
  let presenceEvicted = 0;
  const zaiXianTtl = () => Math.max(100, Number(cfg.presenceTtlMs) || 60_000);
  const shiJianOk = (ts) => { const n = Number(ts || 0); return !!n && Math.abs(Date.now() - n) <= 5 * 60_000; };
  const yanQianMing = (did, msg, sig) => {
    try { return crypto.verify(null, Buffer.from(msg, 'utf8'), edPub(did), Buffer.from(String(sig || ''), 'base64')); } catch { return false; }
  };
  const queueClean = setInterval(() => {
    const now = Date.now();
    for (const [did, v] of ren) {
      const q = v.queue.filter((x) => x.exp > now);
      queuedCount = Math.max(0, queuedCount - (v.queue.length - q.length));
      if (q.length !== v.queue.length) v.queue = q;
      if (!q.length && now - v.lastSeen > 10 * 60_000) ren.delete(did);
    }
    queuedBytes = queuedBytesSum(); 
  }, 5_000);
  queueClean.unref();
  
  const securityGc = setInterval(() => { pruneSecurity(now()); saveSecurity(); }, 3600_000);
  securityGc.unref();

  
  const QUEUE_BYTE_BUDGET = 64 * 1024 * 1024;
  let queuedBytes = 0;
  let queuedCount = 0;
  function queuedBytesSum() {
    let n = 0;
    for (const v of ren.values()) for (const x of v.queue) n += Buffer.byteLength(x.env, 'utf8');
    return n;
  }
  function enqueueLocal(to, env, now = Date.now(), addition = null, addMeta = null, msgId = '', originMeta = null) {
    
    if (!cfg.accepting) return { ok: false, code: 'not-accepting', body: { ok: false, error: 'not-accepting' }, rejected: 1 };
    const y = ren.get(to);
    if (!y || now - y.lastSeen >= zaiXianTtl()) return { ok: false, code: 'offline', body: { ok: false, offline: true }, offline: 1 };
    const queue = y.queue;
    
    
    while (queue.length && queue[0].exp <= now) {
      queuedBytes = Math.max(0, queuedBytes - Buffer.byteLength(queue[0].env, 'utf8'));
      queuedCount = Math.max(0, queuedCount - 1);
      queue.shift();
    }
    if (queue.length >= cfg.queuePerUser) return { ok: false, code: 'queue-full', body: { ok: false, error: 'queue-full' }, rejected: 1 };
    const envBytes = Buffer.byteLength(env, 'utf8');
    if (queuedBytes + envBytes > QUEUE_BYTE_BUDGET) return { ok: false, code: 'queue-full', body: { ok: false, error: 'queue-full', budgetExceeded: true }, rejected: 1 };
    const id = crypto.randomUUID();
    
    
    
    
    
    
    queue.push({ id, env, msgId: String(msgId || ''), addition: addition || null, addMeta: addition ? (addMeta || null) : null, originMeta: originMeta || null, exp: now + TTL_MS });
    y.queue = queue;
    queuedBytes += envBytes;
    queuedCount++;
    
    return { ok: true, id, body: { ok: true, queued: true }, bytesIn: envBytes, relayed: 1 };
  }

  function removeQueuedById(to, id) {
    const y = ren.get(to); if (!y) return;
    const hit = y.queue.find((x) => x.id === id); if (!hit) return;
    y.queue = y.queue.filter((x) => x.id !== id);
    queuedCount = Math.max(0, queuedCount - 1);
    queuedBytes = Math.max(0, queuedBytes - Buffer.byteLength(hit.env, 'utf8'));
  }
  function peerCredential(p) {
    return p && p.credential ? secret.open(p.credential, 'expand.credential.' + p.id) : '';
  }
  function setPeerCredential(p, plain) {
    const v = String(plain || '').trim();
    p.credential = v ? secret.seal(v, 'expand.credential.' + p.id) : '';
    p.hint = v ? v.slice(-4) : '';
  }
  function tlsFromInput(raw, cur) {
    const base = normTlsPeer(cur);
    if (raw === undefined) return { ok: true, tls: base };
    if (typeof raw === 'string') {
      if (!['pin', 'verify', 'off'].includes(raw)) return { ok: false, error: 'bad-tls-mode' };
      base.mode = raw;
    } else if (raw && typeof raw === 'object') {
      if (raw.mode !== undefined) {
        if (!['pin', 'verify', 'off'].includes(raw.mode)) return { ok: false, error: 'bad-tls-mode' };
        base.mode = raw.mode;
      }
      if (raw.fingerprint !== undefined) {
        const fp = String(raw.fingerprint || '').toLowerCase().replace(/[^0-9a-f]/g, '');
        if (fp && fp.length !== 64) return { ok: false, error: 'bad-fingerprint' };
        base.fingerprint = fp;
      }
      if (raw.servername !== undefined) base.servername = String(raw.servername || '').slice(0, 253);
      if (raw.caFile !== undefined) base.caFile = String(raw.caFile || '').slice(0, 500);
    } else return { ok: false, error: 'bad-tls' };
    if (base.mode === 'pin' && base.fingerprint && base.fingerprint.length !== 64) return { ok: false, error: 'bad-fingerprint' };
    return { ok: true, tls: base };
  }
  async function peerCall(p, pth, { method = 'GET', payload, timeoutMs = UPSTREAM_TIMEOUT_MS, auth = true, tlsOverride = null, credential, noPool = false } = {}) {
    const t = tlsOverride || peerTls(p);
    const headers = {};
    const cred = credential !== undefined ? credential : peerCredential(p);
    if (auth) {
      if (!cred) throw new Error('credential-unreadable');
      headers.authorization = 'Bearer ' + cred;
    }
    return await rawHttpRequest({
      host: p.host, port: p.port, path: pth, method, tls: t, headers,
      body: payload === undefined ? '' : JSON.stringify(payload), timeoutMs, noPool,
    });
  }

  






  async function forwardToPeers(to, env, msgId, meta, route, prefer = null, addition = null, deadline = Date.now() + UPSTREAM_TIMEOUT_MS, addMeta = null) {
    const attempts = [];
    const bytes = Buffer.byteLength(env, 'utf8');
    
    let list = [
      ...expand.outbound.filter((x) => x.enabled && !x.builtin),
      ...expand.outbound.filter((x) => x.enabled && x.builtin),
    ];
    if (prefer) {
      const hit = list.find((p) => {
        const t = peerTls(p);
        if (prefer.tlsFingerprint && t.fingerprint && t.fingerprint === prefer.tlsFingerprint) return true;
        return p.host === prefer.host && p.port === prefer.port;
      });
      if (hit) list = [hit, ...list.filter((p) => p.id !== hit.id)];
    }
    let tried = 0;
    for (const p of list) {
      if (tried >= MAX_FORWARD_PEERS) break;
      const t = peerTls(p);
      if (t.mode === 'pin' && t.fingerprint.length !== 64) {
        attempts.push({ id: p.id, name: p.name, ok: false, ms: 0, error: 'needs-trust' });
        recordExpand('outbound', p.id, { requests: 1, rejected: 1 }, 'needs-trust');
        continue;
      }
      const remain = deadline - Date.now();
      if (remain <= 50) { attempts.push({ id: p.id, name: p.name, ok: false, ms: 0, error: 'timeout' }); break; }
      tried++;
      const body = {
        msgId, to, envelope: env,
        origin: meta.origin, originPub: meta.originPub, originSig: meta.originSig, createdAt: meta.createdAt,
        route: [...route, expand.instanceId], source: expand.instanceId,
        
        ...(addition ? { addition } : { additionLocked: true }),
        
        ...(addition && addMeta ? { additionBy: addMeta.by, additionPub: addMeta.pub, additionSig: addMeta.sig } : {}),
      };
      const t0 = Date.now();
      let resultText = '';
      try {
        const r = await peerCall(p, '/api/expand/relay', { method: 'POST', payload: body, timeoutMs: Math.min(remain, UPSTREAM_TIMEOUT_MS) });
        const j = r.json || {};
        const ok = r.status === 200 && j.ok === true;
        resultText = ok ? 'queued' : (j.error || ('http:' + r.status));
        recordExpand('outbound', p.id, {
          requests: 1, bytesIn: bytes, relayed: 1,
          delivered: ok ? 1 : 0, rejected: ok ? 0 : 1,
        }, resultText);
        attempts.push({ id: p.id, name: p.name, ok, status: r.status, ms: Date.now() - t0, result: { ok: !!j.ok, error: j.error || '', forwarded: !!j.forwarded } });
        if (ok) return { ok: true, via: p, result: j, attempts };
        
        if (r.status === 409 || r.status === 426) return { ok: false, attempts };
      } catch (e) {
        const msg = String((e && e.message) || e);
        resultText = msg === 'timeout' ? 'upstream-timeout' : (msg === 'fingerprint-mismatch' ? 'tls-fingerprint-mismatch' : 'net-error');
        recordExpand('outbound', p.id, { requests: 1, bytesIn: bytes, relayed: 1, rejected: 1 }, resultText);
        attempts.push({ id: p.id, name: p.name, ok: false, ms: Date.now() - t0, error: resultText });
      }
    }
    return { ok: false, attempts };
  }

  function relayRoute(j) {
    const route = Array.isArray(j.route) ? j.route.map((x) => String(x)) : [];
    if (route.length > MAX_ROUTE || route.some((x) => x.length > 64 || !/^[A-Za-z0-9_-]+$/.test(x))) {
      return { ok: false, error: 'route-too-long' };
    }
    if (route.includes(expand.instanceId)) return { ok: false, error: 'loop' };
    return { ok: true, route };
  }

  
  async function handleExpandRelay(req, res) {
    const cred = expandCred(req);
    if (!cred) {
      
      const ip = String(req.socket.remoteAddress || '').slice(0, 80);
      if (!unauthRateOk(ip)) return send(res, 429, { ok: false, error: 'rate-limit', instanceId: expand.instanceId });
      return send(res, 401, { ok: false, error: 'expand-credential-required' });
    }
    if (cred.expiresAt && now() > cred.expiresAt) {
      cred.lastAt = now(); cred.lastResult = 'expired'; markExpandDirty();
      return send(res, 401, { ok: false, error: 'credential-expired', instanceId: expand.instanceId });
    }
    if (credPortUnavailable(cred)) {
      cred.lastAt = now(); cred.lastResult = 'port-unavailable'; markExpandDirty();
      return send(res, 401, { ok: false, error: 'credential-port-unavailable', instanceId: expand.instanceId, boundPort: boundPort || opt.port });
    }
    
    if (!cfg.accepting) return send(res, 503, { ok: false, error: 'not-accepting', instanceId: expand.instanceId });
    if (updateFreeze) return send(res, 503, { ok: false, error: 'updating', instanceId: expand.instanceId });
    
    security.lastInbound = { at: now(), from: String(req.socket.remoteAddress || '').slice(0, 80) };
    markSecurityDirty();
    let j;
    try { j = await body(req, cfg.maxEnvelope + 8192); }
    catch { return send(res, 400, { ok: false, error: 'bad-json' }); }
    
    if (cred.disabled || !expand.inbound.includes(cred) || (cred.expiresAt && now() > cred.expiresAt) || credPortUnavailable(cred)) {
      return send(res, 401, { ok: false, error: 'expand-credential-required' });
    }
    if (!cfg.accepting) return send(res, 503, { ok: false, error: 'not-accepting', instanceId: expand.instanceId });
    if (updateFreeze) return send(res, 503, { ok: false, error: 'updating', instanceId: expand.instanceId });
    const to = String(j.to || '').slice(0, 200);
    const env = String(j.envelope || '');
    const bytes = Buffer.byteLength(env, 'utf8');
    const source = String(j.source || req.socket.remoteAddress || 'unknown').slice(0, 80);
    const msgId = String(j.msgId || '');
    const createdAt = Number(j.createdAt);
    const routeJ = relayRoute(j);
    const fail = (status, error, extra = {}) => {
      recordExpand('inbound', source, { requests: 1, bytesIn: bytes, rejected: 1 }, error, cred.id);
      cred.lastAt = now(); cred.lastResult = error; markExpandDirty();
      return send(res, status, { ok: false, error, instanceId: expand.instanceId, ...extra });
    };
    if (!isMessageId(msgId)) return fail(400, 'bad-msg-id');
    if (!to || !bytes) return fail(400, 'bad-envelope', { maxEnvelope: cfg.maxEnvelope, got: bytes });
    if (bytes > cfg.maxEnvelope) return fail(400, 'bad-envelope', { maxEnvelope: cfg.maxEnvelope, got: bytes, oversized: true });
    if (!Number.isFinite(createdAt) || Math.abs(now() - createdAt) > MESSAGE_WINDOW_MS) return fail(400, 'bad-created-at');
    
    let jAddition = typeof j.addition === 'string' && j.addition ? j.addition : null;
    if (jAddition === null && j.additionLocked !== true) return fail(400, 'addition-required');
    if (jAddition !== null && !validAdditionText(jAddition)) return fail(400, 'bad-addition');
    
    
    let addMeta = null;
    if (jAddition !== null) {
      const m = { by: String(j.additionBy || ''), pub: String(j.additionPub || ''), sig: String(j.additionSig || '') };
      if (verifyAddition(msgId, jAddition, m)) addMeta = m;
      else {
        security.violations.additionUnsigned++;
        markSecurityDirty();
        log('WARN', 'F中继：丢弃无有效来源签名的附加内容（来自 ' + source + '）');
        jAddition = null;
      }
    }
    if (!routeJ.ok) {
      if (routeJ.error === 'loop') security.violations.loop++; else security.violations.routeTooLong++;
      
      
      markSecurityDirty();
      return fail(409, routeJ.error);
    }
    
    if (cred.hash === sha(BUILTIN_EXPAND_TOKEN)) {
      const bIp = String(req.socket.remoteAddress || '').slice(0, 80);
      const bLim = Math.max(1, Math.ceil((eff(cred).ratePerMin || 60) / 2));
      if (!builtinIpRateOk(bIp, bLim)) return send(res, 429, { ok: false, error: 'rate-limit', scope: 'builtin-per-ip', limit: bLim, instanceId: expand.instanceId }, rateLimitHeaders(bLim));
    }
    if (!inboundRateCheck(cred.id, bytes)) return fail(429, 'rate-limit');
    const ig = inboundGate(cred, bytes);
    if (!ig.ok) return fail(429, ig.error);
    const vo = verifyOrigin({ msgId, origin: String(j.origin || ''), originPub: String(j.originPub || ''), originSig: String(j.originSig || ''), to, createdAt, envelope: env });
    if (!vo.ok) return fail(vo.reason === 'loop' ? 409 : 403, vo.reason);
    const note = noteMessage(msgId, String(j.origin || ''));
    if (!note.ok) return fail(409, note.reason === 'blacklisted' ? 'message-blacklisted' : 'duplicate-message', { reason: note.detail || note.reason, count: note.count });

    const local = enqueueLocal(to, env, Date.now(), jAddition, addMeta, msgId,
      { origin: String(j.origin || ''), originPub: String(j.originPub || ''), originSig: String(j.originSig || ''), to, createdAt }); 
    if (local.ok) {
      recordExpand('inbound', source, { requests: 1, bytesIn: bytes, relayed: 1, delivered: 1 }, 'queued', cred.id);
      cred.lastAt = now(); cred.lastResult = 'queued';
      return send(res, 200, { ok: true, queued: true, msgId, instanceId: expand.instanceId });
    }
    
    const deadline = Date.now() + UPSTREAM_TIMEOUT_MS;
    const prefer = cfg.dht.routeByDht ? await dhtRouteTarget(to, Math.max(50, deadline - Date.now() - 500)) : null;
    const fwd = await forwardToPeers(to, env, msgId, {
      origin: String(j.origin), originPub: String(j.originPub), originSig: String(j.originSig), createdAt,
    }, routeJ.route, prefer, jAddition, deadline, addMeta);
    const ok = fwd.ok;
    recordExpand('inbound', source, {
      requests: 1, bytesIn: bytes, relayed: 1,
      delivered: ok ? 1 : 0,
      rejected: ok ? 0 : (local.code === 'queue-full' ? 1 : 0),
      offline: ok ? 0 : (local.offline ? 1 : 0),
    }, ok ? 'forwarded' : local.code, cred.id);
    cred.lastAt = now(); cred.lastResult = ok ? 'forwarded' : local.code;
    if (ok) return send(res, 200, { ok: true, queued: true, forwarded: true, via: fwd.via.name, msgId, instanceId: expand.instanceId });
    return send(res, local.code === 'queue-full' ? 429 : 200, {
      ok: false, error: local.code, offline: !!local.offline, forwarded: false, attempts: fwd.attempts,
      msgId, instanceId: expand.instanceId,
    });
  }
  function handleExpandPing(req, res) {
    const c = expandCred(req);
    if (!c) return send(res, 401, { ok: false, error: 'expand-credential-required' });
    if (c.expiresAt && now() > c.expiresAt) {
      c.lastAt = now(); c.lastResult = 'expired'; markExpandDirty();
      return send(res, 401, { ok: false, error: 'credential-expired' });
    }
    if (credPortUnavailable(c)) {
      c.lastAt = now(); c.lastResult = 'port-unavailable'; markExpandDirty();
      return send(res, 401, { ok: false, error: 'credential-port-unavailable', boundPort: boundPort || opt.port });
    }
    return send(res, 200, {
      ok: true, instanceId: expand.instanceId, product: PRODUCT, version: VERSION,
      port: boundPort || opt.port, tls: tlsPublicView(false), msgPolicy: { replayMaxPasses: REPLAY_MAX_PASSES, windowMs: MESSAGE_WINDOW_MS },
    });
  }
  


  function handleExpandIdentify(req, res, nonce = '') {
    const n = String(nonce || '').replace(/[^A-Za-z0-9_.:-]/g, '').slice(0, 64);
    
    
    if (n) {
      const ip = String(req.socket.remoteAddress || '').slice(0, 80);
      const isLoop = ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
      if (!isLoop && !unauthRateOk(ip)) return send(res, 429, { ok: false, error: 'rate-limit', instanceId: expand.instanceId });
    }
    let sig = '';
    if (n && identityKey) {
      try { sig = crypto.sign(null, Buffer.from('fwarmy-probe|v1|' + n, 'utf8'), identityKey).toString('base64'); } catch { sig = ''; }
    }
    return send(res, 200, {
      ok: true, instanceId: expand.instanceId, product: PRODUCT, version: VERSION,
      port: boundPort || opt.port, tls: tlsPublicView(false), identityPub: expand.identity.pub,
      ...(n ? { nonce: n, sig } : {}),
      msgPolicy: { replayMaxPasses: REPLAY_MAX_PASSES, windowMs: MESSAGE_WINDOW_MS, maxRoute: MAX_ROUTE },
    });
  }

  



  async function handleExpandProbeInbound(req, res) {
    const cred = expandCred(req);
    if (!cred) {
      const ip = String(req.socket.remoteAddress || '').slice(0, 80);
      if (!unauthRateOk(ip)) return send(res, 429, { ok: false, error: 'rate-limit', instanceId: expand.instanceId });
      return send(res, 401, { ok: false, error: 'expand-credential-required' });
    }
    if (cred.expiresAt && now() > cred.expiresAt) return send(res, 401, { ok: false, error: 'credential-expired', instanceId: expand.instanceId });
    let j;
    try { j = await body(req, 4096); } catch { return send(res, 400, { ok: false, error: 'bad-json' }); }
    const r = await probeService.handle({
      body: j, credId: cred.id,
      ip: String(req.socket.remoteAddress || '').slice(0, 80),
    });
    cred.lastAt = now(); cred.lastResult = r.reachable ? 'probe-reachable' : ('probe-' + (r.reason || r.error || 'failed'));
    markExpandDirty();
    
    
    const status = r.ok === false
      ? (r.error === 'rate-limit' ? 429 : (r.error === 'probe-disabled' ? 503 : 400))
      : (r.reason === 'blocked-by-policy' ? 400 : 200);
    return send(res, status, { ...r, instanceId: expand.instanceId });
  }

  

  function handleTunnelOpen(req, res, c, j) {
    const agentPub = String(j.agentPub || '');
    const ttlSec = Math.floor(Number(j.ttlSec) || cfg.tunnel.ttlSecDefault);
    if (!/^[A-Za-z0-9+/=]{20,200}$/.test(agentPub)) return send(res, 400, { ok: false, error: 'bad-agent-pub' });
    if (!shiJianOk(j.ts)) return send(res, 401, { ok: false, error: 'bad-signature' });
    
    
    
    if (j.sigPq && !j.agentPubPq) return send(res, 400, { ok: false, error: 'pq-pub-required', hint: '隧道 open/renew 的 PQ 公钥字段是 agentPubPq（不是信封用的 pubPq）' });
    const vOpen = verifyTunnelSig({ canonical: `tunnel-open|${agentPub}|${ttlSec}|${j.ts}`, pub: agentPub, sig: j.sig, pubPq: j.agentPubPq, sigPq: j.sigPq });
    if (!vOpen.ok) return send(res, 401, { ok: false, error: vOpen.error });
    tunnelHub.noteSigAlg(c.id, vOpen.alg);
    const r = tunnelHub.open({ agentPub, ttlSec, credId: c.id, agentPubPq: String(j.agentPubPq || ''), sigAlg: vOpen.alg });
    if (!r.ok) return send(res, r.error === 'tunnel-limit' ? 503 : 400, { ok: false, error: r.error });
    
    
    record(c);
    return send(res, 200, { ok: true, tid: r.tid, expiresAt: r.expiresAt, ttlSec: r.ttlSec, clamped: r.clamped === true, ttlSecMax: r.ttlSecMax, wssPath: '/api/tunnel/peer', agentPath: '/api/tunnel/agent', maxFrameBytes: cfg.tunnel.maxFrameBytes });
  }

  


  function handleTunnelRenew(req, res, c, j) {
    const tid = String(j.tid || '');
    const agentPub = String(j.agentPub || '');
    const ttlSec = Math.floor(Number(j.ttlSec) || cfg.tunnel.ttlSecDefault);
    if (!/^[0-9a-f]{32}$/.test(tid)) return send(res, 400, { ok: false, error: 'bad-tid' });
    if (!shiJianOk(j.ts)) return send(res, 401, { ok: false, error: 'bad-signature' });
    
    
    
    if (j.sigPq && !j.agentPubPq) return send(res, 400, { ok: false, error: 'pq-pub-required', hint: '隧道 renew 的 PQ 公钥字段是 agentPubPq（不是信封用的 pubPq）' });
    const vRen = verifyTunnelSig({ canonical: `tunnel-renew|${tid}|${ttlSec}|${j.ts}`, pub: agentPub, sig: j.sig, pubPq: j.agentPubPq, sigPq: j.sigPq });
    if (!vRen.ok) return send(res, 401, { ok: false, error: vRen.error });
    tunnelHub.noteSigAlg(c.id, vRen.alg);
    const r = tunnelHub.renew({ tid, ttlSec, agentPub, agentPubPq: String(j.agentPubPq || ''), sigAlg: vRen.alg });
    if (!r.ok) return send(res, r.error === 'unknown-tunnel' ? 404 : 403, { ok: false, error: r.error });
    record(c); 
    return send(res, 200, { ok: true, expiresAt: r.expiresAt, ttlSec: r.ttlSec, clamped: r.clamped === true, ttlSecMax: r.ttlSecMax });
  }

  
  const isLoopback = (req) => {
    const a = String(req.socket.remoteAddress || '');
    return a.startsWith('127.') || a === '::1' || a === '::ffff:127.0.0.1';
  };
  const isLocalHostHeader = (req) => {
    const h = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
    return h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || h === '::1';
  };
  const isSameOriginOrNoOrigin = (req) => {
    const o = String(req.headers.origin || '');
    if (!o) return true;
    try { return new URL(o).host.toLowerCase() === String(req.headers.host || '').toLowerCase(); } catch { return false; }
  };
  const isAdminRequest = (req) => {
    if (!isLoopback(req) || !isLocalHostHeader(req) || !isSameOriginOrNoOrigin(req)) return false;
    if (String(req.headers['sec-fetch-site'] || '') === 'cross-site') return false;
    if (req.method === 'POST' && !/^application\/json\b/i.test(String(req.headers['content-type'] || ''))) return false;
    return true;
  };

  function send(res, code, obj, extraHeaders) {
    const b = Buffer.from(JSON.stringify(obj));
    res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'content-length': b.length, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...(extraHeaders || {}) });
    res.end(b);
  }
  function sendHtml(res, code, html) {
    const b = Buffer.from(html, 'utf8');
    res.writeHead(code, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': b.length,
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
    });
    res.end(b);
  }
  const BODY_BYTE_BUDGET = 64 * 1024 * 1024;
  let bodyBytesInFlight = 0;
  async function body(req, max = 1024 * 1024) {
    const clen = Number(req.headers['content-length']);
    if (Number.isInteger(clen) && clen > 0 && clen <= max) {
      if (bodyBytesInFlight + clen > BODY_BYTE_BUDGET) throw new Error('body-busy');
      bodyBytesInFlight += clen;
      try {
        const buf = Buffer.allocUnsafe(clen);
        let off = 0;
        for await (const c of req) {
          if (off + c.length > clen) throw new Error('too-large');
          c.copy(buf, off); off += c.length;
        }
        if (off !== clen) throw new Error('too-large');
        let j;
        try { j = JSON.parse(buf.toString('utf8') || '{}'); } catch { throw new Error('bad-json'); }
        if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error('bad-json-object');
        return j;
      } finally { bodyBytesInFlight -= clen; }
    }
    const bu = []; let n = 0;
    try {
      for await (const c of req) {
        if (n + c.length > max || bodyBytesInFlight + c.length > BODY_BYTE_BUDGET) throw new Error(n + c.length > max ? 'too-large' : 'body-busy');
        n += c.length;
        bodyBytesInFlight += c.length;
        bu.push(c);
      }
      let j;
      try { j = JSON.parse(Buffer.concat(bu).toString('utf8') || '{}'); } catch { throw new Error('bad-json'); }
      if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error('bad-json-object');
      return j;
    } finally { bodyBytesInFlight -= n; }
  }
  let ADMIN_HTML = '';
  function adminHtml() {
    if (ADMIN_HTML) return ADMIN_HTML;
    try {
      if (IS_SEA && SEA && typeof SEA.getAsset === 'function') ADMIN_HTML = SEA.getAsset('admin.html', 'utf8');
    } catch { ADMIN_HTML = ''; }
    if (!ADMIN_HTML) {
      try { ADMIN_HTML = fs.readFileSync(path.join(HERE, 'admin.html'), 'utf8'); } catch {  }
    }
    if (!ADMIN_HTML) ADMIN_HTML = '<!doctype html><meta charset="utf-8"><title>FWArmy</title><h1>FWArmy</h1><p>管理页文件 admin.html 缺失；请重新构建或使用完整目录。</p>';
    return ADMIN_HTML;
  }

  function sendLogo(res) {
    const svg = IS_SEA && SEA ? Buffer.from(SEA.getAsset('logo.svg')) : fs.readFileSync(path.join(HERE, 'assets', 'logo.svg'));
    res.writeHead(200, { 'content-type': 'image/svg+xml', 'content-length': svg.length,
      'cache-control': 'no-cache', 'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'none'; sandbox" });
    res.end(svg);
  }

  
  function helpHtml() {
    let raw = null;
    if (IS_SEA && SEA) {
      try { raw = SEA.getAsset('help.html', 'utf8'); } catch {  }
    }
    if (raw === null) { try { raw = fs.readFileSync(path.join(HERE, 'help.html'), 'utf8'); } catch { return null; } }
    
    return raw.replace(/__FWARMY_VERSION__/g, VERSION);
  }

  function findCred(idOrHash) {
    const k = String(idOrHash || '');
    if (creds[k]) return creds[k];
    return Object.values(creds).find((c) => c.hash8 && c.hash8 === k) || null;
  }
  function cred(req) {
    const t = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!t) return null;
    const c = hashIndex.get(sha(t));
    return c && !c.disabled ? c : null;
  }

  function aggTotal(list) {
    const o = emptyAgg();
    for (const b of list) if (b) for (const k of Object.keys(o)) o[k] += Number(b[k]) || 0;
    return o;
  }
  function viewCred(c) {
    const s = credStat(c);
    const total = s.total;
    const today = s.days[dayKey()] || emptyAgg();
    const month = s.months[monthKey()] || emptyAgg();
    const year = s.years[yearKey()] || emptyAgg();
    const withBytes = (b) => ({ ...b, bytes: (b.bytesIn || 0) + (b.bytesOut || 0) });
    return {
      id: c.id,
      name: c.name,
      hash8: c.hash8,
      masked: c.tail5 ? '…' + c.tail5 : (c.hash ? '…' + String(c.hash).slice(-5) : ''), 
      public: c.public === true, publicToken: c.public === true ? String(c.publicToken || '') : '', 
      createdAt: c.createdAt,
      disabled: !!c.disabled,
      limits: c.limits,
      effective: eff(c),
      endpoint: c.host ? { host: c.host, port: c.port || CRED_DEFAULT_PORT } : null,
      total: withBytes(total),
      today: withBytes(today),
      month: withBytes(month),
      year: withBytes(year),
      usage: usageOf(c),
      speed: speedFor(c.id),
      peakPerMin: s.peakPerMin,
      peakAt: s.peakAt,
      lastUsed: c.lastUsed || s.lastUsed || 0,
      addition: c.addition || null, 
    };
  }
  
  function adminPage(u) {
    let limit = Math.floor(Number(u && u.searchParams.get('limit')));
    if (!Number.isFinite(limit) || limit <= 0) limit = 200;
    limit = Math.min(5000, limit);
    let offset = Math.floor(Number(u && u.searchParams.get('offset')));
    if (!Number.isFinite(offset) || offset < 0) offset = 0;
    return { limit, offset };
  }
  
  function credsNewestFirst() {
    if (!credsOrderCache) credsOrderCache = Object.values(creds).sort((a, b) => (a.createdAt === b.createdAt ? 0 : a.createdAt < b.createdAt ? 1 : -1));
    return credsOrderCache;
  }
  function buildStats(u) {
    
    
    
    
    ensureBuiltinCredentials(cfg.lang || 'zh-CN');
    const page = adminPage(u);
    const nowMs = Date.now();
    const ck = page.offset + ':' + page.limit;
    let hit = statsAggCache.get(ck);
    
    if (!hit || nowMs - hit.at >= 15_000) {
      const all = Object.values(creds);
      hit = {
        at: nowMs,
        page: {
          perCredential: credsNewestFirst().slice(page.offset, page.offset + page.limit).map(viewCred),
          credTotal: all.length,
          credEnabled: all.reduce((n, c) => n + (c.disabled ? 0 : 1), 0),
          credOffset: page.offset,
          credLimit: page.limit,
        },
      };
      statsAggCache.set(ck, hit);
      if (statsAggCache.size > 128) statsAggCache.delete(statsAggCache.keys().next().value);
    }
    const now = Date.now();
    const total = aggTotals.total;
    const today = aggTotals.days[dayKey()] || emptyAgg();
    const month = aggTotals.months[monthKey()] || emptyAgg();
    const year = aggTotals.years[yearKey()] || emptyAgg();
    const withBytes = (b) => ({ ...b, bytes: (b.bytesIn || 0) + (b.bytesOut || 0) });
    const peak = stats.peakPerMin;
    return {
      ok: true,
      server: 'fwarmy-relay',
      product: PRODUCT,
      version: VERSION,
      uptimeSec: Math.round((Date.now() - STARTED) / 1000),
      accepting: !!cfg.accepting,
      users: [...ren.values()].filter((v) => now - v.lastSeen < zaiXianTtl()).length,
      queued: queuedCount,
      config: cfg,
      totals: { ...withBytes(total), today: withBytes(today), month: withBytes(month), year: withBytes(year), speed: totalSpeed(), peakPerMin: peak, peakAt: stats.peakAt },
      ...hit.page,
      unauthorized: stats.unauthorized,
      firstRunPending: firstRunPending(),
      dataDir: DATA,
      tls: tlsPublicView(),
      security: {
        replay: Object.keys(security.replay).length,
        blacklist: Object.keys(security.blacklist).length,
        origins: Object.keys(security.origins).length,
        lastInbound: security.lastInbound,
      },
      publicIp: { ...lastPub },
      listeningPorts: listeningPorts(),
      entryPort: cfg.ports[0],
      
      
      logging: { dropped: logDropped, streamOpen: !!logStream },
      presence: { entries: ren.size, max: REN_MAX, evicted: presenceEvicted },
      
      pqBinding: {
        carrying: [...ren.values()].filter((v) => v.kemPub).length,
        max: PQ_REN_MAX, evicted: pqPayloadEvicted,
      },
      
      envVersionClaimed: {
        ...envVersionClaimed,
        semantics: '客户端自报的信封 v 字段计数；中继不解析验证信封密码学内容，只读 v 用于统计，不参与路由或投递判定',
      },
      update: updateSummary(),
    };
  }

  
  function emptyUpdate() {
    return { auto: 'check', intervalHours: 6, lastCheck: 0, latest: null, lastError: '', lastInstall: null, triedVersion: '', triedAt: 0, progress: null, sourceStatus: [] };
  }
  function normUpdate(raw) {
    const o = emptyUpdate();
    if (!raw || typeof raw !== 'object') return o;
    if (['off', 'check', 'install'].includes(raw.auto)) o.auto = raw.auto;
    const h = Number(raw.intervalHours);
    if (Number.isFinite(h) && h >= 1 && h <= 168) o.intervalHours = Math.round(h);
    o.lastCheck = Number(raw.lastCheck) || 0;
    o.lastError = String(raw.lastError || '').slice(0, 400);
    o.triedVersion = String(raw.triedVersion || '');
    o.triedAt = Number(raw.triedAt) || 0;
    o.sourceStatus = Array.isArray(raw.sourceStatus) ? raw.sourceStatus.slice(0, 4).map((x) => ({ source: String(x.source || ''), ok: !!x.ok, version: String(x.version || ''), error: String(x.error || '').slice(0, 160) })) : [];
    if (raw.lastInstall && typeof raw.lastInstall === 'object') {
      o.lastInstall = {
        version: String(raw.lastInstall.version || ''), at: Number(raw.lastInstall.at) || 0,
        ok: !!raw.lastInstall.ok, error: String(raw.lastInstall.error || '').slice(0, 300),
      };
    }
    const normReleaseShape = (r) => {
      if (!r || typeof r !== 'object' || !parseSemver(r.version)) return null;
      const a = r.asset && typeof r.asset === 'object' ? r.asset : null;
      return {
        version: String(r.version), tag: String(r.tag || ''),
        source: r.source === 'gitee' ? 'gitee' : 'github',
        name: String(r.name || '').slice(0, 160), publishedAt: String(r.publishedAt || ''),
        notes: String(r.notes || '').slice(0, 6000), url: String(r.url || ''),
        sumsUrl: String(r.sumsUrl || ''),
        asset: a ? {
          name: String(a.name || ''), size: Number(a.size) || 0, url: String(a.url || ''),
          sha256: String(a.sha256 || '').toLowerCase().replace(/^sha256:/, ''),
        } : null,
      };
    };
    if (raw.latest && typeof raw.latest === 'object') {
      o.latest = normReleaseShape(raw.latest);
      if (o.latest && Array.isArray(raw.latest.alternates)) {
        o.latest.alternates = raw.latest.alternates.slice(0, 4).map(normReleaseShape)
          .filter((r) => r && compareVersion(r.version, o.latest.version) === 0);
      }
    }
    return o;
  }
  let upd = emptyUpdate();
  try { upd = normUpdate(JSON.parse(fs.readFileSync(UPDATE_FILE, 'utf8'))); }
  catch (e) {
    if (e && e.code !== 'ENOENT') {
      try { fs.renameSync(UPDATE_FILE, `${UPDATE_FILE}.corrupt-${Date.now()}`); } catch {  }
      log('WARN', 'update.json 损坏，按默认设置启动（原文件已改名保留）');
    }
  }
  let updateTimer = null;
  let updateRetryTimer = null;
  let updateChecking = false;
  let updateInstalling = false;
  let updateClosed = false;
  let pendingUpdatePath = '';
  
  let updateFreeze = false;
  let sharedStateFrozen = false;
  function saveUpdate() {
    try { writeJsonAtomic(UPDATE_FILE, upd); }
    catch (e) { log('WARN', '写 update.json 失败：' + (e && e.message || e)); }
  }
  function updatePlatform() {
    if (process.platform === 'win32' && process.arch === 'x64') return 'win-x64';
    
    
    if (process.platform === 'darwin' && (process.arch === 'x64' || process.arch === 'arm64')) return 'macos-x64';
    if (process.platform === 'linux' && process.arch === 'x64') return 'linux-x64';
    return '';
  }
  function queuedTotal() {
    return queuedCount; 
  }
  function updateSummary() {
    const latest = upd.latest;
    return {
      available: !!(latest && compareVersion(latest.version, VERSION) > 0),
      latest: latest ? latest.version : '',
      auto: upd.auto,
      lastCheck: upd.lastCheck,
      lastError: upd.lastError,
    };
  }
  function updateView() {
    
    try {
      const disk = normUpdate(JSON.parse(fs.readFileSync(UPDATE_FILE, 'utf8')));
      if (disk.lastInstall && (!upd.lastInstall || disk.lastInstall.at >= upd.lastInstall.at)) upd.lastInstall = disk.lastInstall;
    } catch {  }
    const latest = upd.latest;
    const available = !!(latest && compareVersion(latest.version, VERSION) > 0);
    const platform = updatePlatform();
    const assetOk = !!(latest && latest.asset && latest.asset.name && latest.asset.url);
    const staged = IS_SEA && pendingUpdatePath && fs.existsSync(pendingUpdatePath);
    return {
      ok: true,
      current: VERSION,
      platform,
      singleFile: IS_SEA,
      auto: upd.auto,
      intervalHours: upd.intervalHours,
      lastCheck: upd.lastCheck,
      lastError: upd.lastError,
      sourceStatus: upd.sourceStatus || [],
      latest,
      updateAvailable: available,
      canInstall: !!(IS_SEA && platform && available && assetOk && !updateInstalling && !staged), 
      installing: updateInstalling,
      checking: updateChecking,
      staged: !!staged,
      queue: queuedTotal(),
      lastInstall: upd.lastInstall,
      progress: upd.progress || null, 
    };
  }
  
  function allowedUpdateUrl(raw) {
    try {
      const u = new URL(String(raw));
      if (process.env.FWARMY_UPDATE_TEST === '1') return u.protocol === 'http:' || u.protocol === 'https:';
      if (u.protocol !== 'https:') return false;
      const host = u.hostname.toLowerCase();
      return host === 'github.com' || host === 'api.github.com' || host.endsWith('.github.com') || host.endsWith('.githubusercontent.com')
        || host === 'gitee.com' || host === 'api.gitee.com' || host.endsWith('.gitee.com') || host.endsWith('.giteeusercontent.com');
    } catch { return false; }
  }
  
  async function fetchWithHops(url, { headers = {}, timeoutMs = 15_000, maxHops = 5, signal } = {}) {
    let cur = String(url);
    const seen = new Set();
    for (let hop = 0; hop <= maxHops; hop++) {
      if (!allowedUpdateUrl(cur)) throw new Error('update-url-not-allowed');
      if (seen.has(cur)) throw new Error('update-redirect-loop');
      seen.add(cur);
      
      const hopCtl = new AbortController();
      const forwardAbort = () => hopCtl.abort(signal.reason || new Error('aborted'));
      if (signal) {
        if (signal.aborted) forwardAbort();
        else signal.addEventListener('abort', forwardAbort, { once: true });
      }
      const connectTimer = setTimeout(() => hopCtl.abort(new Error('connect-timeout')), timeoutMs);
      let r;
      try {
        r = await fetch(cur, { headers, redirect: 'manual', signal: hopCtl.signal });
      } catch (e) {
        if (signal) signal.removeEventListener('abort', forwardAbort);
        throw e;
      } finally {
        clearTimeout(connectTimer);
      }
      if ([301, 302, 303, 307, 308].includes(r.status)) {
        if (signal) signal.removeEventListener('abort', forwardAbort);
        const loc = r.headers.get('location') || '';
        if (!loc) throw new Error('update-redirect-no-location');
        const next = new URL(loc, cur).toString();
        if (cur.startsWith('https:') && !next.startsWith('https:') && process.env.FWARMY_UPDATE_TEST !== '1') {
          throw new Error('update-redirect-downgrade');
        }
        cur = next;
        continue;
      }
      
      return r;
    }
    throw new Error('update-redirect-too-many');
  }
  async function fetchText(url, timeout = 15_000, accept = 'application/vnd.github+json') {
    const r = await fetchWithHops(url, {
      headers: { 'user-agent': `FWArmy/${VERSION}`, accept },
      timeoutMs: timeout,
      signal: AbortSignal.timeout(timeout),
    });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.text();
  }
  const UPDATE_ASSET_MAX_BYTES = 512 * 1024 * 1024;
  const UPDATE_CONNECT_TIMEOUT_MS = 15_000;
  const UPDATE_STALL_TIMEOUT_MS = 12_000;
  const UPDATE_SOURCE_BUDGET_MS = 120_000;
  const UPDATE_SLOW_AFTER_MS = 20_000;
  const UPDATE_MIN_BYTES_PER_SEC = 24 * 1024;
  async function fetchToFile(url, dest) {
    
    
    const ctl = new AbortController();
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => ctl.abort(new Error('download-stall')), UPDATE_STALL_TIMEOUT_MS);
    };
    const budgetTimer = setTimeout(() => ctl.abort(new Error('download-timeout')), UPDATE_SOURCE_BUDGET_MS);
    try {
      const r = await fetchWithHops(url, {
        headers: { 'user-agent': `FWArmy/${VERSION}` },
        timeoutMs: UPDATE_CONNECT_TIMEOUT_MS,
        signal: ctl.signal,
      });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const total = Number(r.headers.get('content-length')) || 0;
      if (total > UPDATE_ASSET_MAX_BYTES) throw new Error('update-asset-too-large');
      upd.progress = { phase: 'download', pct: 5, got: 0, total, detail: '下载中…' };
      if (!r.body) {
        const all = Buffer.from(await r.arrayBuffer());
        if (all.length > UPDATE_ASSET_MAX_BYTES) throw new Error('update-asset-too-large');
        fs.writeFileSync(dest, all);
        upd.progress = null;
        return;
      }
      const ws = fs.createWriteStream(dest);
      const fmtB = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + 'MB' : Math.round(n / 1024) + 'KB');
      let got = 0;
      const started = Date.now();
      armStall();
      const counter = new Transform({
        transform(chunk, _enc, cb) {
          got += chunk.length;
          if (got > UPDATE_ASSET_MAX_BYTES) { cb(new Error('update-asset-too-large')); return; }
          armStall();
          const elapsed = Date.now() - started;
          if (elapsed >= UPDATE_SLOW_AFTER_MS && (got * 1000 / elapsed) < UPDATE_MIN_BYTES_PER_SEC) {
            cb(new Error('download-too-slow')); return;
          }
          if (total > 0 && got % (1 << 20) < 65536) {
            upd.progress = { phase: 'download', pct: Math.min(80, 5 + Math.round((got / total) * 75)), got, total, detail: `下载中… ${fmtB(got)} / ${fmtB(total)}` };
          }
          cb(null, chunk);
        },
      });
      await pipeline(Readable.fromWeb(r.body), counter, ws);
      upd.progress = null;
    } catch (e) {
      upd.progress = null;
      throw e;
    } finally {
      if (stallTimer) clearTimeout(stallTimer);
      clearTimeout(budgetTimer);
    }
  }
  function hashFile(file) {
    return new Promise((resolve, reject) => {
      const h = crypto.createHash('sha256');
      const s = fs.createReadStream(file);
      s.on('error', reject);
      s.on('data', (d) => h.update(d));
      s.on('end', () => resolve(h.digest('hex')));
    });
  }
  async function fetchVerifiedAsset(release, dest) {
    await fetchToFile(release.asset.url, dest);
    if (release.asset.size && fs.statSync(dest).size !== release.asset.size) throw new Error('size-mismatch');
    let want = String(release.asset.sha256 || '').toLowerCase();
    if (!want && release.sumsUrl) {
      const sums = await fetchText(release.sumsUrl);
      const line = String(sums).split(/\r?\n/).find((x) => x.trim().split(/\s+/)[1] === release.asset.name);
      if (line) want = line.trim().split(/\s+/)[0].toLowerCase();
    }
    if (!want) throw new Error('sha256-missing');
    const got = await hashFile(dest);
    if (got !== want) throw new Error('sha256-mismatch');
  }
  function runCommand(file, args, { timeoutMs = 120_000, maxOutput = 4 * 1024 * 1024 } = {}) {
    return new Promise((resolve, reject) => {
      const child = spawn(file, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '', bytes = 0;
      const take = (buf, which) => {
        bytes += buf.length;
        if (bytes > maxOutput) { try { child.kill(); } catch {  } reject(new Error('command-output-too-large')); return; }
        if (which === 'out') out += String(buf); else err += String(buf);
      };
      child.stdout.on('data', (b) => take(b, 'out'));
      child.stderr.on('data', (b) => take(b, 'err'));
      const timer = setTimeout(() => { try { child.kill(); } catch {  } reject(new Error('command-timeout')); }, timeoutMs);
      child.on('error', (e) => { clearTimeout(timer); reject(e); });
      child.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout: out, stderr: err }); });
    });
  }
  
  function probeLocalIdentity(port, expect = null, timeout = 700) {
    return new Promise((resolve) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/api/health', timeout }, (res) => {
        const chunks = [];
        res.on('data', (d) => chunks.push(d));
        res.on('end', () => {
          let j = null;
          try { j = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {  }
          if (!j || res.statusCode !== 200) return resolve(null);
          if (j.server !== 'fwarmy-relay' && j.server !== 'warmy-relay') return resolve(null);
          if (j.product !== PRODUCT) return resolve(null);
          if (expect && expect.version && j.version !== expect.version) return resolve(null);
          if (expect && expect.dataDirHash && j.dataDirHash && j.dataDirHash !== expect.dataDirHash) return resolve(null);
          resolve(j);
        });
      });
      req.on('timeout', () => { try { req.destroy(); } catch {  } resolve(null); });
      req.on('error', () => resolve(null));
    });
  }
  function findUpdateBinary(dir, name, depth = 0) {
    let ents = [];
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return ''; }
    for (const e of ents) if (e.isFile() && e.name === name) return path.join(dir, e.name);
    if (depth >= 3) return '';
    for (const e of ents) {
      if (!e.isDirectory()) continue;
      const hit = findUpdateBinary(path.join(dir, e.name), name, depth + 1);
      if (hit) return hit;
    }
    return '';
  }
  async function fetchJson(url, timeout = 15_000, accept = 'application/json') {
    const r = await fetchWithHops(url, { headers: { 'user-agent': `FWArmy/${VERSION}`, accept }, timeoutMs: timeout });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  }
  function updateApiBases() {
    const gh = String(process.env.FWARMY_UPDATE_API || 'https://api.github.com/repos/Pondsi/FWArmy').replace(/\/+$/, '');
    const gitee = String(process.env.FWARMY_UPDATE_API_GITEE || 'https://gitee.com/api/v5/repos/pondsi/FWArmy').replace(/\/+$/, '');
    if (process.env.FWARMY_UPDATE_TEST !== '1') {
      if (gh !== 'https://api.github.com/repos/Pondsi/FWArmy' || gitee !== 'https://gitee.com/api/v5/repos/pondsi/FWArmy') throw new Error('update-api-not-allowed');
    }
    return { github: gh, gitee };
  }
  async function latestStableReleases(base, source) {
    const accept = source === 'github' ? 'application/vnd.github+json' : 'application/json';
    const j = await fetchJson(`${base}/releases?per_page=30`, 15_000, accept);
    const list = Array.isArray(j) ? j : (Array.isArray(j.releases) ? j.releases : []);
    const stable = list.filter((r) => r && !r.draft && !r.prerelease && parseSemver(String(r.tag_name || r.tag || '').replace(/^v/i, '')));
    stable.sort((a, b) => compareVersion(String(b.tag_name || b.tag || '').replace(/^v/i, ''), String(a.tag_name || a.tag || '').replace(/^v/i, '')));
    return stable.slice(0, 5);
  }
  async function fetchSourceUpdateViaApi(source, base, platform) {
    const releases = await latestStableReleases(base, source);
    if (!releases.length) throw new Error('no-stable-release');
    let lastErr = null;
    for (const rel of releases) {
      try {
        let assets = Array.isArray(rel.assets) ? rel.assets : [];
        if (source === 'gitee') {
          const files = await fetchJson(`${base}/releases/${rel.id}/attach_files`, 15_000, 'application/json');
          assets = Array.isArray(files) ? files : (Array.isArray(files.attach_files) ? files.attach_files : []);
        }
        const normalized = normalizeRelease(source, rel, assets, platform);
        if (normalized.asset) return normalized;
        lastErr = new Error('no-platform-asset');
      } catch (e) { lastErr = e; }
    }
    throw lastErr || new Error('no-platform-asset');
  }

  









  async function fetchGiteeViaWeb(apiBase, platform) {
    const m = /^https:\/\/gitee\.com\/api\/v5\/repos\/([^/]+)\/([^/]+)\/?$/.exec(String(apiBase || ''));
    if (!m) throw new Error('gitee-web-base-unparsable');
    const suffix = assetSuffix(platform);
    if (!suffix) throw new Error('no-platform-asset');
    const web = `https://gitee.com/${m[1]}/${m[2]}`;
    const latestUrl = `${web}/releases/latest`;
    

    let finalUrl = '';
    try {
      const res = await fetch(latestUrl, { redirect: 'follow', signal: AbortSignal.timeout(15_000) });
      finalUrl = String(res.url || '');
      try { if (res.body) await res.body.cancel(); } catch {  }
    } catch {  }
    
    const tm = /\/(?:blazearchive|tag)\/(v?[0-9][0-9A-Za-z+.\-]*)/.exec(finalUrl);
    if (!tm) throw new Error('gitee-tag-not-found');
    
    const bare = tm[1].replace(/\.(?:zip|tgz|tar\.gz|tar\.bz2|tar\.xz|tar)$/i, '');
    const tagged = bare.startsWith('v') ? bare : 'v' + bare;
    const version = tagged.replace(/^v/i, '');
    if (!parseSemver(version)) throw new Error('release-invalid-semver');
    const dl = `${web}/releases/download/${tagged}`;
    const assetName = `FWArmy-${version}${suffix}`;
    let sha = '';
    try {
      const s = await fetch(`${dl}/SHA256SUMS`, { signal: AbortSignal.timeout(15_000) });
      if (s.ok) {
        const line = (await s.text()).split(/\r?\n/).find((l) => l.trim().endsWith(assetName));
        if (line) sha = String(line.trim().split(/[*\s]+/)[0] || '').toLowerCase();
      }
    } catch {  }
    return normalizeRelease('gitee', { tag_name: tagged, name: `FWArmy ${tagged}`, html_url: `${web}/releases/tag/${tagged}` }, [
      { name: assetName, size: 0, browser_download_url: `${dl}/${assetName}`, sha256: sha },
      { name: 'SHA256SUMS', size: 0, browser_download_url: `${dl}/SHA256SUMS` },
    ], platform);
  }

  async function fetchSourceUpdate(source, base, platform) {
    try {
      return await fetchSourceUpdateViaApi(source, base, platform);
    } catch (apiErr) {
      if (source !== 'gitee') throw apiErr;
      const viaWeb = await fetchGiteeViaWeb(base, platform);
      if (!viaWeb || !viaWeb.asset) throw apiErr;
      log('WARN', `更新检查：Gitee API 不可用（${String(apiErr && apiErr.message || apiErr).slice(0, 100)}），已改走网页路径取到 ${viaWeb.version}`);
      return viaWeb;
    }
  }
  async function checkUpdate(manual = false, allowAuto = true) {
    if (updateChecking || updateClosed) return updateView();
    updateChecking = true;
    try {
      const bases = updateApiBases();
      const platform = updatePlatform();
      
      const settled = await Promise.allSettled([
        fetchSourceUpdate('github', bases.github, platform),
        fetchSourceUpdate('gitee', bases.gitee, platform),
      ]);
      const candidates = settled.map((x, i) => x.status === 'fulfilled'
        ? { ok: true, source: i === 0 ? 'github' : 'gitee', release: x.value }
        : { ok: false, source: i === 0 ? 'github' : 'gitee', error: String(x.reason && x.reason.message || x.reason).slice(0, 160) });
      upd.sourceStatus = candidates.map((c) => ({ source: c.source, ok: c.ok, version: c.ok ? c.release.version : '', error: c.ok ? '' : c.error }));
      const chosen = chooseUpdate(candidates);
      if (!chosen) {
        const errors = candidates.filter((c) => !c.ok).map((c) => (c.source === 'github' ? 'GitHub' : 'Gitee') + ': ' + c.error).join('；');
        throw new Error(errors || 'update-no-source');
      }
      const version = chosen.version;
      upd.latest = chosen;
      upd.lastCheck = Date.now();
      upd.lastError = '';
      saveUpdate();
      const available = compareVersion(version, VERSION) > 0;
      log('INFO', `更新检查：当前 ${VERSION}，最新 ${version}（${chosen.source === 'gitee' ? 'Gitee' : 'GitHub'}）${available ? '（有新版本）' : ''}${manual ? '（手动）' : ''}`);
      
      const triedRecently = upd.triedVersion === version && Date.now() - (upd.triedAt || 0) < 6 * 3600_000;
      if (allowAuto && upd.auto === 'install' && available && !triedRecently && !updateInstalling) {
        if (queuedTotal() === 0) {
          upd.triedVersion = version;
          upd.triedAt = Date.now();
          saveUpdate();
          setImmediate(() => installUpdate(false).catch((e) => log('WARN', '自动更新失败：' + String(e && e.message || e).slice(0, 200))));
        } else {
          log('INFO', '自动更新暂缓：队列还有消息，60 秒后重试');
          if (updateRetryTimer) clearTimeout(updateRetryTimer);
          updateRetryTimer = setTimeout(() => {
            updateRetryTimer = null;
            if (!updateClosed && upd.auto === 'install') checkUpdate(false);
          }, 60_000);
          updateRetryTimer.unref?.();
        }
      }
    } catch (e) {
      upd.lastCheck = Date.now();
      upd.lastError = String(e && e.message || e).slice(0, 300);
      saveUpdate();
      log('WARN', '更新检查失败：' + upd.lastError);
    } finally {
      updateChecking = false;
    }
    return updateView();
  }
  function scheduleUpdateCheck(delayMs) {
    if (updateTimer) { clearTimeout(updateTimer); updateTimer = null; }
    if (updateClosed || upd.auto === 'off') return;
    updateTimer = setTimeout(() => {
      updateTimer = null;
      checkUpdate(false).finally(() => scheduleUpdateCheck(upd.intervalHours * 3600_000));
    }, Math.max(1000, Number(delayMs) || 0));
    updateTimer.unref?.();
  }
  async function installUpdate(force = false) {
    if (updateInstalling) throw new Error('update-in-progress');
    if (IS_SEA && pendingUpdatePath && fs.existsSync(pendingUpdatePath)) throw new Error('update-pending-restart'); 
    if (!IS_SEA) throw new Error('not-single-file');
    const platform = updatePlatform();
    if (!platform) throw new Error('unsupported-platform');
    if (!upd.latest || !upd.latest.asset) await checkUpdate(true, false);
    const latest = upd.latest;
    if (!latest || !latest.asset) throw new Error('no-update-asset');
    if (process.env.FWARMY_UPDATE_TEST !== '1' && compareVersion(latest.version, VERSION) <= 0) throw new Error('already-latest');
    if (!force && queuedTotal() > 0) throw new Error('queue-not-empty');
    updateInstalling = true;
    updateFreeze = true; 
    upd.lastError = '';
    saveUpdate();
    const work = path.join(DATA, 'updates', latest.version.replace(/[^0-9A-Za-z._-]/g, '_'));
    try {
      fs.rmSync(work, { recursive: true, force: true });
      fs.mkdirSync(work, { recursive: true });
      const candidates = [latest, ...(Array.isArray(latest.alternates) ? latest.alternates : [])]
        .filter((r) => r && r.asset && r.asset.url && compareVersion(r.version, latest.version) === 0);
      const failures = [];
      let active = null;
      let archive = '';
      for (const candidate of candidates) {
        const candidateArchive = path.join(work, String(candidate.asset.name).replace(/[\\/:*?"<>|]/g, '_'));
        log('INFO', `更新：下载 ${candidate.version} ${candidate.asset.name}（${candidate.source === 'gitee' ? 'Gitee' : 'GitHub'}）`);
        upd.progress = { phase: 'download', pct: 2, got: 0, total: 0, detail: '连接下载…' };
        try {
          await fetchVerifiedAsset(candidate, candidateArchive);
          active = candidate;
          archive = candidateArchive;
          break;
        } catch (e) {
          failures.push(`${candidate.source === 'gitee' ? 'Gitee' : 'GitHub'}: ${String(e && e.message || e).slice(0, 160)}`);
          try { fs.rmSync(candidateArchive, { force: true }); } catch {  }
        }
      }
      if (!active) throw new Error(failures.join('；') || 'download-failed');
      upd.latest = active;
      upd.progress = { phase: 'verify', pct: 85, detail: '校验 SHA-256…' };
      saveUpdate();
      upd.progress = { phase: 'extract', pct: 90, detail: '解压安装包…' };
      const extract = path.join(work, 'extract');
      fs.mkdirSync(extract, { recursive: true });
      
      {
        const tarExe = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe') : 'tar';
        if (process.platform === 'win32' && !fs.existsSync(tarExe)) throw new Error('archive-precheck-unavailable');
        const lx = await runCommand(tarExe, ['-tf', archive], { timeoutMs: 60_000 });
        if (lx.status !== 0) throw new Error('archive-list-failed');
        const entries = String(lx.stdout || '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
        if (entries.length > 2000) throw new Error('archive-too-many-entries');
        for (const en of entries) {
          const norm = en.replace(/\\/g, '/');
          if (norm.startsWith('/') || /^[A-Za-z]:/.test(norm) || norm.split('/').includes('..')) throw new Error('archive-entry-path-not-allowed');
        }
        const tv = await runCommand(tarExe, ['-tvf', archive], { timeoutMs: 60_000 });
        if (tv.status !== 0) throw new Error('archive-type-list-failed');
        for (const line of String(tv.stdout || '').split(/\r?\n/).filter(Boolean)) {
          if (!/^[-d]/.test(line)) throw new Error('archive-link-or-device-not-allowed');
        }
      }
      const tarExe = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe') : 'tar';
      const x = await runCommand(tarExe, [archive.toLowerCase().endsWith('.zip') ? '-xf' : '-xzf', archive, '-C', extract], { timeoutMs: 120_000 });
      if (x.status !== 0) throw new Error('extract-failed: ' + String(x.stderr || x.stdout).slice(0, 120));
      
      {
        const budget = 512 * 1024 * 1024;
        let total = 0;
        const walk = (dir, depth = 0) => {
          if (depth > 4) return;
          for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
            const p = path.join(dir, e.name);
            if (e.isSymbolicLink()) throw new Error('extract-symlink-not-allowed');
            if (e.isDirectory()) walk(p, depth + 1);
            else if (e.isFile()) total += fs.statSync(p).size;
            if (total > budget) throw new Error('extract-size-exceeded');
          }
        };
        walk(extract);
      }
      const binName = process.platform === 'win32' ? 'FWArmy.exe' : 'FWArmy';
      const found = findUpdateBinary(extract, binName);
      if (!found) throw new Error('binary-not-found');
      if (process.platform !== 'win32') fs.chmodSync(found, 0o755);
      let newVer;
      try { newVer = await runCommand(found, ['--version'], { timeoutMs: 30_000 }); }
      catch { throw new Error('new-binary-cannot-run'); }
      if (newVer.status !== 0 || !/FWArmy/.test(String(newVer.stdout))) throw new Error('new-binary-cannot-run');
      if (process.env.FWARMY_UPDATE_TEST !== '1' && !String(newVer.stdout).includes(`FWArmy ${latest.version}`)) {
        throw new Error('new-binary-version-mismatch');
      }
      upd.progress = { phase: 'stage', pct: 95, detail: '暂存新程序…' };
      const staged = path.join(work, binName + '.new');
      fs.rmSync(staged, { force: true });
      fs.copyFileSync(found, staged);
      if (process.platform !== 'win32') fs.chmodSync(staged, 0o755);
      pendingUpdatePath = staged;
      log('INFO', `更新：已暂存 ${staged} exists=${fs.existsSync(staged)} size=${fs.existsSync(staged) ? fs.statSync(staged).size : 0}`);
      
      upd.progress = { phase: 'restart', pct: 98, detail: '排空队列，准备重启…' };
      const drainDeadline = Date.now() + 35_000;
      while (queuedTotal() > 0 && Date.now() < drainDeadline) await sleep(500);
      if (!force && queuedTotal() > 0) throw new Error('queue-not-empty');
      upd.lastInstall = { version: latest.version, at: Date.now(), ok: false, error: '' };
      upd.lastError = '';
      saveUpdate();
      log('INFO', `更新：${latest.version} 已下载并校验（队列 ${queuedTotal()}），准备重启`);
      setTimeout(() => { applyUpdate(staged).catch((e) => log('ERROR', '重启应用更新失败：' + String(e && e.message || e).slice(0, 200))); }, 500).unref?.();
      return updateView();
    } catch (e) {
      const msg = String(e && e.message || e).slice(0, 300);
      pendingUpdatePath = '';
      try { fs.rmSync(work, { recursive: true, force: true }); } catch {  }
      updateFreeze = false;
      upd.lastError = msg;
      upd.lastInstall = { version: latest.version, at: Date.now(), ok: false, error: msg };
      upd.progress = null; 
      saveUpdate();
      log('WARN', '更新失败：' + msg);
      throw e;
    } finally {
      updateInstalling = false;
    }
  }
  async function applyUpdate(stagedPath = '') {
    if (!IS_SEA) return;
    
    if (updateClosed) {
      log('WARN', '更新已取消：服务器处于关闭流程');
      return;
    }
    const current = process.execPath;
    const staged = stagedPath || pendingUpdatePath || (current + '.new');
    log('INFO', `更新：检查待替换文件 ${staged} exists=${fs.existsSync(staged)}`);
    if (!fs.existsSync(staged)) {
      pendingUpdatePath = ''; 
      updateFreeze = false;
      upd.lastError = 'staged-missing';
      upd.lastInstall = { version: upd.latest ? upd.latest.version : '', at: Date.now(), ok: false, error: 'staged-missing' };
      saveUpdate();
      log('WARN', '更新：找不到待替换文件，保留当前程序');
      return;
    }
    
    
    const args = ['--server', `--host=${opt.host}`, `--data=${DATA}`, '--no-open'];
    if (opt.portExplicit) args.push(`--port=${actualPort || opt.port}`);
    if (opt.quiet) args.push('--quiet');
    if (opt.noTray) args.push('--no-tray'); 
    if (opt.logFile) args.push(`--log-file=${opt.logFile}`);
    const old = `${current}.old-${Date.now()}`;
    log('INFO', `更新：关闭服务并重启以应用 ${upd.latest ? upd.latest.version : '新版本'}`);
    try { await close(); } catch {  }
    sharedStateFrozen = true; 
    releaseLock(); 
    const companionBackups = new Map();
    let movedOld = false, movedNew = false, copyFallback = false;
    try {
      fs.renameSync(current, old); movedOld = true;
      try { fs.renameSync(staged, current); }
      catch (e) {
        if (!e || e.code !== 'EXDEV') throw e;
        fs.copyFileSync(staged, current);
        if (process.platform !== 'win32') fs.chmodSync(current, 0o755);
        copyFallback = true;
      }
      movedNew = true;
      
      
      try {
        const workDir = path.join(DATA, 'updates', upd.latest ? String(upd.latest.version).replace(/[^0-9A-Za-z._-]/g, '_') : '');
        const extractDir = path.join(workDir, 'extract');
        const COMPANION_FILES = ['fwarmy-tray.ps1', 'start.bat', 'stop.bat', 'fwarmy-headless.bat', 'fwarmy-console.bat', 'set-folder-icon.bat', 'install.ps1', 'assets/fwarmy.ico', 'assets/logo.svg'];
        
        
        const findCompanion = (dir, base, depth = 0) => {
          let ents = [];
          try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return ''; }
          for (const e of ents) if (e.isFile() && e.name === base) return path.join(dir, e.name);
          if (depth >= 3) return '';
          for (const e of ents) {
            if (!e.isDirectory()) continue;
            const hit = findCompanion(path.join(dir, e.name), base, depth + 1);
            if (hit) return hit;
          }
          return '';
        };
        for (const f of COMPANION_FILES) {
          const src = findCompanion(extractDir, path.basename(f));
          if (!src) { log('WARN', `更新：归档中未找到伴随文件 ${f}（跳过）`); continue; }
          const dst = path.join(path.dirname(current), f);
          try {
            let backup = null, existed = false;
            try { backup = fs.readFileSync(dst); existed = true; } catch {  }
            companionBackups.set(dst, { existed, backup });
            fs.mkdirSync(path.dirname(dst), { recursive: true });
            fs.copyFileSync(src, dst);
            log('INFO', `更新：同步伴随文件 ${f}`);
          } catch {  }
        }
      } catch {  }
      const childEnv = { ...process.env };
      
      if (process.env.FWARMY_UPDATE_TEST === '1' && upd.latest && upd.latest.version) {
        childEnv.FWARMY_FAKE_VERSION = upd.latest.version;
      }
      const child = spawn(current, args, { detached: true, stdio: 'ignore', cwd: path.dirname(current), windowsHide: true, env: childEnv });
      if (!child.pid) throw new Error('spawn-failed');
      child.on('error', (e) => log('ERROR', '新版本启动失败：' + String(e && e.message || e).slice(0, 200)));
      child.unref();
      log('INFO', `更新：新进程已启动 pid=${child.pid}，等待健康检查`);
      
      const expect = { version: upd.latest ? upd.latest.version : '', dataDirHash };
      let healthy = false;
      for (let i = 0; i < 120; i++) {
        await sleep(250);
        if (await probeLocalIdentity(actualPort || opt.port, expect)) { healthy = true; break; }
      }
      if (!healthy) {
        try { child.kill(); } catch {  }
        throw new Error('new-server-not-healthy');
      }
      upd.lastInstall = { version: expect.version, at: Date.now(), ok: true, error: '' };
      upd.lastError = '';
      try { writeJsonAtomic(UPDATE_FILE, upd); } catch {  }
      log('INFO', '更新：新进程健康（产品/版本/数据目录核对通过），旧进程退出');
      setTimeout(() => process.exit(0), 100);
    } catch (e) {
      try {
        if (movedNew) {
          if (copyFallback) {
            fs.copyFileSync(current, staged);
            fs.rmSync(current, { force: true });
          } else {
            fs.renameSync(current, staged);
          }
          movedNew = false;
        }
        if (movedOld) { fs.renameSync(old, current); movedOld = false; }
      } catch {  }
      for (const [dst, saved] of companionBackups) {
        try {
          if (saved.existed) fs.writeFileSync(dst, saved.backup);
          else fs.rmSync(dst, { force: true });
        } catch (e) { log('WARN', `更新回滚：恢复伴随文件失败 ${path.basename(dst)}：${String(e && e.message || e).slice(0, 120)}`); }
      }
      upd.lastError = 'restart-failed: ' + String(e && e.message || e).slice(0, 200);
      upd.lastInstall = { version: upd.latest ? upd.latest.version : '', at: Date.now(), ok: false, error: upd.lastError };
      saveUpdate();
      log('ERROR', '更新替换失败：' + upd.lastError);
      try {
        const fb = spawn(current, args, { detached: true, stdio: 'ignore', cwd: path.dirname(current), windowsHide: true });
        if (!fb.pid) throw new Error('fallback-spawn-failed');
        fb.on('error', (e) => log('ERROR', '更新回滚：旧版本启动失败 ' + String(e && e.message || e).slice(0, 160)));
        fb.unref();
        for (let i = 0; i < 120; i++) { await sleep(250); if (await probeLocalIdentity(actualPort || opt.port, { version: VERSION, dataDirHash })) { setTimeout(() => process.exit(0), 100); return; } }
      } catch {  }
      setTimeout(() => process.exit(1), 500);
    }
  }

  
  let autoRestartTimer = null;
  function autorestartView() {
    const ar = cfg.autorestart;
    return { enabled: !!ar.enabled, intervalHours: ar.intervalHours, nextAt: ar.nextAt || 0, approxDays: ar.intervalHours / 24 };
  }
  function scheduleAutoRestart() {
    if (autoRestartTimer) { clearTimeout(autoRestartTimer); autoRestartTimer = null; }
    const ar = cfg.autorestart;
    if (!ar || !ar.enabled) return;
    let wait = (ar.nextAt || 0) - Date.now();
    if (wait <= 0) {
      
      ar.nextAt = Date.now() + ar.intervalHours * 3600_000;
      if (!saveCfg()) log('WARN', '自动重启：写下次重启时间到 config.json 失败');
      wait = ar.nextAt - Date.now();
    }
    autoRestartTimer = setTimeout(() => void doAutoRestart(), wait);
    if (autoRestartTimer.unref) autoRestartTimer.unref();
    log('INFO', `自动重启：已安排，下次重启时间 ${new Date(ar.nextAt).toLocaleString()}（${ar.intervalHours}h 间隔）`);
  }
  async function doAutoRestart() {
    if (updateClosed || stopping || !cfg.autorestart || !cfg.autorestart.enabled) return;
    log('INFO', '自动重启：到达计划时间，开始重启');
    
    cfg.autorestart.nextAt = Date.now() + cfg.autorestart.intervalHours * 3600_000;
    if (!saveCfg()) log('WARN', '自动重启：保存下次重启时间失败');
    const args = ['--server', `--host=${opt.host}`, `--data=${DATA}`, '--no-open'];
    if (opt.portExplicit) args.push(`--port=${actualPort || opt.port}`); 
    if (opt.quiet) args.push('--quiet');
    if (opt.noTray) args.push('--no-tray');
    if (opt.logFile) args.push(`--log-file=${opt.logFile}`);
    const current = process.execPath;
    try { await close(); } catch {  }
    sharedStateFrozen = true; 
    releaseLock();
    
    const launch = IS_SEA
      ? { cmd: current, args }
      : { cmd: current, args: [SELF_FILE || path.join(HERE, 'server.mjs'), ...args] };
    const fallbackCurrent = async () => {
      try {
        const fb = spawn(launch.cmd, launch.args, { detached: true, stdio: 'ignore', cwd: IS_SEA ? path.dirname(current) : HERE, windowsHide: true });
        if (!fb.pid) return false;
        fb.on('error', (e) => log('ERROR', '自动重启：回滚进程启动失败 ' + String(e && e.message || e).slice(0, 160)));
        fb.unref();
        for (let i = 0; i < 120; i++) { await sleep(250); if (await probeLocalIdentity(actualPort || opt.port, { version: VERSION, dataDirHash })) return true; }
      } catch {  }
      return false;
    };
    const child = spawn(launch.cmd, launch.args, { detached: true, stdio: 'ignore', cwd: IS_SEA ? path.dirname(current) : HERE, windowsHide: true });
    if (!child.pid) {
      log('ERROR', '自动重启：spawn 失败，尝试回滚当前版本');
      if (await fallbackCurrent()) { log('INFO', '自动重启：回滚进程健康，旧进程退出'); setTimeout(() => process.exit(0), 100); }
      else log('ERROR', '自动重启：回滚也失败，请手动启动 FWArmy');
      return;
    }
    child.on('error', (e) => log('ERROR', '自动重启：新进程启动失败 ' + String(e && e.message || e).slice(0, 200)));
    child.unref();
    log('INFO', `自动重启：新进程已启动 pid=${child.pid}，等待健康检查`);
    const expect = { version: VERSION, dataDirHash };
    let healthy = false;
    for (let i = 0; i < 120; i++) {
      await sleep(250);
      if (await probeLocalIdentity(actualPort || opt.port, expect)) { healthy = true; break; }
    }
    if (!healthy) {
      try { child.kill(); } catch {  }
      log('ERROR', '自动重启：新进程健康检查未通过，尝试回滚当前版本');
      if (await fallbackCurrent()) { log('INFO', '自动重启：回滚进程健康，旧进程退出'); setTimeout(() => process.exit(0), 100); }
      else log('ERROR', '自动重启：回滚也失败，请手动启动 FWArmy');
      return;
    }
    log('INFO', '自动重启：新进程健康（产品/版本/数据目录核对通过），旧进程退出');
    setTimeout(() => process.exit(0), 100);
  }

  async function adminApi(req, res, u) {
    const p = u.pathname;
    if (req.method === 'GET' && p === '/api/admin/stats') return send(res, 200, buildStats(u));
    if (req.method === 'GET' && p === '/api/admin/lang') return send(res, 200, { ok: true, lang: cfg.lang, asked: cfg.langAsked }); 
    if (req.method === 'POST' && p === '/api/admin/lang') {
      const j = await body(req);
      
      if (j.lang !== undefined && j.lang !== null && (typeof j.lang !== 'string' || !UI_LANGS.includes(j.lang))) return send(res, 400, { ok: false, error: 'bad-lang' });
      if (j.lang === null) cfg.langAsked = false; else cfg.langAsked = true;
      if (j.asked === true && j.lang === undefined) cfg.langAsked = true; 
      if (j.lang !== undefined) cfg.lang = j.lang === null ? null : j.lang;
      if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
      
      if (cfg.lang) ensureBuiltinCredentials(cfg.lang);
      log('INFO', '界面语言已保存：' + String(cfg.lang) + ' asked=' + cfg.langAsked);
      return send(res, 200, { ok: true, lang: cfg.lang, asked: cfg.langAsked });
    }
    if (req.method === 'GET' && p === '/api/admin/export-config') {
      
      
      
      const pkg = {
        format: 'fwarmy-config', v: 1, exportedAt: Date.now(), version: VERSION,
        config: cfg,
        credentials: { items: creds },
        expand,
        addition: { texts: (cfg.addition && Array.isArray(cfg.addition.texts) ? cfg.addition.texts : []) },
        security,
      };
      return send(res, 200, { ok: true, package: pkg, filename: 'fwarmy-config.nm' });
    }
    if (req.method === 'POST' && p === '/api/admin/import-config') {
      
      const j = await body(req, 16 * 1024 * 1024);
      const pkg = j && typeof j.package === 'object' ? j.package : (j && typeof j === 'object' && j.format ? j : null);
      if (!pkg || pkg.format !== 'fwarmy-config') return send(res, 400, { ok: false, error: 'bad-package', hint: '不是 FWArmy 配置包（.nm）' });
      if (pkg.v !== 1) return send(res, 400, { ok: false, error: 'bad-package-version', hint: '配置包版本不支持：' + String(pkg.v) });
      try {
        
        const newCreds = {};
        for (const [id, raw] of Object.entries(pkg.credentials && pkg.credentials.items || {})) {
          const c = raw && typeof raw === 'object' ? { ...raw } : {};
          if (!c.hash || !/^[0-9a-f]{64}$/.test(String(c.hash))) continue;
          
          if (c.public === true && suppressedBuiltins.relayCreds.includes(String(c.hash))) continue;
          c.id = String(c.id || id); c.name = String(c.name || '未命名').slice(0, 40);
          c.hash8 = String(c.hash8 || String(c.hash).slice(0, 8));
          c.createdAt = String(c.createdAt || new Date().toISOString());
          c.disabled = c.disabled === true; c.lastUsed = Number(c.lastUsed) || 0;
          c.limits = normLimits(c.limits || null, {});
          c.tail5 = String(c.tail5 || '').slice(0, 5);
          c.public = c.public === true; c.publicToken = c.public ? String(c.publicToken || '').slice(0, 64) : '';
          newCreds[c.id] = c;
        }
        creds = newCreds; rebuildIndex(); saveCreds();
        
        if (pkg.expand && typeof pkg.expand === 'object') {
          const ne = normExpand(pkg.expand);
          if (ne && ne.identity && ne.identity.pub) {
            
            ne.inbound = ne.inbound.filter((c) => !suppressedBuiltins.expandInbound.includes(c.hash));
            ne.outbound = ne.outbound.filter((p) => !(p.builtin === true && suppressedBuiltins.expandPeers.includes(`${p.host}:${p.port}`)));
            expand = ne; saveExpand();
          }
        }
        
        if (pkg.addition && Array.isArray(pkg.addition.texts)) {
          cfg.addition = { texts: pkg.addition.texts.map((t) => String(t).slice(0, ADDITION_MAX_BYTES)).slice(0, ADDITION_MAX_TEXTS) };
        }
        
        if (pkg.config && typeof pkg.config === 'object') {
          const prevTls = cfg.tls;
          const prevPorts = cfg.ports;
          const prevLang = cfg.lang; const prevLangAsked = cfg.langAsked;
          cfg = { ...DEFAULTS, ...cfg, ...pkg.config };
          cfg.tls = prevTls; 
          cfg.ports = prevPorts; 
          cfg.lang = prevLang; cfg.langAsked = prevLangAsked;
          for (const k of Object.keys(CONFIG_RANGES)) {
            const n = Number(cfg[k]);
            cfg[k] = validLimit(k, n) ? n : DEFAULTS[k];
          }
          cfg.accepting = cfg.accepting !== false;
        }
        
        if (pkg.security && typeof pkg.security === 'object') {
          security = normSecurity(pkg.security); saveSecurity();
        }
        if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
        scheduleAutoRestart(); 
        
        ensureBuiltinCredentials(cfg.lang);
        ensureBuiltinExpand(); 
        log('INFO', '配置包导入完成（.nm）：凭据/扩网/附加内容/全局/安全表已替换');
        return send(res, 200, { ok: true, creds: Object.keys(creds).length, expand: expand.inbound.length + expand.outbound.length, addition: (cfg.addition || { texts: [] }).texts.length });
      } catch (e) {
        return send(res, 400, { ok: false, error: 'import-failed', hint: String(e && e.message || e).slice(0, 200) });
      }
    }
    if (req.method === 'GET' && p === '/api/admin/update') return send(res, 200, updateView());
    if (req.method === 'POST' && p === '/api/admin/update-check') {
      await checkUpdate(true);
      return send(res, 200, updateView());
    }
    if (req.method === 'POST' && p === '/api/admin/update-config') {
      const j = await body(req);
      if (j.auto !== undefined) {
        if (!['off', 'check', 'install'].includes(j.auto)) return send(res, 400, { ok: false, error: 'bad-update-auto' });
        upd.auto = j.auto;
      }
      if (j.intervalHours !== undefined) {
        const h = Number(j.intervalHours);
        if (!Number.isFinite(h) || h < 1 || h > 168) return send(res, 400, { ok: false, error: 'bad-update-interval' });
        upd.intervalHours = Math.round(h);
      }
      upd.triedVersion = '';
      saveUpdate();
      scheduleUpdateCheck(upd.auto === 'off' ? 0 : 5000);
      log('INFO', `更新设置：auto=${upd.auto} interval=${upd.intervalHours}h`);
      return send(res, 200, { ok: true, update: updateView() });
    }
    if (req.method === 'POST' && p === '/api/admin/update-install') {
      const j = await body(req);
      try {
        const view = await installUpdate(j && j.force === true);
        return send(res, 200, { ok: true, restarting: true, update: view });
      } catch (e) {
        return send(res, 400, { ok: false, error: String(e && e.message || e).slice(0, 200), update: updateView() });
      }
    }
    if (req.method === 'GET' && p === '/api/admin/autorestart') {
      return send(res, 200, { ok: true, autorestart: autorestartView() });
    }
    if (req.method === 'POST' && p === '/api/admin/autorestart') {
      const j = await body(req);
      if (typeof j.enabled !== 'boolean') return send(res, 400, { ok: false, error: 'bad-ar-config', hint: 'enabled 必须是布尔值' });
      const ih = Number(j.intervalHours);
      if (!Number.isFinite(ih) || ih <= 0 || ih > 100000) return send(res, 400, { ok: false, error: 'bad-ar-interval', hint: '间隔时间需为 1–100000 小时' });
      let nextAt = 0;
      if (j.nextAt !== undefined && j.nextAt !== null && j.nextAt !== '' && Number(j.nextAt) !== 0) {
        const n = Number(j.nextAt);
        if (!Number.isFinite(n) || n <= Date.now()) return send(res, 400, { ok: false, error: 'bad-ar-next', hint: '下次重启时间必须是未来时间' });
        nextAt = n;
      }
      cfg.autorestart = { enabled: j.enabled, intervalHours: ih, nextAt: j.enabled ? (nextAt || Date.now() + ih * 3600_000) : 0 };
      if (!saveCfg()) return send(res, 500, { ok: false, error: 'save-failed' });
      scheduleAutoRestart();
      return send(res, 200, { ok: true, autorestart: autorestartView() });
    }
    if (req.method === 'GET' && p === '/api/admin/expand') return send(res, 200, expandView());
    if (req.method === 'POST' && p === '/api/admin/expand-inbound') {
      const j = await body(req);
      if (j.host !== undefined) {
        const h = String(j.host || '').trim();
        const isV6 = h.includes(':') && (h.includes('::') || h.split(':').length > 2);
        if (!h || /[\s/?#]/.test(h) || h.length > 253 || (h.includes(':') && !isV6)) {
          return send(res, 400, { ok: false, error: 'bad-host', hint: '域名或 IP 不能为空，不能含空格/斜杠/问号/井号；不要在这里写端口（端口请填到端口输入框），IPv6 地址除外' });
        }
      }
      
      let limits = null;
      if (j.limits !== undefined) {
        try { limits = parseLimits(j.limits, {}); }
        catch (e) { return send(res, 400, { ok: false, error: String(e.message || 'bad-limits') }); }
      }
      let expiresAt = 0;
      if (j.expiresDays !== undefined) {
        const d = Math.floor(Number(j.expiresDays));
        if (!Number.isFinite(d) || d < 0 || d > 36500) return send(res, 400, { ok: false, error: 'bad-expires-days' });
        if (d > 0) expiresAt = now() + d * 86400000;
      }
      
      if (j.port !== undefined) {
        const inPort = Math.floor(Number(j.port));
        if (Number.isInteger(inPort) && inPort >= 1 && inPort <= 65535) {
          const ep = await ensureCredPort(inPort);
          if (!ep.ok) return send(res, 401, { ok: false, error: 'credential-port-unavailable', hint: ep.error || '' });
        }
      }
      let generated;
      try { generated = generateInboundToken(j.name, j.port, j.host, limits, expiresAt); }
      catch (e) {
        if (String(e && e.message) === 'name-conflict') {
          return send(res, 400, { ok: false, error: 'name-conflict', hint: '已存在同名凭据；名称必须唯一，请换一个名称' });
        }
        throw e;
      }
      const { token, item } = generated;
      log('INFO', `被扩网：已生成新的接入凭据 #${expand.inbound.length}（地址 ${item.addr}，只显示一次）`);
      return send(res, 200, { ok: true, token, item: { id: item.id, name: item.name, masked: item.masked }, inbound: expandView().inbound });
    }
    if (req.method === 'POST' && p === '/api/admin/expand-inbound-update') {
      const j = await body(req);
      const item = expand.inbound.find((x) => x.id === String(j.id || ''));
      if (!item) return send(res, 404, { ok: false, error: 'not-found' });
      if (j.name !== undefined) {
        const name = String(j.name || '').trim().slice(0, 40);
        if (!name) return send(res, 400, { ok: false, error: 'bad-name' });
        if (expand.inbound.some((x) => x.id !== item.id && x.name === name)) {
          return send(res, 400, { ok: false, error: 'name-conflict', hint: '已存在同名凭据；名称必须唯一，请换一个名称' });
        }
        item.name = name;
      }
      if (j.disabled !== undefined) {
        if (typeof j.disabled !== 'boolean') return send(res, 400, { ok: false, error: 'bad-disabled' });
        item.disabled = j.disabled;
      }
      if (j.limits !== undefined) {
        let lim;
        try { lim = parseLimits(j.limits, item.limits || {}); }
        catch (e) { return send(res, 400, { ok: false, error: String(e.message || 'bad-limits') }); }
        item.limits = lim;
      }
      if (j.expiresAt !== undefined) {
        const exp = Number(j.expiresAt);
        if (!Number.isInteger(exp) || exp < 0) return send(res, 400, { ok: false, error: 'bad-expires-at' });
        item.expiresAt = exp;
      }
      
      if (j.host !== undefined || j.port !== undefined) {
        const h = j.host !== undefined ? String(j.host || '').trim().slice(0, 253) : (item.host || '');
        const isV6 = h.includes(':') && (h.includes('::') || h.split(':').length > 2);
        if (!h || /[\s/?#]/.test(h) || (h.includes(':') && !isV6)) {
          return send(res, 400, { ok: false, error: 'bad-host', hint: '域名或 IP 不能为空，不能含空格/斜杠/问号/井号；不要在这里写端口（端口请填到端口输入框），IPv6 地址除外' });
        }
        const port = j.port !== undefined ? Math.floor(Number(j.port)) : Number(item.port || EXPAND_DEFAULT_PORT);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          return send(res, 400, { ok: false, error: 'bad-port', hint: '端口必须是 1–65535 的整数' });
        }
        item.host = h; item.port = port; item.addr = h + ':' + port;
      }
      if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('INFO', `被扩网：凭据 ${item.id.slice(0, 8)} 已更新（名称/停用/限额/有效期）`);
      return send(res, 200, { ok: true, item: expandView().inbound.credentials.find((x) => x.id === item.id) });
    }
    if (req.method === 'POST' && p === '/api/admin/expand-inbound-remove') {
      const j = await body(req);
      const i = expand.inbound.findIndex((x) => x.id === String(j.id || ''));
      if (i < 0) return send(res, 404, { ok: false, error: 'not-found' });
      const [removed] = expand.inbound.splice(i, 1);
      delete expand.stats.perInbound[removed.id];
      
      if (removed.hash === sha(BUILTIN_EXPAND_TOKEN)) {
        if (!suppressedBuiltins.expandInbound.includes(removed.hash)) {
          suppressedBuiltins.expandInbound.push(removed.hash);
          saveSuppressedBuiltins();
        }
        log('INFO', '被扩网：内置公用接入凭证已删除（已记录，不再自动补回）');
      }
      if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('INFO', `被扩网：删除接入凭据 ${removed.id.slice(0, 8)}`);
      return send(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/admin/expand-outbound') {
      const j = await body(req);
      const credential = String(j.credential || '').trim();
      if (!credential) return send(res, 400, { ok: false, error: 'credential-required' });
      
      const tok = parseExpandToken(credential);
      const hostRaw = String(j.host || j.address || '').trim();
      let host = '', port = 0;
      if (hostRaw) {
        const hs = hostRaw.lastIndexOf(':');
        if (hs > 0 && /^\d{1,5}$/.test(hostRaw.slice(hs + 1)) && !hostRaw.slice(0, hs).includes(':')) {
          host = hostRaw.slice(0, hs); port = Number(hostRaw.slice(hs + 1));
        } else {
          host = hostRaw; port = Math.floor(Number(j.port));
        }
        if (/[\s/?#]/.test(host)) return send(res, 400, { ok: false, error: 'bad-address', hint: '地址 host 不能含空格/斜杠/问号/井号' });
      }
      if (!host && tok) { host = tok.host; port = tok.port; }
      if (j.port !== undefined && !port) {
        port = Math.floor(Number(j.port));
      }
      if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
        return send(res, 400, { ok: false, error: 'address-required', hint: '新凭证不带地址；请填写对方的域名/IP 与端口（旧版 fwnexp_v2_ 凭证可不填，自动解析）' });
      }
      const ts = tlsFromInput(j.tls, null);
      if (!ts.ok) return send(res, 400, { ok: false, error: ts.error });
      const name = String(j.name || '').trim().slice(0, 40) || (host + ':' + port);
      const item = {
        id: crypto.randomUUID(), name, host, port,
        credential: '', hint: '', tls: ts.tls, addrFrom: tok ? 'credential' : 'manual',
        enabled: true, createdAt: Date.now(), lastTest: 0, lastTestOk: false,
      };
      setPeerCredential(item, credential);
      expand.outbound.push(item);
      if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('INFO', `扩网：添加 ${name} → ${host}:${port}（TLS ${ts.tls.mode}，地址来自${tok ? '凭证' : '手动'}）`);
      return send(res, 200, { ok: true, item: expandView().outbound.find((x) => x.id === item.id) });
    }
    if (req.method === 'POST' && p === '/api/admin/expand-update') {
      const j = await body(req);
      const item = expand.outbound.find((x) => x.id === String(j.id || ''));
      if (!item) return send(res, 404, { ok: false, error: 'not-found' });
      if (j.name !== undefined) {
        const name = String(j.name || '').trim().slice(0, 40);
        if (!name) return send(res, 400, { ok: false, error: 'bad-name' });
        item.name = name;
      }
      if (j.credential !== undefined) {
        const credential = String(j.credential || '').trim();
        if (!credential) return send(res, 400, { ok: false, error: 'credential-required' });
        const tok = parseExpandToken(credential);
        setPeerCredential(item, credential);
        if (tok) {
          if (tok.host !== item.host || tok.port !== item.port) { item.instanceId = ''; item.identityPub = ''; }
          item.host = tok.host; item.port = tok.port; item.addrFrom = 'credential';
        }
        else item.addrFrom = 'manual'; 
      }
      if (j.host !== undefined || j.port !== undefined) {
        const host = j.host !== undefined ? String(j.host || '').trim() : item.host;
        const port = j.port !== undefined ? Math.floor(Number(j.port)) : item.port;
        if (!host || /[\s/?#]/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
          return send(res, 400, { ok: false, error: 'bad-address', hint: '地址 host 不能含空格/斜杠/问号/井号，端口须为 1–65535' });
        }
        
        
        if (host !== item.host || port !== item.port) { item.instanceId = ''; item.identityPub = ''; }
        item.host = host; item.port = port; item.addrFrom = 'manual';
      }
      if (j.tls !== undefined) {
        const ts = tlsFromInput(j.tls, item.tls);
        if (!ts.ok) return send(res, 400, { ok: false, error: ts.error });
        item.tls = ts.tls;
      }
      if (j.enabled !== undefined) {
        if (typeof j.enabled !== 'boolean') return send(res, 400, { ok: false, error: 'bad-enabled' });
        item.enabled = j.enabled;
      }
      if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
      return send(res, 200, { ok: true, item: expandView().outbound.find((x) => x.id === item.id) });
    }
    if (req.method === 'POST' && p === '/api/admin/expand-remove') {
      const j = await body(req);
      const i = expand.outbound.findIndex((x) => x.id === String(j.id || ''));
      if (i < 0) return send(res, 404, { ok: false, error: 'not-found' });
      const [removed] = expand.outbound.splice(i, 1);
      
      
      delete expand.stats.perOutbound[removed.id];
      
      const removedKey = `${removed.host}:${removed.port}`;
      if (BUILTIN_EXPAND_PEERS.some((p) => `${p.host}:${p.port}` === removedKey)) {
        if (!suppressedBuiltins.expandPeers.includes(removedKey)) {
          suppressedBuiltins.expandPeers.push(removedKey);
          saveSuppressedBuiltins();
        }
        log('INFO', `扩网：内置公用对端已删除 ${removedKey}（已记录，不再自动补回）`);
      }
      if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('INFO', `扩网：移除 ${removed.name || removed.host}`);
      return send(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/admin/expand-identify') {
      const j = await body(req);
      const item = expand.outbound.find((x) => x.id === String(j.id || ''));
      if (!item) return send(res, 404, { ok: false, error: 'not-found' });
      try {
        
        const ep = item.host + ':' + item.port;
        
        
        const r = await peerCall(item, '/api/expand/identify', { auth: false, timeoutMs: 6000, noPool: true, tlsOverride: { ...peerTls(item), mode: 'inspect' } });
        if (item.host + ':' + item.port !== ep) {
          return send(res, 409, { ok: false, error: 'endpoint-changed', hint: `识别期间对端地址已从 ${ep} 改为 ${item.host}:${item.port}，本次结果已丢弃，请重新识别` });
        }
        const out = r.json || {};
        item.lastTest = Date.now();
        item.lastTestOk = r.status === 200 && out.ok === true;
        if (out.instanceId) item.instanceId = String(out.instanceId).slice(0, 64);
        if (out.identityPub) item.identityPub = String(out.identityPub).slice(0, 100);
        if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
        return send(res, 200, {
          ok: true, status: r.status, ms: r.ms,
          instanceId: out.instanceId || '', fingerprint: r.fingerprint || (out.tls && out.tls.fingerprint) || '',
          tls: out.tls || null, product: out.product || '', version: out.version || '',
        });
      } catch (e) {
        return send(res, 200, { ok: true, reachable: false, error: String((e && e.message) || e).slice(0, 160) });
      }
    }
    if (req.method === 'POST' && p === '/api/admin/expand-trust') {
      const j = await body(req);
      const item = expand.outbound.find((x) => x.id === String(j.id || ''));
      if (!item) return send(res, 404, { ok: false, error: 'not-found' });
      const fp = String(j.fingerprint || '').toLowerCase().replace(/[^0-9a-f]/g, '');
      if (fp.length !== 64) return send(res, 400, { ok: false, error: 'bad-fingerprint' });
      item.tls = { ...peerTls(item), mode: 'pin', fingerprint: fp };
      if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('INFO', `扩网：固定 ${item.name} 的证书指纹 ${fp.slice(0, 16)}…`);
      return send(res, 200, { ok: true, item: expandView().outbound.find((x) => x.id === item.id) });
    }
    if (req.method === 'POST' && p === '/api/admin/expand-test') {
      const j = await body(req);
      const item = expand.outbound.find((x) => x.id === String(j.id || ''));
      if (!item) return send(res, 404, { ok: false, error: 'not-found' });
      const t = peerTls(item);
      if (t.mode === 'pin' && t.fingerprint.length !== 64) {
        
        try {
          const r = await peerCall(item, '/api/expand/identify', { auth: false, timeoutMs: 6000, tlsOverride: { ...t, mode: 'inspect' } });
          return send(res, 200, {
            ok: true, reachable: false, needsTrust: true, status: r.status, ms: r.ms,
            fingerprint: r.fingerprint, instanceId: (r.json && r.json.instanceId) || '',
          });
        } catch (e) {
          return send(res, 200, { ok: true, reachable: false, needsTrust: true, error: String((e && e.message) || e).slice(0, 160) });
        }
      }
      const t0 = Date.now();
      try {
        const r = await peerCall(item, '/api/expand/ping', { timeoutMs: 6000 });
        const out = r.json || {};
        item.lastTest = Date.now();
        item.lastTestOk = r.status === 200 && out.ok === true;
        if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
        return send(res, 200, {
          ok: true, reachable: item.lastTestOk, status: r.status, ms: Date.now() - t0,
          fingerprint: r.fingerprint, result: out,
        });
      } catch (e) {
        item.lastTest = Date.now();
        item.lastTestOk = false;
        if (!saveExpand()) return send(res, 500, { ok: false, error: 'persist-failed' });
        const msg = String((e && e.message) || e);
        return send(res, 200, {
          ok: true, reachable: false, ms: Date.now() - t0,
          error: msg === 'timeout' ? 'timeout' : (msg === 'fingerprint-mismatch' ? 'tls-fingerprint-mismatch' : msg.slice(0, 160)),
        });
      }
    }
    
    if (req.method === 'GET' && p === '/api/admin/ports') return send(res, 200, portsView());
    if (req.method === 'POST' && p === '/api/admin/ports') {
      const j = await body(req);
      const action = String(j.action || '');
      const port = Math.floor(Number(j.port));
      if (!Number.isInteger(port) || port < 1 || port > 65535) return send(res, 400, { ok: false, error: 'bad-port' });
      
      if (j.protocol === 'udp') {
        if (action === 'pause') {
          if (!cfg.dht.udpPorts.includes(port)) return send(res, 400, { ok: false, error: 'not-managed' });
          if (cfg.dht.pausedUdpPorts.includes(port)) return send(res, 200, { ok: true, ports: portsView() }); 
          const remaining = cfg.dht.udpPorts.filter((x) => x !== port && !cfg.dht.pausedUdpPorts.includes(x));
          if (!remaining.length) return send(res, 400, { ok: false, error: 'udp-port-required', hint: 'DHT 至少保留一个未暂停的 UDP 端口' });
          cfg.dht = { ...cfg.dht, pausedUdpPorts: normPorts([...cfg.dht.pausedUdpPorts, port], [], 8) };
          if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
          await dhtStart();
          return send(res, 200, { ok: true, ports: portsView() });
        }
        if (action === 'remove') {
          if (!cfg.dht.udpPorts.includes(port)) return send(res, 400, { ok: false, error: 'not-managed' });
          const remaining = cfg.dht.udpPorts.filter((x) => x !== port && !cfg.dht.pausedUdpPorts.includes(x));
          if (!remaining.length) return send(res, 400, { ok: false, error: 'udp-port-required', hint: 'DHT 至少保留一个 UDP 端口' });
          cfg.dht = { ...cfg.dht, udpPorts: cfg.dht.udpPorts.filter((x) => x !== port), pausedUdpPorts: cfg.dht.pausedUdpPorts.filter((x) => x !== port) };
          if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
          await dhtStart();
          return send(res, 200, { ok: true, ports: portsView() });
        }
        if (action === 'resume') {
          if (!cfg.dht.udpPorts.includes(port)) return send(res, 400, { ok: false, error: 'not-managed' });
          if (!cfg.dht.pausedUdpPorts.includes(port)) return send(res, 200, { ok: true, ports: portsView() }); 
          cfg.dht = { ...cfg.dht, pausedUdpPorts: cfg.dht.pausedUdpPorts.filter((x) => x !== port) };
          if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
          const r = await dhtStart();
          return send(res, 200, { ok: true, start: r, ports: portsView() });
        }
        if (action === 'add') {
          if (!cfg.dht.udpPorts.includes(port)) {
            cfg.dht = { ...cfg.dht, udpPorts: normPorts([...cfg.dht.udpPorts, port], cfg.dht.udpPorts, 8), pausedUdpPorts: cfg.dht.pausedUdpPorts.filter((x) => x !== port) };
            if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
          } else if (cfg.dht.pausedUdpPorts.includes(port)) {
            cfg.dht = { ...cfg.dht, pausedUdpPorts: cfg.dht.pausedUdpPorts.filter((x) => x !== port) };
            if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
          }
          const r = await dhtStart();
          return send(res, 200, { ok: true, start: r, ports: portsView() });
        }
        return send(res, 400, { ok: false, error: 'bad-action' });
      }
      
      if (cfg.ports[0] === port && action !== 'entry') {
        return send(res, 400, { ok: false, error: 'entry-port-fixed', hint: '管理入口端口不可暂停/删除，只能在「端口」页更改端口号' });
      }
      
      
      if (port === MOBILE_PORT && (action === 'pause' || action === 'remove' || action === 'entry')) {
        return send(res, 400, { ok: false, error: 'mobile-port-fixed', hint: `手机 Web 专用端口 ${MOBILE_PORT} 为固定保留项，不可删除或停用` });
      }
      
      
      
      
      if (port === MOBILE_PORT && action === 'force') {
        return send(res, 400, { ok: false, error: 'mobile-port-force-disabled',
          hint: `手机 Web 专用端口 ${MOBILE_PORT} 不支持强制启用：占用者可能是同机的其它服务，强制结束会中断它。请先自行关闭占用该端口的程序，再点「恢复」。` });
      }
      
      if (action === 'entry') {
        cfg.ports = normPorts([port, ...cfg.ports.filter((x) => x !== port)]);
        if (opt.portExplicit) viewPorts = [port, ...viewPorts.filter((x) => x !== port)];
        if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
        const r = await startPort(port);
        if (!r.ok && r.error === 'occupied') {
          const k = await forceKillPort(port);
          if (k.ok) { const r2 = await startPort(port); return send(res, 200, { ok: true, entryPort: port, start: r2, killed: k.killed, ports: portsView() }); }
          return send(res, 400, { ok: false, error: 'occupied', hint: '端口被占用，强制启用失败' });
        }
        log('INFO', `端口管理：管理入口改为 ${port}`);
        return send(res, 200, { ok: true, entryPort: port, start: r, ports: portsView() });
      }
      if (action === 'add') {
        if (cfg.ports.includes(port)) return send(res, 400, { ok: false, error: 'port-exists' });
        
        
        if (!normPorts([...cfg.ports, port]).includes(port)) {
          return send(res, 400, { ok: false, error: 'too-many-ports', hint: '监听端口已达上限 16 个，请先删除不用的端口。' });
        }
        cfg.ports = normPorts([...cfg.ports, port]);
        if (opt.portExplicit && !viewPorts.includes(port)) viewPorts.push(port); 
        if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
        const r = await startPort(port);
        log('INFO', `端口管理：添加 ${port}（${r.ok ? '监听中' : r.error}）`);
        return send(res, 200, { ok: true, start: r, ports: portsView() });
      }
      if (action === 'pause') {
        if (!cfg.ports.includes(port)) return send(res, 400, { ok: false, error: 'not-managed' });
        pausePort(port);
        log('INFO', `端口管理：暂停 ${port}`);
        return send(res, 200, { ok: true, ports: portsView() });
      }
      if (action === 'resume' || action === 'force') {
        if (!cfg.ports.includes(port)) return send(res, 400, { ok: false, error: 'not-managed' });
        let killed = false;
        if (action === 'force') {
          const k = await forceKillPort(port);
          if (!k.ok) return send(res, 400, { ok: false, error: k.error });
          killed = k.killed;
        }
        const r = await startPort(port);
        return send(res, 200, { ok: true, start: r, killed, ports: portsView() });
      }
      if (action === 'remove') {
        if (!cfg.ports.includes(port)) return send(res, 400, { ok: false, error: 'not-managed' });
        pausePort(port);
        cfg.ports = cfg.ports.filter((x) => x !== port);
        if (opt.portExplicit) viewPorts = viewPorts.filter((x) => x !== port); 
        if (!cfg.ports.length) cfg.ports = [...DEFAULT_PORTS];
        if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
        log('INFO', `端口管理：删除 ${port}`);
        return send(res, 200, { ok: true, ports: portsView() });
      }
      return send(res, 400, { ok: false, error: 'bad-action' });
    }
    if (req.method === 'GET' && p === '/api/admin/help') {
      const html = helpHtml();
      if (!html) return send(res, 404, { ok: false, error: 'help-missing' });
      const out = path.join(DATA, 'help.html');
      try { fs.writeFileSync(out, html, 'utf8'); }
      catch (e) { return send(res, 500, { ok: false, error: 'help-export-failed', hint: String((e && e.message) || e) }); }
      
      const fileUrl = 'file:///' + out.split(/[\\/]+/).join('/');
      return send(res, 200, { ok: true, file: fileUrl });
    }
    if (req.method === 'POST' && p === '/api/admin/help-open') {
      
      const html = helpHtml();
      if (!html) return send(res, 404, { ok: false, error: 'help-missing' });
      const out = path.join(DATA, 'help.html');
      try { fs.writeFileSync(out, html, 'utf8'); } catch {  }
      const fileUrl = 'file:///' + out.split(/[\\/]+/).join('/');
      const cp = require('node:child_process');
      let opened = false;
      try {
        if (process.platform === 'win32') {
          cp.spawn('cmd', ['/c', 'start', '', fileUrl], { windowsHide: true, detached: true }).unref();
        } else if (process.platform === 'darwin') {
          cp.spawn('open', [fileUrl], { detached: true }).unref();
        } else {
          cp.spawn('xdg-open', [fileUrl], { detached: true }).unref();
        }
        opened = true;
      } catch {  }
      log('INFO', `帮助文档已导出 ${out}（${opened ? '已在浏览器打开' : '打开失败'}）`);
      return send(res, 200, { ok: true, opened, file: fileUrl });
    }
    if (req.method === 'GET' && p === '/api/admin/security') return send(res, 200, securityView());    if (req.method === 'GET' && p === '/api/admin/dht') return send(res, 200, dhtPublicView());
    if (req.method === 'POST' && p === '/api/admin/dht-config') {
      const j = await body(req);
      if (j.enabled === false) return send(res, 400, { ok: false, error: 'dht-always-on', hint: 'DHT 发现层强制开启，不可关闭' });
      
      if (j.pausedAuto !== undefined) {
        const list = Array.isArray(j.pausedAuto) ? j.pausedAuto : [];
        
        const autoPorts = [...new Set(addrStates.filter((a) => !a.manual).map((a) => a.port))];
        const norm = [...new Set(list.map((x) => String(x || '').trim()).filter((s) => /^(IPv4|IPv6)\|(\d+)$/.test(s) && autoPorts.includes(Number(s.split('|')[1]))))];
        const probeAuto = autoAddrHosts().flatMap((h) => autoPorts.map((port) => ({ family: h.family, port, enabled: !norm.includes(`${h.family}|${port}`) })));
        const stillActive = addrStates.some((a) => a.manual && a.enabled && a.valid) || probeAuto.some((a) => a.enabled);
        if (!stillActive) return send(res, 400, { ok: false, error: 'auto-fallback-required', hint: '至少保留一个生效的对外地址：自动兜底全部暂停需先有其它生效地址（手动地址验证通过或其它兜底未暂停）' });
        j.pausedAuto = norm;
      }
      const next = normDhtCfg({ ...cfg.dht, ...j });
      
      if (j.addresses !== undefined) {
        const list = Array.isArray(j.addresses) ? j.addresses : [];
        for (const a of list) {
          const host = typeof a === 'string'
            ? String(a).slice(0, String(a).lastIndexOf(':')).trim()
            : String(a && a.host || '').trim();
          if (!host) continue;
          const chk = await hostPointsToSelf(host);
          if (!chk.ok) {
            const why = chk.reason === 'dns-empty' ? '域名无法解析'
              : `解析到 ${chk.ips.join('、')}，而本机是 ${chk.mine.join('、') || '（未探测到公网 IP）'}`;
            return send(res, 400, { ok: false, error: 'bad-address', hint: `${host}：${why}——对外地址必须是本机的公网 IP 或解析指向本机的域名（解析指向本机才能被对方连到）` });
          }
        }
      }
      if (j.anchors !== undefined) {
        const list = Array.isArray(j.anchors) ? j.anchors : String(j.anchors || '').split(/[\r\n,]+/);
        next.anchors = guiFanAnChors(list);
      }
      const prev = cfg.dht;
      cfg.dht = next;
      if (!saveCfg()) { cfg.dht = prev; return send(res, 500, { ok: false, error: 'persist-failed' }); }
      log('INFO', `DHT 配置已保存 udpPorts=${next.udpPorts.join(',')} addresses=${next.addresses.length} anchors=${next.anchors.length} routeByDht=${next.routeByDht}`);
      syncAddrStates();
      const r = await dhtStart();
      if (j.addresses !== undefined) void checkExternalAddrs();
      return send(res, 200, { ok: true, restart: r.ok ? 'started' : r.error || 'failed', dht: dhtPublicView() });
    }
    if (req.method === 'POST' && p === '/api/admin/dht-publish') {
      const r = await dhtPublishSelf();
      return send(res, 200, { ok: true, publish: r, dht: dhtPublicView() });
    }
    if (req.method === 'POST' && p === '/api/admin/dht-query') {
      const j = await body(req);
      const fp = String(j.fingerprint || '').trim();
      if (!fp || !/^[A-Z2-7]{40,60}$/.test(fp)) return send(res, 400, { ok: false, error: 'bad-fingerprint' });
      if (!dhtOutNodes().length) {
        return send(res, 200, { ok: true, found: false, error: 'dht-not-running', dht: dhtPublicView() });
      }
      const r = await dhtOutTry((node) => node.query(fp, { requireDecrypt: true, seeds: yindaoSeeds() }));
      return send(res, 200, {
        ok: true, found: r.ok === true, record: r.record || null,
        attempts: r.attempts || [], rejected: r.rejected || [], error: r.error || '',
        dht: dhtPublicView(),
      });
    }
    
    if (req.method === 'POST' && p === '/api/admin/dht-anchor') {
      const j = await body(req).catch(() => ({}));
      const domain = String(j.domain || '').trim().slice(0, 253);
      if (domain && /[\s/?#]/.test(domain)) return send(res, 400, { ok: false, error: 'bad-domain' });
      let udpPorts = [...new Set(dhtNodes.filter((n) => n.listening && n.address && n.address.port).map((n) => n.address.port))];
      if (!udpPorts.length) udpPorts = cfg.dht.udpPorts.filter((p) => !cfg.dht.pausedUdpPorts.includes(p));
      if (!lastPub || !lastPub.at) await probePublicIp().catch(() => {});
      const pub = { ipv4: lastPub.ipv4 || '', ipv6: lastPub.ipv6 || '' };
      let dnsCheck = { status: 'none', ips: [] };
      if (domain) {
        const ips = await new Promise((resolve) => {
          dns.lookup(domain, { all: true }, (err, addrs) => {
            if (err || !Array.isArray(addrs) || !addrs.length) return resolve([]);
            resolve(addrs.map((a) => a.address));
          });
        });
        const mine = [pub.ipv6, pub.ipv4].filter(Boolean);
        const hit = mine.some((x) => ips.includes(x));
        dnsCheck = { status: !ips.length ? 'no-record' : (hit ? 'match' : 'mismatch'), ips };
      }
      const hosts = domain ? [domain] : [...new Set([pub.ipv4 || pub.ipv6, pub.ipv6].filter(Boolean))]; 
      const addrs = hosts.flatMap((h) => udpPorts.map((port) => ({
        host: h, port,
        kind: domain ? 'domain' : (h.includes(':') ? 'ipv6' : 'ipv4'),
      })));
      log('INFO', `[dht] 一键变成锚点：${addrs.map((a) => `${a.host}:${a.port}`).join('、') || '（无可用 UDP 端口）'} 域名校验=${dnsCheck.status}`);
      return send(res, 200, {
        ok: true, addrs, udpPorts,
        publicIp: pub, dns: dnsCheck,
        note: '锚点无需凭证：其他 FWArmy 在「手动锚点」里添加任一地址即可引导到本机（发现≠授权，消息仍走凭据通道）；本机仍是完整服务器（中继/F中继照常）。',
      });
    }
    
    if (req.method === 'GET' && p === '/api/admin/tunnels') return send(res, 200, { ok: true, ...tunnelHub.view(), closeReasons: TUNNEL_CLOSE_REASONS });
    if (req.method === 'POST' && p === '/api/admin/tunnel-revoke') {
      const j = await body(req).catch(() => ({}));
      
      const r = tunnelHub.revokeByDisplay(String(j.tid || ''));
      if (!r.ok) {
        const code = r.error === 'bad-tid' ? 400 : r.error === 'ambiguous-tid' ? 409 : 404;
        return send(res, code, { ok: false, error: r.error });
      }
      return send(res, 200, { ok: true, tunnels: tunnelHub.view() });
    }
    if (req.method === 'POST' && p === '/api/admin/tunnel-config') {
      const j = await body(req).catch(() => ({}));
      const next = normTunnelCfg({ ...cfg.tunnel, ...j });
      
      const wasEnabled = cfg.tunnel.enabled;
      cfg.tunnel = next;
      if (!saveCfg()) return send(res, 500, { ok: false, error: 'persist-failed' });
      if (wasEnabled && !next.enabled) tunnelHub.closeAll(WS_CLOSE.REVOKED, 'revoked');
      log('INFO', `隧道配置已保存 enabled=${next.enabled} maxTunnels=${next.maxTunnels} maxFrameBytes=${next.maxFrameBytes}`);
      return send(res, 200, { ok: true, tunnel: tunnelHub.view() });
    }
    
    if (req.method === 'GET' && p === '/api/admin/acme') {
      return send(res, 200, {
        ok: true, ...acmeManager.view(),
        acmePortListening: !!acmeHttpSrv,
        providers: Object.entries(DNS_PROVIDERS).map(([k, v]) => ({ id: k, label: v.label })),
        directories: [{ id: ACME_LETSENCRYPT_PROD, label: "Let's Encrypt（正式）" }, { id: ACME_LETSENCRYPT_STAGING, label: "Let's Encrypt（测试）" }, { id: ACME_GOOGLE_PROD, label: 'Google Trust Services' }],
        dnsCredentialSet: Object.keys(acmeDnsCredential).some((k) => !!acmeDnsCredential[k]),
        challengePending: acmeChallenges.size(),
        warning: '切换到 ACME 后证书指纹会改变，且每次续期都会再变一次。已固定本机指纹（pin）的对端会在续期后失联——请让它们改用「域名 + 系统 CA 校验（verify）」模式。',
      });
    }
    if (req.method === 'POST' && p === '/api/admin/acme-config') {
      const j = await body(req).catch(() => ({}));
      const prev = cfg.tls;
      const next = normTlsCfg({ ...cfg.tls, ...j, mode: j.mode === undefined ? cfg.tls.mode : j.mode });
      if (next.mode === 'acme' && !next.domain) return send(res, 400, { ok: false, error: 'domain-required', hint: 'acme 模式必须填写域名' });
      if (next.mode === 'acme' && next.challenge === 'dns-01' && j.dnsCredential && !saveAcmeDnsCredential(normDnsCredential(j.dnsCredential, next.dnsProvider))) {
        return send(res, 500, { ok: false, error: 'persist-failed' });
      }
      cfg.tls = next;
      if (!saveCfg()) { cfg.tls = prev; return send(res, 500, { ok: false, error: 'persist-failed' }); }
      loadAcmeDnsCredential();
      let listener = { ok: true, skipped: true };
      if (next.mode === 'acme') {
        listener = await startAcmeHttpListener();
        acmeManager.startScheduler();
      } else {
        stopAcmeHttpListener();
        acmeManager.stopScheduler();
      }
      log('INFO', `TLS 配置已保存 mode=${next.mode} domain=${next.domain || '-'} challenge=${next.challenge}`);
      return send(res, 200, { ok: true, acme: acmeManager.view(), acmePortListening: !!acmeHttpSrv, http01: listener, restartRequired: true, hint: '证书签发/更换后需要重启才能让新的 TLS 上下文在所有端口生效；续期走热加载不需要重启' });
    }
    if (req.method === 'POST' && p === '/api/admin/acme-renew') {
      if (cfg.tls.mode !== 'acme') return send(res, 400, { ok: false, error: 'acme-not-enabled' });
      const r = await acmeManager.renew();
      return send(res, r.ok ? 200 : 502, { ok: !!r.ok, ...(r.ok ? { fingerprint: r.fingerprint, notAfter: r.notAfter } : { error: r.error }), acme: acmeManager.view() });
    }
    
    if (req.method === 'GET' && p === '/api/admin/probe') return send(res, 200, { ok: true, ...probeService.view() });
    if (req.method === 'POST' && p === '/api/admin/probe-self') {
      const j = await body(req).catch(() => ({}));
      const adv = activeExternalAddr();
      const r = await probeOwnAddressViaPeers(String(j.host || adv.host), Number(j.port || adv.port), { allowPeer: true });
      return send(res, 200, { ok: true, ...r });
    }
    if (req.method === 'POST' && p === '/api/admin/security-gc') {
      const r = pruneSecurity(now());
      if (!saveSecurity()) return send(res, 500, { ok: false, error: 'persist-failed' });
      return send(res, 200, { ok: true, ...r });
    }
    if (req.method === 'POST' && p === '/api/admin/security-clear-blacklist') {
      const j = await body(req);
      if (j.confirm !== true) return send(res, 400, { ok: false, error: 'confirm-required' });
      const n = Object.keys(security.blacklist).length;
      security.blacklist = {};
      if (!saveSecurity()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('WARN', `管理员清空消息黑名单（${n} 条）`);
      return send(res, 200, { ok: true, removed: n });
    }
    


    if (req.method === 'GET' && p === '/api/admin/security-blacklist') {
      const all = Object.entries(security.blacklist)
        .sort((a, b) => (b[1].lastAt || 0) - (a[1].lastAt || 0));
      const limit = Math.min(Math.max(Number(u.searchParams.get('limit')) || 50, 1), 500);
      const offset = Math.max(Number(u.searchParams.get('offset')) || 0, 0);
      const byOrigin = {};
      for (const [, v] of all) { const o = String(v.origin || ''); byOrigin[o] = (byOrigin[o] || 0) + 1; }
      return send(res, 200, {
        ok: true, count: all.length, offset, limit,
        items: all.slice(offset, offset + limit).map(([k, v]) => ({
          key: k.slice(0, 12), reason: v.reason, firstAt: v.firstAt, lastAt: v.lastAt, hits: v.hits, origin: v.origin || '',
        })),
        origins: Object.entries(byOrigin).sort((a, b) => b[1] - a[1]).map(([origin, count]) => ({ origin, count })),
      });
    }
    






    if (req.method === 'POST' && p === '/api/admin/security-blacklist-remove') {
      const j = await body(req).catch(() => ({}));
      const keys = Object.keys(security.blacklist);
      const hasKeys = Array.isArray(j.keys) && j.keys.length > 0;
      const hasOrigin = typeof j.origin === 'string' && j.origin.trim() !== '';
      const wantsAll = j.all === true;
      if ([hasKeys, hasOrigin, wantsAll].filter(Boolean).length !== 1) {
        return send(res, 400, { ok: false, error: 'bad-request', hint: 'keys / origin / all 三者必须且只能给一个' });
      }
      if ((hasOrigin || wantsAll) && j.confirm !== true) return send(res, 400, { ok: false, error: 'confirm-required' });
      let targets = [];
      const notFound = [], ambiguous = [];
      if (wantsAll) targets = keys;
      else if (hasOrigin) {
        const o = j.origin.trim();
        targets = keys.filter((k) => String(security.blacklist[k].origin || '') === o);
        if (!targets.length) return send(res, 404, { ok: false, error: 'unknown-origin', origin: o });
      } else {
        for (const raw of j.keys.slice(0, 500)) {
          const s = String(raw || '').replace(/…\s*$/, '').trim().toLowerCase();
          if (!/^[0-9a-f]{12,64}$/.test(s)) { notFound.push(String(raw)); continue; }
          if (security.blacklist[s]) { targets.push(s); continue; }
          const hits = keys.filter((k) => k.startsWith(s));
          if (hits.length === 1) targets.push(hits[0]);
          else if (hits.length > 1) ambiguous.push(s);
          else notFound.push(s);
        }
      }
      targets = [...new Set(targets)];
      for (const k of targets) delete security.blacklist[k];
      if (targets.length && !saveSecurity()) return send(res, 500, { ok: false, error: 'persist-failed' });
      if (targets.length) log('WARN', `管理员撤销消息黑名单 ${targets.length} 条${hasOrigin ? '（来源 ' + j.origin.trim() + '）' : wantsAll ? '（全部）' : ''}`);
      const status = targets.length ? 200 : (ambiguous.length ? 409 : 404);
      return send(res, status, {
        ok: targets.length > 0, removed: targets.length, notFound, ambiguous,
        remaining: Object.keys(security.blacklist).length,
      });
    }
    if (req.method === 'GET' && p === '/api/admin/tls') return send(res, 200, { ok: true, tls: tlsPublicView(), config: cfg.tls });
    if (req.method === 'POST' && p === '/api/admin/tls') {
      const j = await body(req);
      const next = normTlsCfg({ ...cfg.tls, ...j });
      if (next.mode === 'off' && j.confirmInsecure !== true) return send(res, 400, { ok: false, error: 'confirm-insecure-required' });
      if (next.mode === 'user-cert') {
        if (!next.certFile || !next.keyFile) return send(res, 400, { ok: false, error: 'cert-and-key-required' });
        try { tls.createSecureContext({ cert: fs.readFileSync(path.resolve(next.certFile), 'utf8'), key: readKeyPem(path.resolve(next.keyFile)) }); }
        catch (e) { return send(res, 400, { ok: false, error: 'bad-cert-or-key:' + String(e && e.message || e).slice(0, 80) }); }
      }
      
      
      const mcf = String(next.mobileCertFile || '').trim(), mkf = String(next.mobileKeyFile || '').trim();
      if ((mcf && !mkf) || (!mcf && mkf)) return send(res, 400, { ok: false, error: 'mobile-cert-and-key-required' });
      if (mcf && mkf) {
        try { tls.createSecureContext({ cert: fs.readFileSync(path.resolve(mcf), 'utf8'), key: readKeyPem(path.resolve(mkf)) }); }
        catch (e) { return send(res, 400, { ok: false, error: 'bad-mobile-cert-or-key:' + String(e && e.message || e).slice(0, 80) }); }
      }
      const prevTls = cfg.tls;
      cfg.tls = next;
      if (!saveCfg()) { cfg.tls = prevTls; return send(res, 500, { ok: false, error: 'persist-failed' }); }
      log('INFO', `TLS 配置已保存 mode=${next.mode} allowPlaintext=${next.allowPlaintext} 手机独立证书=${mcf && mkf ? '已配置' : '未配置'}（需重启生效）`);
      return send(res, 200, { ok: true, tls: tlsPublicView(), restartRequired: true });
    }
    






    if (req.method === 'POST' && p === '/api/admin/tls-upload') {
      const j = await body(req);
      const certPem = String(j.certPem || ''), keyPem = String(j.keyPem || '');
      const MAX_PEM = 64 * 1024;
      if (!certPem.trim() || !keyPem.trim()) return send(res, 400, { ok: false, error: 'cert-and-key-required', hint: '需要同时选择证书文件与私钥文件' });
      if (certPem.length > MAX_PEM || keyPem.length > MAX_PEM) return send(res, 400, { ok: false, error: 'cert-too-large' });
      let x;
      try { x = new crypto.X509Certificate(certPem); }
      catch (e) { return send(res, 400, { ok: false, error: 'bad-cert', hint: String((e && e.message) || e).slice(0, 120) }); }
      try { tls.createSecureContext({ cert: certPem, key: keyPem }); }
      catch (e) { return send(res, 400, { ok: false, error: 'bad-key-or-mismatch', hint: '私钥无法解析，或与证书不配对：' + String((e && e.message) || e).slice(0, 100) }); }
      if (new Date(x.validTo).getTime() <= Date.now()) return send(res, 400, { ok: false, error: 'cert-expired', notAfter: x.validTo });
      
      const names = new Set();
      for (const m of String(x.subjectAltName || '').matchAll(/DNS:([^,\s]+)/gi)) names.add(m[1].toLowerCase());
      if (!names.size) { const cn = /CN=([^,]+)/.exec(String(x.subject || '')); if (cn) names.add(cn[1].trim().toLowerCase()); }
      if (!names.size) return send(res, 400, { ok: false, error: 'cert-has-no-dns-name', hint: '附加证书按域名（SNI）命中，需要证书含 DNS 名称。若证书只有 IP，请改用「手机端口独立证书」或 user-cert 模式。' });
      const certOut = path.join(TLS_DIR, 'added-cert.pem'), keyOut = path.join(TLS_DIR, 'added-key.pem');
      try {
        fs.mkdirSync(TLS_DIR, { recursive: true });
        fs.writeFileSync(certOut, certPem, { mode: 0o600 });
        
        fs.writeFileSync(keyOut, secret.seal(keyPem, 'tls.key'), { mode: 0o600 });
      } catch (e) { return send(res, 500, { ok: false, error: 'persist-failed', hint: String((e && e.message) || e).slice(0, 120) }); }
      const prevTls = cfg.tls;
      const mainFpBefore = tlsInfo ? tlsInfo.fingerprint : '';
      
      
      cfg.tls = normTlsCfg({ ...cfg.tls, addedCertFile: certOut, addedKeyFile: keyOut });
      if (!saveCfg()) { cfg.tls = prevTls; return send(res, 500, { ok: false, error: 'persist-failed' }); }
      loadAddedTls(); 
      if (!addedTlsInfo) { cfg.tls = prevTls; saveCfg(); return send(res, 500, { ok: false, error: 'activate-failed', hint: addedTlsError }); }
      const selfSigned = x.issuer === x.subject;
      const warnings = [];
      if (selfSigned) warnings.push('self-signed-not-ca-trusted');
      if (new Date(x.validTo).getTime() - Date.now() < 30 * 86400000) warnings.push('expires-within-30-days');
      const ports = Array.isArray(cfg.tls.addedCertPorts) ? cfg.tls.addedCertPorts : [MOBILE_PORT];
      const risky = ports.filter((p) => p !== MOBILE_PORT);
      if (risky.length) warnings.push('non-phone-ports-break-hostname-pins:' + risky.join(','));
      log('INFO', `[tls] 已添加附加证书（指纹 ${addedTlsInfo.fingerprint.slice(0, 16)}…，域名 ${[...names].join(', ')}，端口 ${ports.join(',')}）。`
        + `主指纹 ${mainFpBefore.slice(0, 16)}… 未变。`
        + (risky.length ? `⚠ 端口 ${risky.join(',')} 上按域名 pin 的对端会因证书变化而校验失败，需重新固定或改用 verify。` : '仅手机端口启用，按域名 pin 的中继/扩网对端不受影响。'));
      return send(res, 200, {
        ok: true, tls: tlsPublicView(), addedCert: addedCertView(),
        fingerprint: addedTlsInfo.fingerprint, notAfter: x.validTo, selfSigned,
        names: [...names], subjectAltName: String(x.subjectAltName || ''), warnings,
        ports,
        mainFingerprint: mainFpBefore, mainFingerprintUnchanged: true,
        restartRequired: false,
        hint: `附加证书已生效，仅在端口 ${ports.join(',')} 上按域名（SNI）提供；其它端口仍用原证书。`
          + (risky.length
            ? `⚠ 端口 ${risky.join(',')} 的客户端若按域名固定指纹（pin），会校验失败，需重新固定或改用 verify 模式。`
            : '手机端口的客户端是浏览器（不 pin），既有配对与凭据不受影响。可随时移除。'),
      });
    }
    
    if (req.method === 'POST' && p === '/api/admin/tls-remove-added') {
      const prevTls = cfg.tls;
      cfg.tls = normTlsCfg({ ...cfg.tls, addedCertFile: '', addedKeyFile: '' });
      if (!saveCfg()) { cfg.tls = prevTls; return send(res, 500, { ok: false, error: 'persist-failed' }); }
      loadAddedTls();
      for (const f of ['added-cert.pem', 'added-key.pem']) { try { fs.rmSync(path.join(TLS_DIR, f), { force: true }); } catch {  } }
      log('INFO', '[tls] 已移除附加证书，回到仅原证书；主指纹未变，既有配对与凭据不受影响');
      return send(res, 200, { ok: true, tls: tlsPublicView(), addedCert: addedCertView(), restartRequired: false });
    }
    if (req.method === 'GET' && p === '/api/admin/credentials') {
      const page = adminPage(u);
      const all = credsNewestFirst();
      return send(res, 200, {
        ok: true,
        items: all.slice(page.offset, page.offset + page.limit).map(viewCred),
        total: all.length,
        offset: page.offset,
        limit: page.limit,
      });
    }
    if (req.method === 'POST' && p === '/api/admin/credentials') {
      const j = await body(req);
      const name = String(j.name || '').trim().slice(0, 40) || '未命名';
      const limits = parseLimits(j.limits);
      
      const host = String(j.host || '').trim().slice(0, 253);
      if (host && /[\s/?#]/.test(host)) return send(res, 400, { ok: false, error: 'bad-host' });
      let port = Number(j.port);
      if (host && (!Number.isInteger(port) || port < 1 || port > 65535)) port = CRED_DEFAULT_PORT; 
      if (host) { 
        const ep = await ensureCredPort(port);
        if (!ep.ok) return send(res, 401, { ok: false, error: 'credential-port-unavailable', hint: ep.error || '' });
      }
      const token = b64u(crypto.randomBytes(32));
      const id = crypto.randomUUID();
      
      if (Object.values(creds).some((c) => c.name === name)) {
        return send(res, 400, { ok: false, error: 'name-conflict', hint: '已存在同名凭据；名称必须唯一，请换一个名称' });
      }
      creds[id] = {
        id, name, hash: sha(token), hash8: sha(token).slice(0, 8),
        tail5: token.slice(-5), 
        createdAt: new Date().toISOString(), disabled: false, limits, lastUsed: 0,
        host, port: host ? port : 0,
        addition: normCredAddition(j.addition), 
      };
      rebuildIndex(); if (!saveCreds()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('INFO', `新建凭据 id=${id} name=${JSON.stringify(name)}${host ? ` endpoint=${host}:${port}` : ''}`);
      return send(res, 200, { ok: true, id, name, token, credential: viewCred(creds[id]) });
    }
    if (req.method === 'POST' && p === '/api/admin/credential-update') {
      const j = await body(req);
      const c = findCred(j.id);
      if (!c) return send(res, 404, { ok: false, error: 'not-found' });
      const name = j.name === undefined ? c.name : String(j.name || '').trim().slice(0, 40);
      if (!name) return send(res, 400, { ok: false, error: 'bad-name' });
      if (j.name !== undefined && Object.values(creds).some((x) => x.id !== c.id && x.name === name)) {
        return send(res, 400, { ok: false, error: 'name-conflict', hint: '已存在同名凭据；名称必须唯一，请换一个名称' });
      }
      if (j.disabled !== undefined && typeof j.disabled !== 'boolean') return send(res, 400, { ok: false, error: 'bad-disabled' });
      const limits = parseLimits(j.limits, c.limits);
      
      c.name = name;
      c.disabled = j.disabled === undefined ? c.disabled : j.disabled;
      c.limits = limits;
      if (j.host !== undefined || j.port !== undefined) {
        const h = j.host !== undefined ? String(j.host || '').trim().slice(0, 253) : (c.host || '');
        if (h && /[\s/?#]/.test(h)) return send(res, 400, { ok: false, error: 'bad-host' });
        const isV6 = h.includes(':') && (h.includes('::') || h.split(':').length > 2);
        if (h && h.includes(':') && !isV6) return send(res, 400, { ok: false, error: 'bad-host', hint: '不要在这里写端口（端口请填到端口输入框），IPv6 地址除外' });
        let port = j.port !== undefined ? Number(j.port) : (c.port || 0);
        if (h && (!Number.isInteger(port) || port < 1 || port > 65535)) port = CRED_DEFAULT_PORT;
        if (!h) port = 0;
        c.host = h; c.port = port;
      }
      
      if (j.addition !== undefined) {
        const na = normCredAddition(j.addition);
        if (na.mode === 'off') { c.addition = null; additionSeq.delete(c.id); }
        else c.addition = na;
      }
      credStat(c).name = name;
      if (!saveCreds()) return send(res, 500, { ok: false, error: 'persist-failed' });
      markStatsDirty();
      log('INFO', `更新凭据 id=${c.id} disabled=${c.disabled}`);
      return send(res, 200, { ok: true, credential: viewCred(c) });
    }
    if (req.method === 'POST' && (p === '/api/admin/credential-revoke' || p === '/api/admin/credential-disable')) {
      const j = await body(req);
      const c = findCred(j.id);
      if (!c) return send(res, 404, { ok: false, error: 'not-found' });
      c.disabled = j.disabled === undefined ? true : !!j.disabled;
      if (!saveCreds()) return send(res, 500, { ok: false, error: 'persist-failed' });
      log('INFO', `凭据 ${c.disabled ? '停用' : '启用'} id=${c.id}`);
      return send(res, 200, { ok: true, credential: viewCred(c) });
    }
    if (req.method === 'POST' && p === '/api/admin/credential-delete') {
      const j = await body(req);
      const c = findCred(j.id);
      if (!c) return send(res, 404, { ok: false, error: 'not-found' });
      if (String(j.confirmName || '') !== c.name) return send(res, 400, { ok: false, error: 'confirm-name-mismatch' });
      
      if (BUILTIN_CREDENTIALS.some((b) => sha(b.token) === c.hash)) {
        if (!suppressedBuiltins.relayCreds.includes(c.hash)) {
          suppressedBuiltins.relayCreds.push(c.hash);
          saveSuppressedBuiltins();
        }
        log('INFO', `删除内置公用凭据 ${c.name}（已记录，不再自动补回）`);
      }
      delete creds[c.id];
      additionSeq.delete(c.id);
      const s = credStat(c); s.deletedAt = Date.now();
      rebuildIndex(); if (!saveCreds()) return send(res, 500, { ok: false, error: 'persist-failed' });
      markStatsDirty();
      
      if (firstRunPending()) {
        try { if (sha(readFirstCredential()) === c.hash) clearFirstCredential(); } catch {  }
      }
      log('INFO', `删除凭据 id=${c.id}`);
      return send(res, 200, { ok: true });
    }
    
    if (req.method === 'GET' && p === '/api/admin/addition-config') {
      const cfgAdd = cfg.addition || { texts: [] };
      return send(res, 200, { ok: true, texts: Array.isArray(cfgAdd.texts) ? cfgAdd.texts : [], max: ADDITION_MAX_TEXTS, maxBytes: ADDITION_MAX_BYTES });
    }
    if (req.method === 'POST' && p === '/api/admin/addition-config') {
      const j = await body(req);
      const texts = normAdditionTexts(j.texts);
      if (j.texts !== undefined && !Array.isArray(j.texts)) return send(res, 400, { ok: false, error: 'bad-texts' });
      const prev = cfg.addition || { texts: [] };
      cfg.addition = { texts };
      if (!saveCfg()) { cfg.addition = prev; return send(res, 500, { ok: false, error: 'persist-failed' }); }
      log('INFO', `附加内容库已保存：${texts.length} 条（上限 ${ADDITION_MAX_TEXTS}）`);
      return send(res, 200, { ok: true, texts, max: ADDITION_MAX_TEXTS });
    }
    if (req.method === 'GET' && p === '/api/admin/addition-audit') {
      return send(res, 200, {
        ok: true,
        gen: additionAudit.gen,
        count: additionAudit.count,
        head: additionAudit.head,
        lastSignedAt: additionAudit.lastSignedAt,
        lastSignedHead: additionAudit.lastSignedHead,
        texts: (cfg.addition && Array.isArray(cfg.addition.texts) ? cfg.addition.texts : []).length,
        enabledCreds: Object.values(creds).filter((c) => c.addition && c.addition.mode !== 'off').length,
        file: ADDITION_AUDIT_FILE,
      });
    }
    if (req.method === 'POST' && p === '/api/admin/addition-audit-publish') {
      const r = await dhtPublishAudit();
      return send(res, 200, { ok: true, publish: r, audit: {
        gen: additionAudit.gen, count: additionAudit.count, head: additionAudit.head,
        lastSignedAt: additionAudit.lastSignedAt, lastSignedHead: additionAudit.lastSignedHead,
      } });
    }
    if (req.method === 'POST' && p === '/api/admin/config') {
      const j = await body(req);
      if (!j || typeof j !== 'object' || Array.isArray(j)) return send(res, 400, { ok: false, error: 'bad-config' });
      const next = { ...cfg };
      for (const [k, v] of Object.entries(j)) {
        if (k === 'accepting' ? typeof v !== 'boolean' : !Object.hasOwn(CONFIG_RANGES, k) || !validLimit(k, v)) {
          return send(res, 400, { ok: false, error: 'bad-config:' + k });
        }
        next[k] = v;
      }
      const prevCfg = cfg;
      cfg = next; 
      if (!saveCfg()) { cfg = prevCfg; return send(res, 500, { ok: false, error: 'persist-failed' }); }
      log('INFO', `更新全局配置 accepting=${cfg.accepting} ratePerMin=${cfg.ratePerMin}`);
      return send(res, 200, { ok: true, config: cfg });
    }
    if (req.method === 'GET' && p === '/api/admin/first-credential') {
      const token = readFirstCredential();
      return send(res, 200, { ok: true, pending: !!token, token, name: '默认凭据' });
    }
    if (req.method === 'POST' && p === '/api/admin/first-credential-ack') {
      clearFirstCredential();
      log('INFO', '首次凭据已确认保存，删除本机加密引导文件');
      return send(res, 200, { ok: true });
    }
    if (req.method === 'GET' && p === '/api/admin/log') {
      const tail = Math.min(500, Math.max(20, Number(u.searchParams.get('tail')) || 200));
      let text = '';
      try {
        const st = fs.statSync(LOG);
        const start = Math.max(0, st.size - 128 * 1024);
        const fd = fs.openSync(LOG, 'r');
        const buf = Buffer.alloc(Math.min(st.size - start, 128 * 1024));
        fs.readSync(fd, buf, 0, buf.length, start);
        fs.closeSync(fd);
        text = buf.toString('utf8');
      } catch { text = ''; }
      const lines = text.split(/\r?\n/).filter(Boolean).slice(-tail);
      return send(res, 200, { ok: true, lines, file: path.basename(LOG) });
    }
    if (req.method === 'POST' && p === '/api/admin/public-ip') {
      const r = await probePublicIp();
      return send(res, 200, { ok: true, ...r });
    }
    if (req.method === 'POST' && p === '/api/admin/shutdown') {
      send(res, 200, { ok: true, bye: true });
      setTimeout(() => shutdown('admin'), 200);
      return;
    }
    return send(res, 404, { ok: false, error: 'not-found' });
  }

  
  const reqLogBuf = [];
  let reqLogTimer = null;
  function flushReqLog() {
    reqLogTimer = null;
    const lines = reqLogBuf.splice(0);
    if (!lines.length) return;
    const chunk = lines.join('');
    if (!opt.quiet) { try { process.stdout.write(chunk); } catch {  } }
    if (ensureLogStream()) {
      try {
        if (logLines % 256 === 0) rotateLog();
        if (logStream.writableLength > 4 * 1024 * 1024) { logDropped += lines.length; return; } 
        logStream.write(chunk);
        logLines += lines.length;
      } catch { logDropped += lines.length; }
    } else { logDropped += lines.length; }
  }
  



  const SIGALG_FILE = path.join(DATA, 'tunnel-sigalg.json');
  const tunnelHub = new TunnelHub({
    cfg: () => cfg.tunnel,
    log,
    newTunnelId: () => makeTunnelId(),
    frozen: () => !cfg.accepting || !!updateFreeze,
    
    load: () => { try { return JSON.parse(fs.readFileSync(SIGALG_FILE, 'utf8')); } catch { return null; } },
    save: (st) => writeJsonAtomic(SIGALG_FILE, st, 0o600, true),
  });
  
  let httpsSrvRef = null;
  const probeService = createProbeService({ cfg: () => cfg.probe, log });
  const acmeChallenges = createHttpChallengeStore();
  const acmeFile = (name) => path.join(TLS_DIR, name);
  acmeManager = new AcmeManager({
    cfg: () => ({ ...cfg.tls, dnsCredential: acmeDnsCredential }),
    load: (name) => { try { const raw = fs.readFileSync(acmeFile(name), 'utf8'); return raw.startsWith('enc:v1:') ? secret.open(raw, 'acme.' + name) : raw; } catch { return null; } },
    save: (name, value) => {
      try {
        fs.mkdirSync(TLS_DIR, { recursive: true });
        fs.writeFileSync(acmeFile(name), secret.seal(String(value), 'acme.' + name), { mode: 0o600 });
        return true;
      } catch (e) { log('ERROR', '[acme] 保存 ' + name + ' 失败：' + String((e && e.message) || e).slice(0, 120)); return false; }
    },
    httpChallengeStore: acmeChallenges,
    log,
    onCert: ({ certPem, keyPem, fingerprint }) => {
      
      try {
        if (httpsSrvRef && httpsSrvRef.setSecureContext) {
          httpsSrvRef.setSecureContext({ key: keyPem, cert: certPem, minVersion: 'TLSv1.2', ticketKeys, sessionTimeout: 3600 });
          
          
          
          try { if (httpsSrvAdded && httpsSrvAdded.setSecureContext) httpsSrvAdded.setSecureContext({ key: keyPem, cert: certPem, minVersion: 'TLSv1.2', ticketKeys, sessionTimeout: 3600 }); } catch (e) { log('WARN', '[acme] 附加证书 server 热加载失败：' + String((e && e.message) || e).slice(0, 120)); }
          if (tlsInfo) tlsInfo = { ...tlsInfo, certPem, keyPem, fingerprint, source: 'acme' };
          log('INFO', '[acme] 新证书已热加载，指纹 ' + fingerprint.slice(0, 16) + '…（已固定旧指纹的对端需要更新，或改用 verify 模式）');
          syncAddrStates();
        }
      } catch (e) { log('ERROR', '[acme] 热加载失败（继续使用旧证书）：' + String((e && e.message) || e).slice(0, 160)); }
    },
  });
  
  let acmeDnsCredential = {};
  function loadAcmeDnsCredential() {
    try {
      const raw = fs.readFileSync(acmeFile('acme.dns.json'), 'utf8');
      const txt = raw.startsWith('enc:v1:') ? secret.open(raw, 'acme.dns') : raw;
      acmeDnsCredential = normDnsCredential(JSON.parse(txt), cfg.tls.dnsProvider);
    } catch { acmeDnsCredential = {}; }
  }
  function saveAcmeDnsCredential(obj) {
    try {
      fs.mkdirSync(TLS_DIR, { recursive: true });
      fs.writeFileSync(acmeFile('acme.dns.json'), secret.seal(JSON.stringify(obj), 'acme.dns'), { mode: 0o600 });
      acmeDnsCredential = obj;
      return true;
    } catch (e) { log('ERROR', '[acme] DNS 凭据保存失败：' + String((e && e.message) || e).slice(0, 120)); return false; }
  }
  
  let acmeHttpSrv = null;
  async function startAcmeHttpListener() {
    stopAcmeHttpListener();
    if (cfg.tls.mode !== 'acme' || cfg.tls.challenge !== 'http-01') return { ok: true, skipped: true };
    const port = cfg.tls.acmePort;
    const srv = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://x');
      const m = /^\/\.well-known\/acme-challenge\/([A-Za-z0-9_-]{1,128})$/.exec(u.pathname);
      if (!m) { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not-found'); return; }
      const v = acmeChallenges.get(m[1]);
      if (!v) { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not-found'); return; }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(v);
    });
    guardServer(srv);
    const r = await new Promise((resolve) => {
      const onErr = (e) => { srv.off('listening', onOk); resolve({ ok: false, error: e && e.code === 'EADDRINUSE' ? 'occupied' : String((e && e.message) || e).slice(0, 120) }); };
      const onOk = () => { srv.off('error', onErr); resolve({ ok: true }); };
      srv.once('error', onErr);
      srv.once('listening', onOk);
      srv.listen(port, opt.host);
    });
    if (r.ok) { acmeHttpSrv = srv; log('INFO', `[acme] HTTP-01 挑战监听已启动 tcp=${port}`); }
    else { try { srv.close(); } catch {  } log('ERROR', `[acme] HTTP-01 挑战端口 ${port} 监听失败：${r.error}（改用 dns-01 可绕过端口要求）`); }
    return r;
  }
  function stopAcmeHttpListener() {
    if (acmeHttpSrv) { try { acmeHttpSrv.close(); } catch {  } try { acmeHttpSrv.closeAllConnections && acmeHttpSrv.closeAllConnections(); } catch {  } acmeHttpSrv = null; }
  }

  const requestListener = async (req, res) => {
    const t0 = Date.now();
    let u;
    try { u = new URL(req.url || '/', 'http://x'); } catch { return send(res, 400, { ok: false, error: 'bad-url' }); }
    let c = null, recorded = false, reservation = null;
    const reply = (code, obj, usage = {}) => {
      if (c && reservation) { releaseGate(c, reservation); reservation = null; }
      if (c && !recorded) { record(c, usage); recorded = true; }
      return send(res, code, obj);
    };
    const fail = (code, error, extra = {}) => reply(code, { ok: false, error, ...extra }, { rejected: 1 });
    res.on('finish', () => {
      
      reqLogBuf.push(`${new Date().toISOString()} INFO req ${req.method} ${u.pathname} ${res.statusCode} ${Date.now() - t0}ms cred=${c ? c.hash8 : '-'}\n`);
      if (!reqLogTimer) reqLogTimer = setTimeout(flushReqLog, 250);
    });
    try {
      const logoLu = ['/assets/logo.svg', '/logo.svg', '/favicon.svg', '/favicon.ico'].includes(u.pathname);
      const adminLu = logoLu || u.pathname === '/' || u.pathname === '/admin' || u.pathname.startsWith('/api/admin/');
      if (adminLu && !isAdminRequest(req)) return send(res, 403, { ok: false, error: 'admin-local-only' });
      if (req.method === 'GET' && logoLu) return sendLogo(res);
      if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/admin')) return sendHtml(res, 200, adminHtml());
      if (u.pathname.startsWith('/api/admin/')) return await adminApi(req, res, u);

      
      if (req.method === 'GET' && u.pathname === '/api/health') {
        return send(res, 200, {
          ok: true, server: 'fwarmy-relay', product: PRODUCT,
          version: (process.env.FWARMY_UPDATE_TEST === '1' && process.env.FWARMY_FAKE_VERSION) ? process.env.FWARMY_FAKE_VERSION : VERSION,
          accepting: cfg.accepting, instanceId: expand.instanceId, dataDirHash,
          presenceTtlMs: cfg.presenceTtlMs, secure: !!req.socket.encrypted, tls: tlsPublicView(false),
          
          
          msgPolicy: { maxEnvelope: cfg.maxEnvelope, replayMaxPasses: REPLAY_MAX_PASSES, windowMs: MESSAGE_WINDOW_MS, presenceTtlMs: cfg.presenceTtlMs, maxRoute: MAX_ROUTE },
          tunnel: tunnelHub.publicView(),
          tray: trayStatus(), 
        });
      }
      
      
      if (req.method === 'GET' && u.pathname === '/api/expand/identify') return handleExpandIdentify(req, res, u.searchParams.get('nonce') || '');

      
      
      if (!req.socket.encrypted && !isLoopback(req) && !cfg.tls.allowPlaintext && !mobilePlaintextOk(req.socket, cfg)) {
        return send(res, 426, {
          ok: false, error: 'tls-required',
          tls: { mode: cfg.tls.mode, fingerprint: tlsInfo ? tlsInfo.fingerprint : '' },
          hint: '本服务器要求 TLS；用 https 并核对证书指纹，或在 config.json 显式 allowPlaintext=true（不建议）',
        });
      }

      
      if (req.method === 'POST' && u.pathname === '/api/expand/relay') return await handleExpandRelay(req, res);
      if (req.method === 'GET' && u.pathname === '/api/expand/ping') return handleExpandPing(req, res);
      
      if (req.method === 'POST' && u.pathname === '/api/expand/probe-inbound') return await handleExpandProbeInbound(req, res);

      c = cred(req);
      if (!c) {
        stats.unauthorized++;
        markStatsDirty();
        return send(res, 401, { ok: false, error: 'credential-required' });
      }
      const j = req.method === 'POST' ? await body(req, cfg.maxEnvelope + 8192) : {};
      
      if (c.disabled || creds[c.id] !== c) {
        c = null; stats.unauthorized++; markStatsDirty();
        return send(res, 401, { ok: false, error: 'credential-required' });
      }
      
      
      
      if (c.public === true) {
        const bIp = String(req.socket.remoteAddress || '').slice(0, 80);
        const bLim = Math.max(1, Math.ceil((eff(c).ratePerMin || 60) / 2));
        if (!builtinIpRateOk(bIp, bLim)) {
          return send(res, 429, { ok: false, error: 'rate-limit', scope: 'builtin-per-ip', limit: bLim }, rateLimitHeaders(bLim));
        }
      }
      const g0 = gate(c);
      if (!g0.ok) return fail(g0.code, g0.error, { scope: g0.scope, limit: g0.limit, used: g0.used });

      
      if (req.method === 'POST' && u.pathname === '/api/tunnel/open') return handleTunnelOpen(req, res, c, j);
      if (req.method === 'POST' && u.pathname === '/api/tunnel/renew') return handleTunnelRenew(req, res, c, j);

      if (req.method === 'GET' && u.pathname === '/api/lookup') {
        const v = ren.get(String(u.searchParams.get('did') || ''));
        
        
        return reply(200, { ok: true, online: !!(v && Date.now() - v.lastSeen < zaiXianTtl()), boxPub: v ? v.boxPub : '', boxSig: v ? (v.boxSig || '') : '',
          kemPub: v ? (v.kemPub || '') : '', dsaPub: v ? (v.dsaPub || '') : '', pqBindSig: v ? (v.pqBindSig || '') : '',
          lastSeen: v ? v.lastSeen : 0 });
      }

      if (req.method === 'GET' && u.pathname === '/api/poll') {
        const did = String(u.searchParams.get('did') || '');
        const ts = u.searchParams.get('ts'), sig = u.searchParams.get('sig');
        if (!did || !shiJianOk(ts) || !yanQianMing(did, `poll|${did}|${ts}`, sig)) return fail(401, 'bad-signature');
        const v = ren.get(did);
        if (!v) return fail(404, 'unknown-did');
        if (Date.now() - v.lastSeen >= zaiXianTtl()) return reply(410, { ok: false, error: 'offline' }, { offline: 1 });
        const now = Date.now();
        const q = v.queue;
        
        while (q.length && q[0].exp <= now) { queuedBytes = Math.max(0, queuedBytes - Buffer.byteLength(q[0].env, 'utf8')); queuedCount = Math.max(0, queuedCount - 1); q.shift(); }
        const cand = q.slice(0, 50);
        if (!cand.length) {
          v.lastSeen = now;
          return reply(200, { ok: true, envelopes: [], msgIds: [], additions: [], additionMeta: [], originMeta: [] }, {});
        }
        
        const yi = [];
        let outBytes = 0;
        let lastGate = null;
        for (const x of cand) {
          const b = Buffer.byteLength(x.env, 'utf8');
          const g = gate(c, outBytes + b, now);
          if (!g.ok) { lastGate = g; break; }
          yi.push(x);
          outBytes += b;
        }
        if (!yi.length) {
          const g = lastGate || { code: 429, error: 'quota-exceeded' };
          return fail(g.code, g.error, { scope: g.scope, limit: g.limit, used: g.used });
        }
        v.lastSeen = now;
        q.splice(0, yi.length); 
        queuedCount = Math.max(0, queuedCount - yi.length);
        queuedBytes = Math.max(0, queuedBytes - outBytes);
        
        
        
        return reply(200, { ok: true, envelopes: yi.map((x) => x.env), msgIds: yi.map((x) => x.msgId || ''), additions: yi.map((x) => x.addition || null), additionMeta: yi.map((x) => x.addMeta || null), originMeta: yi.map((x) => x.originMeta || null) }, { delivered: yi.length, bytesOut: outBytes });
      }

      if (req.method === 'POST' && u.pathname === '/api/register') {
        const did = String(j.did || ''), boxPub = String(j.boxPub || ''), ts = Number(j.ts || 0);
        if (!did || !boxPub || !shiJianOk(ts)) return fail(400, 'bad-register');
        if (!yanQianMing(did, `register|${did}|${boxPub}|${ts}`, j.sig)) return fail(401, 'bad-signature');
        try { xPub(boxPub); } catch { return fail(400, 'bad-box-key'); }
        
        
        
        
        let boxSig = '';
        if (j.boxSig !== undefined && j.boxSig !== null && j.boxSig !== '') {
          boxSig = String(j.boxSig);
          if (boxSig.length > 128 || !yanQianMing(did, `warmy-box|v1|${did}|${boxPub}`, boxSig)) {
            return fail(400, 'bad-box-sig');
          }
        }
        const pq = checkPqBinding({ did, kemPub: j.kemPub, dsaPub: j.dsaPub, pqBindSig: j.pqBindSig },
          (msg, sig) => yanQianMing(did, msg, sig));
        
        
        if (!pq.ok) return fail(400, 'bad-pq-bind-sig', { reason: pq.reason });
        const jiu = ren.get(did);
        if (!jiu && ren.size >= REN_MAX) {
          let oldest = null, oldestSeen = Infinity;
          for (const [k, v] of ren) { const s = v.lastSeen || 0; if (s < oldestSeen) { oldestSeen = s; oldest = k; } }
          if (oldest !== null) {
            const ev = ren.get(oldest);
            if (ev) for (const x of ev.queue) { queuedBytes = Math.max(0, queuedBytes - Buffer.byteLength(x.env, 'utf8')); queuedCount = Math.max(0, queuedCount - 1); }
            ren.delete(oldest);
            presenceEvicted++;
            if (presenceEvicted % 100 === 1) log('WARN', '在线表达到硬上限 ' + REN_MAX + '，已淘汰最久未见的来源（累计 ' + presenceEvicted + ' 条）');
          }
        }
        
        
        
        if (pq.present && !(jiu && jiu.kemPub)) {
          let carrying = 0;
          for (const v of ren.values()) if (v.kemPub) carrying++;
          while (carrying >= PQ_REN_MAX) {
            let oldest = null, oldestSeen = Infinity;
            for (const [k, v] of ren) { if (v.kemPub && k !== did && (v.lastSeen || 0) < oldestSeen) { oldestSeen = v.lastSeen || 0; oldest = k; } }
            if (oldest === null) break;
            const ev = ren.get(oldest);
            ev.kemPub = ''; ev.dsaPub = ''; ev.pqBindSig = '';
            pqPayloadEvicted++;
            carrying--;
            if (pqPayloadEvicted % 100 === 1) log('WARN', `PQ 绑定载荷达到上限 ${PQ_REN_MAX}，已淘汰最久未见者的 PQ 字段（累计 ${pqPayloadEvicted} 条，注册本身保留）`);
          }
        }
        ren.set(did, {
          boxPub, boxSig, lastSeen: Date.now(), queue: jiu ? jiu.queue : [],
          kemPub: pq.present ? pq.kemPub : '', dsaPub: pq.present ? pq.dsaPub : '', pqBindSig: pq.present ? pq.pqBindSig : '',
        });
        
        if (cfg.dht.enabled && dhtOutNodes().length) void dhtPublishLocator(did);
        
        
        return reply(200, { ok: true, online: true, instanceId: expand.instanceId, identityPub: expand.identity.pub });
      }
      if (req.method === 'POST' && u.pathname === '/api/bye') {
        const did = String(j.did || ''), ts = Number(j.ts || 0);
        if (!did || !shiJianOk(ts) || !yanQianMing(did, `bye|${did}|${ts}`, j.sig)) return fail(401, 'bad-signature');
        const v = ren.get(did); if (v) v.lastSeen = 0;
        return reply(200, { ok: true });
      }
      if (req.method === 'POST' && u.pathname === '/api/relay') {
        
        if (!cfg.accepting) return fail(503, 'not-accepting');
        if (updateFreeze) return fail(503, 'updating');
        const to = String(j.to || '').slice(0, 200), env = String(j.envelope || '');
        const bytes = Buffer.byteLength(env, 'utf8');
        
        
        if (!to || !bytes) return fail(400, 'bad-envelope', { maxEnvelope: cfg.maxEnvelope, got: bytes });
        if (bytes > cfg.maxEnvelope) return fail(400, 'bad-envelope', { maxEnvelope: cfg.maxEnvelope, got: bytes, oversized: true });
        
        if (j.addition !== undefined || j.additionLocked !== undefined) return fail(400, 'addition-not-allowed');
        noteEnvVersion(env);
        
        const msgId = String(j.msgId || '');
        if (!isMessageId(msgId)) return fail(400, 'bad-msg-id');
        const at = Date.now();
        const createdAt = at;
        
        const addition = pickAddition(c);
        if (addition) auditAppend(msgId, addition);
        
        const addMeta = addition ? signAddition(msgId, addition) : null;
        const reserved = reserveGate(c, bytes, at);
        if (!reserved.ok) return fail(reserved.code, reserved.error, { scope: reserved.scope, limit: reserved.limit, used: reserved.used });
        reservation = reserved.reservation;
        const local = enqueueLocal(to, env, at, addition, addMeta, msgId);
        if (local.ok) {
          const note = noteMessage(msgId, expand.instanceId);
          if (!note.ok) {
            removeQueuedById(to, local.id);
            return fail(409, note.reason === 'blacklisted' ? 'message-blacklisted' : 'duplicate-message', { reason: note.detail || note.reason, count: note.count });
          }
          return reply(200, { ...local.body, msgId }, { bytesIn: local.bytesIn, relayed: 1 });
        }
        
        const note = noteMessage(msgId, expand.instanceId);
        if (!note.ok) return fail(409, note.reason === 'blacklisted' ? 'message-blacklisted' : 'duplicate-message', { reason: note.detail || note.reason, count: note.count });
        const meta = { ...(signAsSelf(msgId, to, createdAt, env) || {}), createdAt };
        if (!meta.originSig) {
          return reply(200, { ...local.body, forwarded: false, error: 'signing-unavailable' }, local.offline ? { offline: 1 } : { rejected: 1 });
        }
        const deadline = Date.now() + UPSTREAM_TIMEOUT_MS;
        const prefer = cfg.dht.routeByDht ? await dhtRouteTarget(to, Math.max(50, deadline - Date.now() - 500)) : null;
        const fwd = await forwardToPeers(to, env, msgId, meta, [], prefer, addition, deadline, addMeta);
        if (fwd.ok) {
          return reply(200, { ok: true, queued: true, forwarded: true, via: fwd.via.name, msgId },
            { bytesIn: bytes, relayed: 1 });
        }
        return reply(local.code === 'queue-full' ? 429 : 200, {
          ...local.body, forwarded: false, attempts: fwd.attempts, msgId,
          error: local.code, 
        }, local.offline ? { offline: 1 } : { rejected: 1 });
      }
      if (req.method === 'POST' && u.pathname === '/api/heartbeat') {
        const did = String(j.did || ''), ts = Number(j.ts || 0);
        if (!did || !shiJianOk(ts) || !yanQianMing(did, `heartbeat|${did}|${ts}`, j.sig)) return fail(401, 'bad-signature');
        const v = ren.get(did);
        if (v) v.lastSeen = Date.now();
        return reply(200, { ok: true, online: !!v, serverTime: Date.now() });
      }
      if (req.method === 'POST' && u.pathname === '/api/presence/batch') {
        const dids = Array.isArray(j.dids) ? j.dids.map(String).slice(0, 500) : [];
        const out = {};
        for (const d of dids) {
          const v = ren.get(d);
          out[d] = { online: !!(v && Date.now() - v.lastSeen < zaiXianTtl()), lastSeen: v ? v.lastSeen : 0 };
        }
        return reply(200, { ok: true, presence: out, serverTime: Date.now() });
      }
      return fail(404, 'not-found');
    } catch (e) {
      const msg = String((e && e.message) || e).slice(0, 120);
      try { log('WARN', `请求处理失败 ${req.method} ${u ? u.pathname : '?'}: ${msg}`); } catch {  }
      return fail(400, msg);
    }
  };
  
  
  const MAX_CONNECTIONS = 4096;
  let connWarnAt = 0;
  function guardServer(s) {
    s.maxConnections = MAX_CONNECTIONS;
    s.requestTimeout = 60_000;
    s.on('connection', () => {
      if (s.connections >= MAX_CONNECTIONS && Date.now() - connWarnAt > 10_000) {
        connWarnAt = Date.now();
        log('WARN', `连接数达上限 ${MAX_CONNECTIONS}，新连接将被拒绝`);
      }
    });
  }
  
  const TICKET_FILE = path.join(TLS_DIR, 'ticket-keys');
  let ticketKeys = null;
  try {
    const raw = fs.readFileSync(TICKET_FILE);
    if (raw && raw.length === 48) ticketKeys = raw;
  } catch {  }
  if (!ticketKeys) {
    ticketKeys = crypto.randomBytes(48);
    try { fs.mkdirSync(TLS_DIR, { recursive: true }); fs.writeFileSync(TICKET_FILE, ticketKeys, { mode: 0o600 }); } catch {  }
  }
  const httpSrv = http.createServer(requestListener);
  const tlsOpts = { minVersion: 'TLSv1.2', handshakeTimeout: 10_000, ticketKeys, sessionTimeout: 3600 };
  
  
  
  const sniCallback = (servername, cb) => {
    try {
      const n = String(servername || '').toLowerCase();
      if (addedTlsInfo && n && addedTlsInfo.matches(n)) return cb(null, addedTlsInfo.ctx);
    } catch {  }
    cb(null);
  };
  const httpsSrv = tlsInfo
    ? https.createServer({ key: tlsInfo.keyPem, cert: tlsInfo.certPem, ...tlsOpts }, requestListener)
    : null;
  
  
  
  const httpsSrvAdded = tlsInfo
    ? https.createServer({ key: tlsInfo.keyPem, cert: tlsInfo.certPem, SNICallback: sniCallback, ...tlsOpts }, requestListener)
    : null;
  
  
  
  const httpsSrvMobile = mobileTlsInfo
    ? https.createServer({ key: mobileTlsInfo.keyPem, cert: mobileTlsInfo.certPem, SNICallback: sniCallback, ...tlsOpts }, requestListener)
    : null;
  
  for (const s of [httpSrv, httpsSrv, httpsSrvAdded, httpsSrvMobile]) {
    if (!s) continue;
    s.keepAliveTimeout = 30_000;
    s.headersTimeout = 31_000;
    guardServer(s);
  }
  httpsSrvRef = httpsSrv;

  







  function handleUpgrade(req, socket) {
    const deny = () => { try { socket.destroy(); } catch {  } };
    try {
      if (!cfg.tunnel.enabled || !cfg.accepting || updateFreeze) return deny();
      
      
      
      if (!isWsUpgrade(req)) return deny();
      
      const loop = String(socket.remoteAddress || '').startsWith('127.') || socket.remoteAddress === '::1' || socket.remoteAddress === '::ffff:127.0.0.1';
      if (!socket.encrypted && !loop && !cfg.tls.allowPlaintext && !mobilePlaintextOk(socket, cfg)) return deny();
      let u;
      try { u = new URL(req.url || '/', 'http://x'); } catch { return deny(); }
      const tid = String(u.searchParams.get('tid') || '');
      if (!/^[0-9a-f]{32}$/.test(tid)) return deny();

      if (u.pathname === '/api/tunnel/agent') {
        const c = cred(req);
        if (!c) return deny();
        const t = tunnelHub.tunnels.get(tid);
        if (!t) return deny();
        const ts = u.searchParams.get('ts'), sig = u.searchParams.get('sig');
        if (!shiJianOk(ts)) return deny();
        const vAg = verifyTunnelSig({ canonical: `tunnel-agent|${tid}|${ts}`, pub: t.agentPub, sig, pubPq: t.agentPubPq, sigPq: u.searchParams.get('sigPq') });
        if (!vAg.ok) return deny();
        tunnelHub.noteSigAlg(c.id, vAg.alg);
        
        t.sigAlg = vAg.alg === 'ml-dsa-65' ? 'ml-dsa-65' : 'ed25519';
        if (!writeHandshakeOk(socket, req)) return deny();
        tunnelHub.attachAgent({ tid, socket, agentPub: t.agentPub, req });
        return;
      }
      if (u.pathname === '/api/tunnel/peer') {
        
        const peerIp = String(socket.remoteAddress || '').slice(0, 80);
        if (!tunnelHub.peerAdmit(peerIp)) return deny();
        if (!writeHandshakeOk(socket, req)) return deny();
        tunnelHub.attachPeer({ tid, socket, ip: peerIp });
        return;
      }
      return deny();
    } catch { return deny(); }
  }
  

  function writeHandshakeOk(socket, req) {
    try { writeHandshake(socket, req); socket.__wsHandshaked = true; return true; } catch { return false; }
  }
  for (const s of [httpSrv, httpsSrv, httpsSrvAdded, httpsSrvMobile]) {
    if (!s) continue;
    s.on('upgrade', (req, socket, head) => {
      
      if (head && head.length) { try { socket.unshift(head); } catch {  } }
      socket.on('error', () => {  });
      handleUpgrade(req, socket);
    });
  }
  




  

  const liveConns = new Set();
  function makeSrv(port) {
    const srv = net.createServer((socket) => {
      socket.on('error', () => {  });
      socket.setTimeout(10_000, () => socket.destroy()); 
      socket.once('data', (buf) => {
        socket.setTimeout(0); 
        if (!buf || !buf.length) { socket.destroy(); return; }
        socket.pause();
        socket.unshift(buf);
        
        const addedOn = addedTlsInfo && httpsSrvAdded && (cfg.tls.addedCertPorts || []).includes(port);
        const tlsSrv = addedOn ? httpsSrvAdded : (port === MOBILE_PORT && httpsSrvMobile ? httpsSrvMobile : httpsSrv);
        const target = buf[0] === 0x16 && tlsSrv ? tlsSrv : httpSrv;
        target.emit('connection', socket);
        process.nextTick(() => { try { socket.resume(); } catch {  } });
      });
    });
    srv.on('connection', (s) => { liveConns.add(s); s.once('close', () => liveConns.delete(s)); });
    guardServer(srv);
    return srv;
  }
  
  const portStates = new Map(); 
  
  async function ensureCredPort(port) {
    const p = Number(port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) return { ok: false, error: 'bad-port' };
    let added = false;
    if (!cfg.ports.includes(p)) {
      cfg.ports = normPorts([...cfg.ports, p]);
      if (opt.portExplicit && !viewPorts.includes(p)) viewPorts.push(p); 
      if (!saveCfg()) return { ok: false, error: 'persist-failed' };
      added = true;
    }
    const st = portStates.get(p);
    if (!st || !st.srv) {
      const r = await startPort(p);
      if (!r.ok) log('WARN', `凭据端口 ${p} 已加入配置但监听失败（端口页可处理）：` + (r.error || ''));
    }
    const after = portStates.get(p);
    return { ok: true, added, listening: !!(after && after.srv) };
  }
  async function startPort(port) {
    const cur = portStates.get(port);
    if (cur && cur.srv) { try { cur.srv.close(); } catch {  } }
    const srv = makeSrv(port);
    const r = await new Promise((resolve) => {
      const onErr = (e) => { srv.off('listening', onOk); resolve({ ok: false, code: e && e.code, msg: String((e && e.message) || e) }); };
      const onOk = () => { srv.off('error', onErr); resolve({ ok: true }); };
      srv.once('error', onErr);
      srv.once('listening', onOk);
      srv.listen(port, opt.host);
    });
    if (r.ok) { portStates.set(port, { srv, status: 'listening', error: '' }); syncAddrStates(); return { ok: true }; }
    try { srv.close(); } catch {  }
    const occupied = r.code === 'EADDRINUSE';
    portStates.set(port, { srv: null, status: 'error', error: occupied ? 'occupied' : r.msg.slice(0, 120) });
    syncAddrStates();
    return { ok: false, error: occupied ? 'occupied' : r.msg.slice(0, 120) };
  }
  function pausePort(port) {
    const cur = portStates.get(port);
    if (!cur) return { ok: false, error: 'not-managed' };
    if (cur.srv) { try { cur.srv.close(); } catch {  } }
    portStates.set(port, { srv: null, status: 'paused', error: '' });
    syncAddrStates(); 
    return { ok: true };
  }
  const listeningPorts = () => [...portStates.keys()].filter((p) => portStates.get(p).status === 'listening');

  
  async function probe(port) {
    for (const t of [{ mode: 'inspect' }, { mode: 'off' }]) {
      try {
        const r = await rawHttpRequest({ host: '127.0.0.1', port, path: '/api/health', tls: t, timeoutMs: 1200 });
        if (r.json && r.json.ok) return r.json;
      } catch {  }
    }
    return null;
  }
  function readInstance() {
    try { return JSON.parse(fs.readFileSync(INSTANCE, 'utf8')); } catch { return null; }
  }
  const inst = readInstance();
  if (inst && inst.port) {
    const alive = await probe(inst.port);
    
    if (isSameInstance(alive, inst)) {
      log('INFO', `已有 FWArmy 在运行 pid=${inst.pid || '?'} port=${inst.port}；本次只打开管理页`);
      cleanupNewFiles();
      finishAlreadyRunning(`${inst.scheme || (alive.secure ? 'https' : 'http')}://127.0.0.1:${inst.port}/`);
      return { alreadyRunning: true, port: inst.port, dataDir: DATA };
    }
  }

  
  let port = opt.port;
  let boundPort = 0;
  const wantPorts = opt.portExplicit ? [opt.port] : cfg.ports;
  
  
  
  
  let viewPorts = [opt.port];
  const finishIfOurs = async (p) => {
    const h = await probe(p);
    const sameOurs = h && (h.server === 'fwarmy-relay' || h.server === 'warmy-relay') && h.dataDirHash === dataDirHash;
    if (sameOurs) {
      log('INFO', `端口 ${p} 上已有本数据目录的 FWArmy；本次只打开管理页`);
      cleanupNewFiles();
      finishAlreadyRunning(`${tlsInfo ? 'https' : 'http'}://127.0.0.1:${p}/`);
      return true;
    }
    return false;
  };
  for (const p of wantPorts) {
    const r = await startPort(p);
    if (r.ok) {
      if (!boundPort) boundPort = p;
      continue;
    }
    if (opt.portExplicit && p === opt.port) {
      if (await finishIfOurs(p)) return { alreadyRunning: true, port: p, dataDir: DATA };
      const h = await probe(p);
      const who = h && (h.server === 'fwarmy-relay' || h.server === 'warmy-relay')
        ? `被另一个 FWArmy 实例占用（数据目录标识 ${h.dataDirHash || '未知'}，不是本数据目录）`
        : '被其它程序占用';
      cleanupNewFiles();
      throw new Error(`显式端口 ${p} ${who}；显式 --port 固定端口不会自动换端口`);
    }
    log('WARN', `端口 ${p} 未能监听（${r.error}），已标记异常；可在「端口」页处理占用后启用`);
  }
  if (!boundPort) {
    if (await finishIfOurs(wantPorts[0])) return { alreadyRunning: true, port: wantPorts[0], dataDir: DATA };
    cleanupNewFiles();
    throw new Error(`没有可监听的端口（${wantPorts.join(', ')} 均被占用或失败）；请在管理页「端口」处理占用后重启`);
  }
  port = boundPort;
  actualPort = boundPort;

  const scheme = tlsInfo ? 'https' : 'http';
  try {
    writeJsonAtomic(INSTANCE, {
      pid: process.pid, port, host: opt.host, scheme,
      startedAt: new Date().toISOString(), version: VERSION,
      dataDirHash, instanceId: expand.instanceId,
      tls: { mode: cfg.tls.mode, fingerprint: tlsInfo ? tlsInfo.fingerprint : '' },
    });
  } catch {  }
  try { fs.writeFileSync(PID_FILE, String(process.pid), { encoding: 'utf8', mode: 0o600 }); } catch {  }

  const adminUrl = `${scheme}://127.0.0.1:${port}/`;
  log('INFO', `[fwarmy] ${PRODUCT} ${VERSION} 已启动 ${scheme}://${opt.host}:${port}  管理页 ${adminUrl}（本机直接打开，无需密钥）`);
  log('INFO', `[fwarmy] 数据目录 ${DATA}；只存凭据哈希/配置/统计/消息ID哈希，不存消息；队列 TTL ${TTL_MS / 1000}s`);
  if (firstRunPending()) log('INFO', '[fwarmy] 首次启动凭据待保存：打开管理页查看（不会写进日志）');
  
  if (process.platform === 'win32' && !opt.noTray) setTimeout(() => startTray(port), 1200);
  
  if (IS_SEA) {
    setTimeout(() => {
      try {
        const dir = path.dirname(process.execPath);
        const base = path.basename(process.execPath);
        for (const f of fs.readdirSync(dir)) {
          if (f === base + '.new' || f.startsWith(base + '.old-')) {
            try { fs.rmSync(path.join(dir, f), { force: true }); } catch {  }
          }
        }
      } catch {  }
    }, 15_000).unref();
  }
  scheduleUpdateCheck(60_000);
  scheduleAutoRestart(); 
  
  void probePublicIp();
  const pubIpTimer = setInterval(() => void probePublicIp(), 30 * 60_000);
  pubIpTimer.unref();
  
  void (async () => {
    syncAddrStates();
    
    
    
    await checkExternalAddrs({ allowPeer: false });
    const r = await dhtStart();
    if (!r.ok) log('WARN', '[dht] 启动失败：' + (r.error || ''));
    

    if (cfg.tls.mode === 'acme') {
      loadAcmeDnsCredential();
      await startAcmeHttpListener();
      acmeManager.startScheduler();
      
      
      applyRestoredAcmeCert();
      if (acmeManager.needsRenewal()) void acmeManager.renew();
    }
    if (cfg.tunnel.enabled) {
      log('INFO', `[tunnel] 帧泵已启用：上限 ${cfg.tunnel.maxTunnels} 条隧道、单帧 ${cfg.tunnel.maxFrameBytes} 字节、每隧道 ${Math.round(cfg.tunnel.tunnelBytesPerMin / 1048576)} MiB/min`);
      log('INFO', '[tunnel] 本机只在两条 WebSocket 之间盲转发密文帧：不解析、不排队、不落盘，看不到内容（但会看到连接时间与流量大小）');
    }
  })();

  function openBrowser(url) {
    try {
      if (process.platform === 'win32') spawnDetached('cmd', ['/c', 'start', '', url]);
      else if (process.platform === 'darwin') spawnDetached('open', [url]);
      else spawnDetached('xdg-open', [url]);
    } catch { log('WARN', '无法自动打开浏览器，请手动打开 ' + url); }
  }
  function spawnDetached(cmd, args) {
    const { spawn } = require('node:child_process');
    
    
    const child = spawn(cmd, args, { stdio: 'ignore', windowsHide: true });
    child.on('error', () => {  });
    child.unref();
    return child;
  }
  
  function startTray(entryPort) {
    try {
      const trayPath = path.join(HERE, 'fwarmy-tray.ps1');
      if (IS_SEA && SEA && typeof SEA.getAsset === 'function') {
        try {
          
          const raw = SEA.getAsset('fwarmy-tray.ps1');
          if (raw) {
            const bytes = Buffer.from(raw);
            if (bytes.length) {
              fs.writeFileSync(trayPath, bytes);
              log('INFO', '[fwarmy] 托盘脚本已与程序版本同步（内嵌资源）');
            }
          }
        } catch (e) {
          log('WARN', '同步托盘脚本失败：' + String((e && e.message) || e).slice(0, 120));
        }
      }
      if (!fs.existsSync(trayPath)) return;
      spawnDetached('powershell.exe', ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', trayPath, '-Port', String(entryPort), '-MainPid', String(process.pid), '-Data', DATA]);
      log('INFO', `[fwarmy] 系统托盘已启动（管理页 http://127.0.0.1:${entryPort}/）`);
    } catch (e) {
      log('WARN', '托盘启动失败：' + String((e && e.message) || e).slice(0, 120));
    }
  }
  
  
  let trayCache = null; 
  function trayStatus() {
    const now = Date.now();
    if (trayCache && now - trayCache.at < 2000) return trayCache.val;
    let val = { status: 'unknown', error: '' };
    try {
      const f = path.join(DATA, 'tray-state.json');
      if (fs.existsSync(f)) {
        const j = JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, ''));
        if (j && typeof j === 'object') val = { status: String(j.status || 'unknown'), error: String(j.error || ''), at: Number(j.at) ? String(j.at) : '' };
      }
    } catch {  }
    trayCache = { at: now, val };
    return val;
  }
  function finishAlreadyRunning(url) {
    if (url && opt.open !== false) openBrowser(url);
    try { if (logStream) { logStream.end(); logStream = null; } } catch {  }
  }
  if (opt.open !== false) openBrowser(adminUrl);

  let stopping = false;
  function cleanupFiles() {
    releaseLock();
    try {
      const cur = readInstance();
      if (!cur || Number(cur.pid) === process.pid) fs.rmSync(INSTANCE, { force: true });
    } catch {  }
    try {
      if (Number(fs.readFileSync(PID_FILE, 'utf8')) === process.pid) fs.rmSync(PID_FILE, { force: true });
    } catch {  }
  }
  
  async function close() {
    updateClosed = true;
    removeProcessHandlers();
    if (updateTimer) { clearTimeout(updateTimer); updateTimer = null; }
    if (updateRetryTimer) { clearTimeout(updateRetryTimer); updateRetryTimer = null; }
    if (autoRestartTimer) { clearTimeout(autoRestartTimer); autoRestartTimer = null; }
    clearInterval(statsInterval);
    clearInterval(pruneTimer);
    clearInterval(queueClean);
    clearInterval(securityGc);
    clearInterval(dhtRefreshTimer);
    clearInterval(pruneStatsTimer);
    clearInterval(auditTimer);
    clearInterval(addrCheckTimer);
    clearInterval(pubIpTimer);
    if (builtinIdentityTimer) { clearTimeout(builtinIdentityTimer); builtinIdentityTimer = null; }
    if (statsTimer) clearTimeout(statsTimer);
    if (expandTimer) clearTimeout(expandTimer);
    if (securityTimer) { clearTimeout(securityTimer); securityTimer = null; }
    
    if (reqLogTimer) { clearTimeout(reqLogTimer); reqLogTimer = null; }
    try { flushReqLog(); } catch {  }
    
    try { tunnelHub.stop(); } catch {  }
    try { acmeManager.stopScheduler(); } catch {  }
    try { stopAcmeHttpListener(); } catch {  }
    await dhtStop();
    try { flushStats(true); } catch {  }
    try { saveCreds(); } catch {  }
    try { saveExpand(); } catch {  }
    try { saveSecurity(); } catch {  }
    try { httpSrv.close(); } catch {  }
    try { if (httpsSrv) httpsSrv.close(); } catch {  }
    try { if (httpsSrvMobile) httpsSrvMobile.close(); } catch {  }
    try { if (httpsSrvAdded) httpsSrvAdded.close(); } catch {  }
    try { httpSrv.closeAllConnections && httpSrv.closeAllConnections(); } catch {  }
    try { if (httpsSrv && httpsSrv.closeAllConnections) httpsSrv.closeAllConnections(); } catch {  }
    try { if (httpsSrvMobile && httpsSrvMobile.closeAllConnections) httpsSrvMobile.closeAllConnections(); } catch {  }
    try { if (httpsSrvAdded && httpsSrvAdded.closeAllConnections) httpsSrvAdded.closeAllConnections(); } catch {  }
    await Promise.all([...portStates.values()].map((st) => new Promise((resolve) => {
      const fin = () => resolve();
      if (st.srv) { try { st.srv.close(fin); } catch { fin(); } } else fin();
      setTimeout(fin, 1500).unref();
    })));
    for (const s of liveConns) { try { s.destroy(); } catch {  } }
    liveConns.clear();
    try { if (logStream) { logStream.end(); logStream = null; } } catch {  }
    logClosed = true;
  }
  function shutdown(reason) {
    if (stopping) return;
    stopping = true;
    log('INFO', `收到关闭请求（${reason}），正在停止…`);
    cleanupFiles();
    close().finally(() => setTimeout(() => process.exit(0), 50).unref());
    setTimeout(() => process.exit(0), 2000).unref();
  }
  
  const sigHandlers = [
    ['SIGINT', () => shutdown('SIGINT')],
    ['SIGTERM', () => shutdown('SIGTERM')],
    ['SIGHUP', () => shutdown('SIGHUP')],
  ];
  for (const [ev, fn] of sigHandlers) process.on(ev, fn);
  const exitHandler = () => {
    if (sharedStateFrozen) return; 
    try { flushStats(true); } catch {  }
    try { saveExpand(); } catch {  }
    try { saveSecurity(); } catch {  }
    cleanupFiles();
  };
  const uncaughtHandler = (e) => { log('ERROR', '未捕获异常：' + String(e && e.stack || e).slice(0, 500)); };
  const unhandledHandler = (e) => { log('ERROR', '未处理 Promise：' + String(e && e.stack || e).slice(0, 500)); };
  process.on('exit', exitHandler);
  process.on('uncaughtException', uncaughtHandler);
  process.on('unhandledRejection', unhandledHandler);
  function removeProcessHandlers() {
    for (const [ev, fn] of sigHandlers) { try { process.off(ev, fn); } catch {  } }
    try { process.off('exit', exitHandler); } catch {  }
    try { process.off('uncaughtException', uncaughtHandler); } catch {  }
    try { process.off('unhandledRejection', unhandledHandler); } catch {  }
  }

  return { port, dataDir: DATA, stats: () => buildStats(), shutdown, close };
}


const isMain = !IS_SEA && !!SELF_FILE && !!process.argv[1] && path.resolve(process.argv[1]) === path.resolve(SELF_FILE);
if (isMain) {
  startServer({ argv: process.argv.slice(2) }).catch((e) => {
    console.error('FWArmy 启动失败：', e && e.stack || e);
    process.exit(1);
  });
}
