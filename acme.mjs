














import crypto from 'node:crypto';

export const ACME_LETSENCRYPT_PROD = 'https://acme-v02.api.letsencrypt.org/directory';

export const ACME_USER_AGENT = 'FWArmy-ACME/1.0';
export const ACME_LETSENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';
export const ACME_GOOGLE_PROD = 'https://dv.acme-v02.api.pki.goog/directory';

const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();



function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTlv(tag, content) {
  const c = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), derLen(c.length), c]);
}
function derSeq(...items) { return derTlv(0x30, Buffer.concat(items)); }
function derSet(...items) { return derTlv(0x31, Buffer.concat(items)); }
function derInt(v) {
  if (Buffer.isBuffer(v)) {
    
    const need = v[0] & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : v;
    return derTlv(0x02, need);
  }
  const n = Number(v);
  const bytes = [];
  let x = n === 0 ? 0 : n;
  while (x > 0) { bytes.unshift(x & 0xff); x = Math.floor(x / 256); }
  const buf = Buffer.from(bytes.length ? bytes : [0]);
  return derInt(buf);
}
function derOid(oid) {
  const parts = String(oid).split('.').map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) {
    let v = p; const stack = [];
    do { stack.unshift(v & 0x7f); v = Math.floor(v / 128); } while (v > 0);
    for (let i = 0; i < stack.length - 1; i++) stack[i] |= 0x80;
    out.push(...stack);
  }
  return derTlv(0x06, Buffer.from(out));
}
function derUtf8(s) { return derTlv(0x0c, Buffer.from(String(s), 'utf8')); }
function derBits(buf) { return derTlv(0x03, Buffer.concat([Buffer.from([0]), buf])); }
function derCtx(n, content) { return derTlv(0xa0 | n, content); }
function derName(cn) {
  
  return derSeq(derSet(derSeq(derOid('2.5.4.3'), derUtf8(cn))));
}





export function buildCsr({ privateKey, commonName, dnsNames }) {
  const spki = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const sanItems = dnsNames.map((d) => derTlv(0x82, Buffer.from(String(d), 'utf8')));
  
  const extensions = derSeq(
    derSeq(derOid('2.5.29.17'), derTlv(0x04, derSeq(...sanItems))), 
  );
  
  const attribute = derSeq(derOid('1.2.840.113549.1.9.14'), derSet(extensions));
  
  const attrs = derTlv(0xa0, attribute);
  const cri = derSeq(derInt(0), derName(commonName), spki, attrs);
  const alg = derSeq(derOid('1.2.840.10045.4.3.2')); 
  const sig = crypto.sign('sha256', cri, privateKey);
  return derSeq(cri, alg, derBits(sig));
}



function ecPubJwk(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}


export function jwkThumbprint(jwk) {
  const canon = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
  return b64u(sha256(Buffer.from(canon, 'utf8')));
}

function signJws({ privateKey, url, nonce, kid, payload }) {
  const jwk = ecPubJwk(crypto.createPublicKey(privateKey));
  const protectedObj = { alg: 'ES256', nonce, url };
  if (kid) protectedObj.kid = kid; else protectedObj.jwk = jwk;
  const protectedB64 = b64u(Buffer.from(JSON.stringify(protectedObj), 'utf8'));
  
  const payloadB64 = payload === '' ? '' : b64u(Buffer.from(JSON.stringify(payload), 'utf8'));
  const signingInput = `${protectedB64}.${payloadB64}`;
  const sig = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return { protected: protectedB64, payload: payloadB64, signature: b64u(sig) };
}








export const DNS_PROVIDERS = {
  duckdns: {
    label: 'DuckDNS（免费子域，推荐给没有域名的用户）',
    async setTxt(record, value, cred, fetchImpl) {
      const token = cred.token || cred.apiToken || '';
      if (!token) throw new Error('duckdns 需要 token');
      
      const domain = record.replace(/^_acme-challenge\./, '');
      const url = `https://www.duckdns.org/update?domains=${encodeURIComponent(domain)}&txt=${encodeURIComponent(value)}&token=${encodeURIComponent(token)}`;
      const r = await fetchImpl(url, { method: 'GET', signal: AbortSignal.timeout(20_000) });
      const text = await r.text();
      if (!/^OK/i.test(text.trim())) throw new Error('duckdns 返回 ' + text.trim().slice(0, 80));
    },
    async clearTxt(record, value, cred, fetchImpl) {
      const token = cred.token || cred.apiToken || '';
      const domain = record.replace(/^_acme-challenge\./, '');
      const url = `https://www.duckdns.org/update?domains=${encodeURIComponent(domain)}&txt=&clear=true&token=${encodeURIComponent(token)}`;
      try { await fetchImpl(url, { method: 'GET', signal: AbortSignal.timeout(20_000) }); } catch {  }
    },
  },
  cloudflare: {
    label: 'Cloudflare DNS（API Token，需 Zone.DNS 编辑权限）',
    async _zoneId(domain, cred, fetchImpl) {
      const bare = domain.replace(/^_acme-challenge\./, '');
      const parts = bare.split('.');
      for (let i = 0; i < parts.length - 1; i++) {
        const zone = parts.slice(i).join('.');
        const r = await fetchImpl(`https://api.cloudflare.com/client/v4/zones?name=${encodeURIComponent(zone)}`, {
          headers: { authorization: `Bearer ${cred.apiToken}`, 'content-type': 'application/json' },
          signal: AbortSignal.timeout(20_000),
        });
        const j = await r.json();
        if (j && j.success && j.result && j.result[0]) return { zoneId: j.result[0].id, name: bare };
      }
      throw new Error('cloudflare 找不到 zone：' + bare);
    },
    async setTxt(record, value, cred, fetchImpl) {
      if (!cred.apiToken) throw new Error('cloudflare 需要 apiToken');
      const { zoneId, name } = await DNS_PROVIDERS.cloudflare._zoneId(record, cred, fetchImpl);
      const r = await fetchImpl(`https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records`, {
        method: 'POST',
        headers: { authorization: `Bearer ${cred.apiToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ type: 'TXT', name, content: value, ttl: 120 }),
        signal: AbortSignal.timeout(20_000),
      });
      const j = await r.json();
      if (!j || !j.success) throw new Error('cloudflare 写 TXT 失败：' + JSON.stringify(j && j.errors).slice(0, 200));
    },
    async clearTxt(record, value, cred, fetchImpl) {
      try {
        const { zoneId, name } = await DNS_PROVIDERS.cloudflare._zoneId(record, cred, fetchImpl);
        const r = await fetchImpl(`https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records?name=${encodeURIComponent(name)}&type=TXT`, {
          headers: { authorization: `Bearer ${cred.apiToken}`, 'content-type': 'application/json' },
          signal: AbortSignal.timeout(20_000),
        });
        const j = await r.json();
        for (const rec of (j && j.result) || []) {
          await fetchImpl(`https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records/${rec.id}`, {
            method: 'DELETE', headers: { authorization: `Bearer ${cred.apiToken}` }, signal: AbortSignal.timeout(20_000),
          });
        }
      } catch {  }
    },
  },
  webhook: {
    label: '通用 Webhook（自备一个能写 TXT 记录的 HTTP 端点，覆盖其余所有 DNS 服务商）',
    async setTxt(record, value, cred, fetchImpl) {
      if (!cred.url) throw new Error('webhook 需要 url');
      const r = await fetchImpl(cred.url, {
        method: cred.method || 'POST',
        headers: { 'content-type': 'application/json', ...(cred.token ? { authorization: `Bearer ${cred.token}` } : {}) },
        body: JSON.stringify({ action: 'set', record, value, domain: cred.domain || '' }),
        signal: AbortSignal.timeout(30_000),
      });
      if (!r.ok) throw new Error('webhook 返回 HTTP ' + r.status);
    },
    async clearTxt(record, value, cred, fetchImpl) {
      if (!cred.url) return;
      try {
        await fetchImpl(cred.url, {
          method: cred.method || 'POST',
          headers: { 'content-type': 'application/json', ...(cred.token ? { authorization: `Bearer ${cred.token}` } : {}) },
          body: JSON.stringify({ action: 'clear', record, value, domain: cred.domain || '' }),
          signal: AbortSignal.timeout(30_000),
        });
      } catch {  }
    },
  },
};



export class AcmeClient {
  







  constructor(o = {}) {
    this.directoryUrl = o.directoryUrl || ACME_LETSENCRYPT_PROD;
    this.accountKey = crypto.createPrivateKey(o.accountKeyPem);
    this.email = o.email || '';
    this.fetchImpl = o.fetchImpl || ((url, init) => fetch(url, { redirect: 'manual', ...init }));
    this.log = o.log || (() => {});
    this.sleep = o.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.now = o.now || (() => Date.now());
    this.httpChallengeStore = o.httpChallengeStore || null;
    this.dnsProvider = o.dnsProvider ? DNS_PROVIDERS[o.dnsProvider] : null;
    this.dnsProviderName = o.dnsProvider || '';
    this.dnsCredential = o.dnsCredential || {};
    this.pollIntervalMs = o.pollIntervalMs || 3000;
    this.pollTimeoutMs = o.pollTimeoutMs || 120_000;
    this.propagateMs = o.propagateMs ?? 15_000;
    this.directory = null;
    this.nonce = '';
    this.accountUrl = '';
  }

  async _req(url, init = {}) {
    
    
    const headers = { 'user-agent': ACME_USER_AGENT, ...(init.headers || {}) };
    const r = await this.fetchImpl(url, { ...init, headers });
    const n = r.headers.get('replay-nonce');
    if (n) this.nonce = n;
    return r;
  }

  async _json(url) {
    const r = await this._req(url);
    const text = await r.text();
    let j = null; try { j = JSON.parse(text); } catch {  }
    if (!r.ok) throw new Error(`ACME ${url} → HTTP ${r.status}${j && j.detail ? '：' + j.detail : ''}`);
    return { status: r.status, headers: r.headers, body: j, location: r.headers.get('location') || '' };
  }

  async _signed(url, payload, { useKid = true } = {}) {
    
    
    
    for (let attempt = 0; attempt < 3; attempt++) {
      if (!this.nonce) await this.newNonce();
      const body = signJws({ privateKey: this.accountKey, url, nonce: this.nonce, kid: useKid && this.accountUrl ? this.accountUrl : undefined, payload });
      const r = await this._req(url, {
        method: 'POST',
        headers: { 'content-type': 'application/jose+json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(30_000),
      });
      const text = await r.text();
      let j = null; try { j = JSON.parse(text); } catch {  }
      if (r.ok) return { status: r.status, body: j, location: r.headers.get('location') || '' };
      const detail = j && j.detail ? j.detail : text.slice(0, 200);
      const isBadNonce = r.status === 400 && /badNonce/i.test(String((j && j.type) || '') + ' ' + detail);
      if (isBadNonce && attempt < 2) { this.nonce = null; await this.newNonce(); continue; }
      const err = new Error(`ACME 请求失败 ${url} → HTTP ${r.status}：${detail}`);
      err.status = r.status; err.detail = detail; err.body = j;
      throw err;
    }
    throw new Error(`ACME 请求失败 ${url}：badNonce 重试耗尽`);
  }

  async loadDirectory() {
    if (this.directory) return this.directory;
    const { body } = await this._json(this.directoryUrl);
    if (!body || !body.newNonce || !body.newAccount || !body.newOrder) throw new Error('ACME 目录缺少必要字段');
    this.directory = body;
    return body;
  }

  async newNonce() {
    const dir = await this.loadDirectory();
    await this._req(dir.newNonce, { method: 'HEAD', signal: AbortSignal.timeout(15_000) });
    if (!this.nonce) throw new Error('ACME 服务器没有返回 Replay-Nonce');
  }

  
  async ensureAccount() {
    const dir = await this.loadDirectory();
    await this.newNonce();
    const payload = { termsOfServiceAgreed: true, ...(this.email ? { contact: [`mailto:${this.email}`] } : {}) };
    
    try {
      const r = await this._signed(dir.newAccount, { ...payload, onlyReturnExisting: true }, { useKid: false });
      this.accountUrl = r.location;
      return { accountUrl: this.accountUrl, created: false };
    } catch (e) {
      if (e.status !== 400 || !/accountDoesNotExist/.test(String(e.detail || ''))) {
        
        this.log('WARN', '[acme] 复用账户失败，改为新建：' + String(e.message).slice(0, 160));
      }
    }
    const r2 = await this._signed(dir.newAccount, payload, { useKid: false });
    this.accountUrl = r2.location;
    if (!this.accountUrl) throw new Error('ACME 新建账户没有返回 Location');
    return { accountUrl: this.accountUrl, created: true };
  }

  _pickChallenge(auth) {
    const list = Array.isArray(auth.challenges) ? auth.challenges : [];
    const wantDns = this.dnsProviderName === 'dns-01' || !!this.dnsProvider;
    const preferred = wantDns ? 'dns-01' : 'http-01';
    return list.find((c) => c.type === preferred) || list.find((c) => c.type === 'http-01' && this.httpChallengeStore) || list.find((c) => c.type === 'dns-01' && this.dnsProvider) || null;
  }

  async _thumbprint() {
    const jwk = ecPubJwk(crypto.createPublicKey(this.accountKey));
    return jwkThumbprint(jwk);
  }

  async _solveChallenge(challenge, identifier) {
    const keyAuth = `${challenge.token}.${await this._thumbprint()}`;
    if (challenge.type === 'http-01') {
      if (!this.httpChallengeStore) throw new Error('http-01 需要 httpChallengeStore（TCP 80 上的 /.well-known/acme-challenge/）');
      this.httpChallengeStore.set(challenge.token, keyAuth);
      try {
        await this._respondAndPoll(challenge);
      } finally { this.httpChallengeStore.del(challenge.token); }
      return;
    }
    if (challenge.type === 'dns-01') {
      if (!this.dnsProvider) throw new Error('dns-01 需要配置 dnsProvider');
      const record = `_acme-challenge.${identifier}`;
      const value = b64u(sha256(Buffer.from(keyAuth, 'utf8')));
      await this.dnsProvider.setTxt(record, value, this.dnsCredential, this.fetchImpl);
      this.log('INFO', `[acme] 已写入 TXT ${record}，等待 DNS 传播 ${Math.round(this.propagateMs / 1000)}s`);
      try {
        await this.sleep(this.propagateMs);
        await this._respondAndPoll(challenge);
      } finally { await this.dnsProvider.clearTxt(record, value, this.dnsCredential, this.fetchImpl); }
      return;
    }
    throw new Error('不支持的挑战类型：' + challenge.type);
  }

  async _respondAndPoll(challenge) {
    const res = await this._signed(challenge.url, {});
    let cur = res.body;
    const t0 = this.now();
    while (cur && ['pending', 'processing'].includes(cur.status)) {
      if (this.now() - t0 > this.pollTimeoutMs) throw new Error('挑战验证超时（' + Math.round(this.pollTimeoutMs / 1000) + 's）');
      await this.sleep(this.pollIntervalMs);
      const p = await this._signed(challenge.url, '');
      cur = p.body;
    }
    if (!cur || cur.status !== 'valid') {
      const detail = cur && cur.error ? (cur.error.detail || cur.error.type) : '未知原因';
      throw new Error(`挑战验证失败（${cur ? cur.status : 'no-response'}）：${detail}`);
    }
  }

  



  async issueCertificate({ domain, altNames = [], certKeyPem }) {
    const dir = await this.loadDirectory();
    if (!this.accountUrl) await this.ensureAccount();
    const names = [...new Set([domain, ...altNames].filter(Boolean))];
    if (!names.length) throw new Error('缺少域名');

    const orderRes = await this._signed(dir.newOrder, { identifiers: names.map((d) => ({ type: 'dns', value: d })) });
    const orderUrl = orderRes.location;
    let order = orderRes.body;
    if (!order || !Array.isArray(order.authorizations)) throw new Error('ACME newOrder 响应异常');
    this.log('INFO', `[acme] 订单已创建：${names.join(', ')}（${order.authorizations.length} 个授权）`);

    for (const authUrl of order.authorizations) {
      const { body: auth } = await this._signed(authUrl, '');
      if (auth.status === 'valid') continue;
      const identifier = (auth.identifier && auth.identifier.value) || names[0];
      const challenge = this._pickChallenge(auth);
      if (!challenge) throw new Error(`域名 ${identifier} 没有可用的挑战类型（需 http-01 或 dns-01）`);
      await this._solveChallenge(challenge, identifier);
    }

    const certKey = crypto.createPrivateKey(certKeyPem);
    const csrDer = buildCsr({ privateKey: certKey, commonName: names[0], dnsNames: names });
    const fin = await this._signed(order.finalize, { csr: b64u(csrDer) });
    let cur = fin.body;
    const t0 = this.now();
    while (cur && ['pending', 'processing', 'ready'].includes(cur.status)) {
      if (this.now() - t0 > this.pollTimeoutMs) throw new Error('订单签发超时');
      await this.sleep(this.pollIntervalMs);
      const p = await this._signed(orderUrl, '');
      cur = p.body;
    }
    if (!cur || cur.status !== 'valid' || !cur.certificate) {
      throw new Error(`订单未签发成功（${cur ? cur.status : 'no-response'}）${cur && cur.error ? '：' + (cur.error.detail || cur.error.type) : ''}`);
    }
    const certRes = await this._signed(cur.certificate, '');
    const pem = typeof certRes.body === 'string' ? certRes.body : await this._downloadText(cur.certificate);
    if (!pem || !pem.includes('BEGIN CERTIFICATE')) throw new Error('下载证书失败：响应不是 PEM');
    const leaf = pem.split('-----END CERTIFICATE-----')[0] + '-----END CERTIFICATE-----\n';
    let notAfter = 0;
    try { notAfter = new crypto.X509Certificate(leaf).validTo ? new Date(new crypto.X509Certificate(leaf).validTo).getTime() : 0; } catch {  }
    this.log('INFO', '[acme] 证书签发成功');
    return { certPem: pem, leafPem: leaf, chainPem: pem, orderUrl, notAfter };
  }

  async _downloadText(url) {
    
    
    
    for (let attempt = 0; attempt < 3; attempt++) {
      if (!this.nonce) await this.newNonce();
      const r = await this._req(url, {
        method: 'POST',
        headers: { 'content-type': 'application/jose+json', accept: 'application/pem-certificate-chain' },
        body: JSON.stringify(signJws({ privateKey: this.accountKey, url, nonce: this.nonce, kid: this.accountUrl, payload: '' })),
        signal: AbortSignal.timeout(30_000),
      });
      const t = await r.text();
      const n = r.headers.get('replay-nonce'); if (n) this.nonce = n;
      if (r.ok) return t;
      let j = null; try { j = JSON.parse(t); } catch {  }
      const detail = j && j.detail ? j.detail : t.slice(0, 200);
      const isBadNonce = r.status === 400 && /badNonce/i.test(String((j && j.type) || '') + ' ' + detail);
      if (isBadNonce && attempt < 2) { this.nonce = null; await this.newNonce(); continue; }
      const err = new Error(`下载证书失败 HTTP ${r.status}：${detail}`);
      err.status = r.status; err.detail = detail;
      throw err;
    }
    throw new Error('下载证书失败：badNonce 重试耗尽');
  }
}



export function newAccountKeyPem() {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return privateKey.export({ type: 'pkcs8', format: 'pem' });
}

export function newCertKeyPem() {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return privateKey.export({ type: 'pkcs8', format: 'pem' });
}






export class AcmeManager {
  







  constructor(o = {}) {
    this.cfg = o.cfg || (() => ({}));
    this.load = o.load || (() => null);
    this.save = o.save || (() => true);
    this.httpChallengeStore = o.httpChallengeStore || null;
    this.log = o.log || (() => {});
    this.now = o.now || (() => Date.now());
    this.sleep = o.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.fetchImpl = o.fetchImpl;
    this.onCert = o.onCert || (() => {});
    this.state = { lastAttemptAt: 0, lastSuccessAt: 0, lastError: '', notAfter: 0, fingerprint: '', renewals: 0, inProgress: false };
    this.timer = null;
  }

  
  restore() {
    const certPem = this.load('acme.cert.pem');
    
    
    const keyPem = this.load('acme.certkey.pem');
    if (!certPem || !keyPem) return null;
    try {
      const leaf = certPem.split('-----END CERTIFICATE-----')[0] + '-----END CERTIFICATE-----\n';
      const x = new crypto.X509Certificate(leaf);
      const der = Buffer.from(x.raw);
      this.state.notAfter = new Date(x.validTo).getTime();
      this.state.fingerprint = crypto.createHash('sha256').update(der).digest('hex');
      return { certPem, keyPem, fingerprint: this.state.fingerprint, notAfter: this.state.notAfter, source: 'acme' };
    } catch (e) {
      this.state.lastError = '已保存的 ACME 证书无法解析：' + String((e && e.message) || e).slice(0, 120);
      this.log('WARN', '[acme] ' + this.state.lastError);
      return null;
    }
  }

  accountKeyPem() {
    let k = this.load('acme.account.pem');
    if (!k) {
      k = newAccountKeyPem();
      if (!this.save('acme.account.pem', k)) this.log('WARN', '[acme] 账户私钥保存失败（本次仍可用，重启后会新建账户）');
    }
    return k;
  }

  certKeyPem() {
    let k = this.load('acme.certkey.pem');
    if (!k) {
      k = newCertKeyPem();
      if (!this.save('acme.certkey.pem', k)) throw new Error('证书私钥保存失败，拒绝继续（避免签发后丢失私钥）');
    }
    return k;
  }

  
  needsRenewal() {
    const days = Number(this.cfg().renewDaysBefore) > 0 ? Number(this.cfg().renewDaysBefore) : 30;
    if (!this.state.notAfter) return true;
    return (this.state.notAfter - this.now()) < days * 86400_000;
  }

  
  async renew() {
    if (this.state.inProgress) return { ok: false, error: 'already-in-progress' };
    const c = this.cfg();
    if (!c.domain) { this.state.lastError = 'acme 模式需要填写域名'; return { ok: false, error: this.state.lastError }; }
    this.state.inProgress = true;
    this.state.lastAttemptAt = this.now();
    try {
      const client = new AcmeClient({
        directoryUrl: c.directoryUrl || ACME_LETSENCRYPT_PROD,
        accountKeyPem: this.accountKeyPem(),
        email: c.email || '',
        fetchImpl: this.fetchImpl,
        log: this.log,
        now: this.now,
        sleep: this.sleep,
        httpChallengeStore: this.httpChallengeStore,
        dnsProvider: c.challenge === 'dns-01' ? (c.dnsProvider || '') : '',
        dnsCredential: c.dnsCredential || {},
      });
      const r = await client.issueCertificate({ domain: c.domain, altNames: c.altNames || [], certKeyPem: this.certKeyPem() });
      if (!this.save('acme.cert.pem', r.certPem)) throw new Error('证书保存失败（persist-failed）');
      const leaf = r.leafPem;
      const x = new crypto.X509Certificate(leaf);
      const fingerprint = crypto.createHash('sha256').update(Buffer.from(x.raw)).digest('hex');
      this.state.notAfter = new Date(x.validTo).getTime();
      this.state.fingerprint = fingerprint;
      this.state.lastSuccessAt = this.now();
      this.state.lastError = '';
      this.state.renewals += 1;
      this.log('INFO', `[acme] 证书已更新，指纹 ${fingerprint.slice(0, 16)}…，有效期至 ${new Date(this.state.notAfter).toISOString()}`);
      this.onCert({ certPem: r.certPem, keyPem: this.certKeyPem(), fingerprint, notAfter: this.state.notAfter, source: 'acme' });
      return { ok: true, fingerprint, notAfter: this.state.notAfter };
    } catch (e) {
      this.state.lastError = String((e && e.message) || e).slice(0, 300);
      this.log('ERROR', '[acme] 签发/续期失败（继续使用现有证书，不中断服务）：' + this.state.lastError);
      return { ok: false, error: this.state.lastError };
    } finally {
      this.state.inProgress = false;
    }
  }

  
  startScheduler(intervalMs = 12 * 3600_000) {
    this.stopScheduler();
    this.timer = setInterval(() => {
      if (this.needsRenewal()) void this.renew();
    }, intervalMs);
    this.timer.unref();
    return this.timer;
  }

  stopScheduler() { if (this.timer) { clearInterval(this.timer); this.timer = null; } }

  view() {
    const c = this.cfg();
    return {
      mode: 'acme',
      domain: c.domain || '',
      challenge: c.challenge || 'http-01',
      dnsProvider: c.challenge === 'dns-01' ? (c.dnsProvider || '') : '',
      renewDaysBefore: Number(c.renewDaysBefore) || 30,
      notAfter: this.state.notAfter,
      fingerprint: this.state.fingerprint,
      lastAttemptAt: this.state.lastAttemptAt,
      lastSuccessAt: this.state.lastSuccessAt,
      lastError: this.state.lastError,
      renewals: this.state.renewals,
      inProgress: this.state.inProgress,
      needsRenewal: this.needsRenewal(),
      daysRemaining: this.state.notAfter ? Math.max(0, Math.round((this.state.notAfter - this.now()) / 86400_000)) : 0,
    };
  }
}


export function createHttpChallengeStore() {
  const m = new Map();
  return {
    set(token, value) { m.set(String(token), { value: String(value), at: Date.now() }); if (m.size > 64) { const k = m.keys().next().value; if (k) m.delete(k); } },
    get(token) { const e = m.get(String(token)); return e ? e.value : ''; },
    del(token) { m.delete(String(token)); },
    size() { return m.size; },
  };
}
