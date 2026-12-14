










import crypto from 'node:crypto';

export const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';


export const WS_CLOSE = {
  NORMAL: 1000,
  GOING_AWAY: 1001,
  PROTOCOL_ERROR: 1002,
  POLICY: 1008,
  TOO_LARGE: 1009,
  INTERNAL: 1011,
  SERVICE_RESTART: 1012,
  AGENT_UNAVAILABLE: 4001, 
  TUNNEL_LIMIT: 4002,
  REVOKED: 4003,
  UPDATING: 4004,
  IDLE_TIMEOUT: 4005,
  RATE_LIMITED: 4006,
  BANDWIDTH_LIMIT: 4007,
  TTL_EXPIRED: 4008,
  AGENT_REPLACED: 4009,
  FRAME_TOO_LARGE: 4010,
};

export function wsAcceptKey(secWebSocketKey) {
  return crypto.createHash('sha1').update(String(secWebSocketKey) + WS_GUID).digest('base64');
}


export function isWsUpgrade(req) {
  const h = req.headers || {};
  if (String(h.upgrade || '').trim().toLowerCase() !== 'websocket') return false;
  if (!/\bupgrade\b/i.test(String(h.connection || ''))) return false;
  if (String(h['sec-websocket-version'] || '') !== '13') return false;
  const k = String(h['sec-websocket-key'] || '');
  if (!/^[A-Za-z0-9+/]{22}==?$/.test(k)) return false;
  return true;
}














export function writeHandshake(socket, req) {
  const key = String(req.headers['sec-websocket-key']);
  const head = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${wsAcceptKey(key)}`,
    '\r\n',
  ].join('\r\n');
  socket.write(head);
}



const OP_CONT = 0x0, OP_TEXT = 0x1, OP_BIN = 0x2, OP_CLOSE = 0x8, OP_PING = 0x9, OP_PONG = 0xa;


export function encodeFrame(opcode, payload) {
  const data = payload || Buffer.alloc(0);
  const len = data.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | opcode; 
  return Buffer.concat([header, data]);
}

export function encodeClose(code, reason) {
  const r = Buffer.from(String(reason || '').slice(0, 120), 'utf8').subarray(0, 123);
  const b = Buffer.alloc(2 + r.length);
  b.writeUInt16BE(code, 0);
  r.copy(b, 2);
  return encodeFrame(OP_CLOSE, b);
}









export class WsParser {
  constructor({ maxMessageBytes = 256 * 1024, requireMasked = true } = {}) {
    this.buf = Buffer.alloc(0);
    this.maxMessageBytes = maxMessageBytes;
    this.requireMasked = requireMasked;
    this.fragOpcode = 0;
    this.fragParts = [];
    this.fragBytes = 0;
    this.closed = false; 
  }

  feed(chunk) {
    
    
    if (this.closed) return [];
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : Buffer.from(chunk);
    const out = [];
    for (;;) {
      if (this.buf.length < 2) break;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (rsv !== 0) { out.push({ type: 'error', reason: 'rsv-bits-set' }); return out; }
      if (len === 126) {
        if (this.buf.length < off + 2) break;
        len = this.buf.readUInt16BE(off); off += 2;
      } else if (len === 127) {
        if (this.buf.length < off + 8) break;
        const big = this.buf.readBigUInt64BE(off); off += 8;
        if (big > BigInt(this.maxMessageBytes)) { out.push({ type: 'error', reason: 'frame-too-large' }); return out; }
        len = Number(big);
      }
      if (len > this.maxMessageBytes) { out.push({ type: 'error', reason: 'frame-too-large' }); return out; }
      let maskKey = null;
      if (masked) {
        if (this.buf.length < off + 4) break;
        maskKey = this.buf.subarray(off, off + 4); off += 4;
      } else if (this.requireMasked) {
        out.push({ type: 'error', reason: 'client-frame-not-masked' }); return out;
      }
      if (this.buf.length < off + len) break; 
      let payload = this.buf.subarray(off, off + len);
      if (masked && maskKey) {
        const un = Buffer.alloc(len);
        for (let i = 0; i < len; i++) un[i] = payload[i] ^ maskKey[i & 3];
        payload = un;
      } else {
        payload = Buffer.from(payload); 
      }
      this.buf = this.buf.subarray(off + len);

      if (opcode === OP_CLOSE) {
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
        this.closed = true;
        this.buf = Buffer.alloc(0);
        out.push({ type: 'close', code, reason: payload.length > 2 ? payload.subarray(2).toString('utf8') : '' });
        return out; 
      }
      if (opcode === OP_PING) { out.push({ type: 'ping', data: payload }); continue; }
      if (opcode === OP_PONG) { out.push({ type: 'pong', data: payload }); continue; }

      if (opcode === OP_CONT) {
        if (!this.fragOpcode) { out.push({ type: 'error', reason: 'unexpected-continuation' }); return out; }
        this.fragParts.push(payload);
        this.fragBytes += payload.length;
        if (this.fragBytes > this.maxMessageBytes) { out.push({ type: 'error', reason: 'message-too-large' }); return out; }
        if (fin) {
          const data = Buffer.concat(this.fragParts);
          const op = this.fragOpcode;
          this.fragOpcode = 0; this.fragParts = []; this.fragBytes = 0;
          out.push({ type: 'message', opcode: op, data });
        }
        continue;
      }
      if (opcode === OP_TEXT || opcode === OP_BIN) {
        if (this.fragOpcode) { out.push({ type: 'error', reason: 'fragment-interrupted' }); return out; }
        if (fin) { out.push({ type: 'message', opcode, data: payload }); continue; }
        this.fragOpcode = opcode;
        this.fragParts = [payload];
        this.fragBytes = payload.length;
        continue;
      }
      out.push({ type: 'error', reason: 'unknown-opcode:' + opcode });
      return out;
    }
    
    if (this.buf.length > this.maxMessageBytes * 8) out.push({ type: 'error', reason: 'buffer-overflow' });
    return out;
  }
}





export class WsConn {
  constructor(socket, { maxMessageBytes = 256 * 1024, idleMs = 120_000, label = '' } = {}) {
    this.socket = socket;
    this.label = label;
    this.parser = new WsParser({ maxMessageBytes, requireMasked: true });
    this.maxMessageBytes = maxMessageBytes;
    this.idleMs = idleMs;
    this.closed = false;
    this.closeCode = 0;
    this.closeReason = '';
    this.bytesIn = 0;
    this.bytesOut = 0;
    this.framesIn = 0;
    this.framesOut = 0;
    this.lastActivity = Date.now();
    this.remoteAddress = String(socket.remoteAddress || '');
    this.onMessage = null;
    this.onClose = null;
    this.onError = null;
    this.onBytes = null; 

    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('error', (e) => this._fail(e));
    socket.on('close', () => this._emitClose(1006, 'socket-closed'));
    if (idleMs > 0) {
      this.idleTimer = setInterval(() => {
        if (Date.now() - this.lastActivity > idleMs) this.close(WS_CLOSE.IDLE_TIMEOUT, 'idle-timeout');
      }, Math.min(30_000, idleMs));
      this.idleTimer.unref();
    }
  }

  _touch() { this.lastActivity = Date.now(); }

  _onData(chunk) {
    
    if (this.closed) return;
    this._touch();
    this.bytesIn += chunk.length;
    if (this.onBytes) this.onBytes('in', chunk.length);
    let events;
    try { events = this.parser.feed(chunk); } catch (e) { this._fail(e); return; }
    for (const ev of events) {
      if (ev.type === 'message') {
        this.framesIn++;
        if (this.onMessage) {
          try { this.onMessage(ev.data, ev.opcode === OP_TEXT); } catch (e) { this._fail(e); return; }
        }
      } else if (ev.type === 'ping') {
        this._raw(encodeFrame(OP_PONG, ev.data));
      } else if (ev.type === 'pong') {
        
      } else if (ev.type === 'close') {
        
        if (!this.closed) this._raw(encodeClose(ev.code >= 3000 ? WS_CLOSE.NORMAL : ev.code, ''));
        this._emitClose(ev.code, ev.reason);
        
        try { this.socket.end(); } catch {  }
        const t = setTimeout(() => { try { this.socket.destroy(); } catch {  } }, 1000);
        if (t.unref) t.unref();
        return;
      } else if (ev.type === 'error') {
        this.close(ev.reason === 'frame-too-large' || ev.reason === 'message-too-large'
          ? WS_CLOSE.FRAME_TOO_LARGE : WS_CLOSE.PROTOCOL_ERROR, ev.reason);
        return;
      }
    }
  }

  _fail(e) {
    if (this.onError) { try { this.onError(e); } catch {  } }
    this._emitClose(WS_CLOSE.INTERNAL, 'socket-error');
  }

  _raw(buf) {
    if (this.closed || this.socket.destroyed) return false;
    try {
      this.socket.write(buf);
      this.bytesOut += buf.length;
      if (this.onBytes) this.onBytes('out', buf.length);
      return true;
    } catch { this._emitClose(WS_CLOSE.INTERNAL, 'write-failed'); return false; }
  }

  send(data) {
    if (this.closed) return false;
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    if (buf.length > this.maxMessageBytes) { this.close(WS_CLOSE.FRAME_TOO_LARGE, 'frame-too-large'); return false; }
    this.framesOut++;
    return this._raw(encodeFrame(Buffer.isBuffer(data) ? OP_BIN : OP_TEXT, buf));
  }

  sendBinary(buf) {
    if (this.closed) return false;
    if (buf.length > this.maxMessageBytes) { this.close(WS_CLOSE.FRAME_TOO_LARGE, 'frame-too-large'); return false; }
    this.framesOut++;
    return this._raw(encodeFrame(OP_BIN, buf));
  }

  ping(payload = Buffer.alloc(0)) { return this._raw(encodeFrame(OP_PING, payload)); }

  close(code = WS_CLOSE.NORMAL, reason = '') {
    if (this.closed) return;
    this.closeCode = code;
    this.closeReason = reason;
    
    
    this._raw(encodeClose(code, reason));
    this.closed = true;
    try { this.socket.end(); } catch {  }
    
    const t = setTimeout(() => { try { this.socket.destroy(); } catch {  } }, 3000);
    t.unref();
    this._emitClose(code, reason);
  }

  destroy() {
    if (this.closed) return;
    this.closed = true;
    try { this.socket.destroy(); } catch {  }
    this._emitClose(WS_CLOSE.GOING_AWAY, 'destroyed');
  }

  _emitClose(code, reason) {
    if (this._closeEmitted) return;
    this._closeEmitted = true;
    this.closed = true;
    if (this.idleTimer) { clearInterval(this.idleTimer); this.idleTimer = null; }
    if (this.onClose) { try { this.onClose(code, reason); } catch {  } }
  }
}
