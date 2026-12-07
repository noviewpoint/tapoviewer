#!/usr/bin/env node
/**
 * tapo_cloud_view.js - minimal Tapo cloud-relay live viewer (video only).
 *
 * Works like the official app / Topo: logs in to the TP-Link cloud, asks for a
 * stream relay for one camera, and reads the MPEG-TS video from the relay.
 *
 * With no arguments it serves a page on 127.0.0.1. You log in in the browser.
 * The page opens a WebSocket back to this process, and this process pushes the
 * MPEG-TS bytes down that socket. The browser plays them. A browser cannot
 * accept a connection that Node dials, so the page is the side that connects.
 *
 * Needs: Node.js 18+ and tapo-cloud-roots.pem next to this file. No npm packages.
 * ffplay is only used for the command-line viewer.
 *
 *   node tapo_cloud_view.js
 *   node tapo_cloud_view.js --port 8787
 *   node tapo_cloud_view.js --list
 *   node tapo_cloud_view.js --camera 0
 *   node tapo_cloud_view.js --camera 0 --sd --record clip.ts
 *
 * Protocol details are based on the MIT-licensed Topo project
 * (github.com/filirnd/topo). Unofficial: uses undocumented endpoints and the
 * Android app's client identifiers. Use a dedicated Tapo account (camera shared
 * to it) rather than your main one.
 */
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');
const readline = require('readline');
const tls = require('tls');
const { once } = require('events');
const { spawn } = require('child_process');
const { parseArgs } = require('util');

const APP_NAME = 'TP-Link_Tapo_Android';
const APP_VERSION = '3.21.114';
const LOGIN_URL = 'https://n-wap-gw.tplinkcloud.com';
const CIPC_URL = 'https://cipc.api.cloud';
// Client identifiers of the Tapo Android app (not your account credentials).
const ACCESS_KEY = '4d11b6b9d5ea4d19a829adbb9714b057';
const ACCESS_SECRET = '6ed7d97f3e73467f8a5bab90b577ba4c';
const BOUNDARY = Buffer.from('--device-stream-boundary--');
const CA_FILE = path.join(__dirname, 'tapo-cloud-roots.pem');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- helpers
function stateDir() {
  const root = process.platform === 'win32'
    ? (process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'))
    : (process.env.XDG_STATE_HOME || path.join(os.homedir(), '.local', 'state'));
  return path.join(root, 'tapo-cloud-view');
}

/** Stable per-install ID so the cloud can remember you passed MFA once. */
function terminalUuid() {
  const file = path.join(stateDir(), 'terminal_uuid');
  try {
    const v = fs.readFileSync(file, 'ascii').trim();
    if (v) return v;
  } catch (_) { /* first run */ }
  const v = crypto.randomUUID().replace(/-/g, '').toUpperCase();
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, v + '\n');
  } catch (_) { /* non-persistent is fine */ }
  return v;
}

/** Mozilla roots shipped with Node + the TP-Link roots (this app only). */
function caList() {
  return [...tls.rootCertificates, fs.readFileSync(CA_FILE, 'utf8')];
}

const codeOf = (d) => {
  if (d && typeof d === 'object') {
    for (const k of ['error_code', 'errorCode']) {
      if (k in d) { const n = parseInt(d[k], 10); return Number.isNaN(n) ? 1 : n; }
    }
  }
  return 0;
};
const resultOf = (r) => (r && typeof r.result === 'object' && r.result && !Array.isArray(r.result) ? r.result : {});

/** Request signature the Android app attaches to account-API calls. */
function signHeaders(body, endpoint, nonce) {
  const md5 = crypto.createHash('md5').update(body).digest('base64');
  const ts = '9999999999';
  nonce = nonce || crypto.randomUUID();
  const msg = [md5, ts, nonce, endpoint].join('\n');
  const sig = crypto.createHmac('sha1', ACCESS_SECRET).update(msg).digest('hex');
  return {
    'Content-Type': 'application/json; charset=UTF-8',
    'Content-MD5': md5,
    'X-Authorization': `Timestamp=${ts}, Nonce=${nonce}, AccessKey=${ACCESS_KEY}, Signature=${sig}`,
    'User-Agent': 'okhttp/3.12.13',
  };
}

// ----------------------------------------------------------------- prompts
function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => rl.question(question, (a) => { rl.close(); resolve(a); }));
}

/** Read a line without echo (like Python's getpass). */
function askHidden(question) {
  if (!process.stdin.isTTY) return ask(question); // piped input: cannot hide
  return new Promise((resolve) => {
    const stdin = process.stdin;
    process.stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let text = '';
    const done = () => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener('data', onData);
      process.stdout.write('\n');
      resolve(text);
    };
    const onData = (chunk) => {
      for (const c of chunk) {
        if (c === '\r' || c === '\n') return done();
        if (c === '\u0003') { process.stdout.write('\n'); process.exit(130); }
        if (c === '\u007f' || c === '\b') text = text.slice(0, -1);
        else text += c;
      }
    };
    stdin.on('data', onData);
  });
}

// ------------------------------------------------------------------- cloud
class Cloud {
  constructor() {
    this.ca = caList();
    this.token = '';
    this.tuuid = terminalUuid();
    this.cipcUrl = CIPC_URL;
  }

  /** POST bytes, return parsed JSON object (error bodies are parsed too). */
  post(url, body, headers) {
    return new Promise((resolve, reject) => {
      const req = https.request(url, {
        method: 'POST', ca: this.ca, timeout: 30000,
        headers: { ...headers, 'Content-Length': body.length },
      }, (res) => {
        const parts = [];
        res.on('data', (c) => parts.push(c));
        res.on('end', () => {
          try {
            const data = JSON.parse(Buffer.concat(parts).toString('utf8'));
            if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('shape');
            resolve(data);
          } catch (_) { reject(new Error('unexpected (non-JSON) response from cloud')); }
        });
      });
      req.on('timeout', () => req.destroy(new Error('cloud request timed out')));
      req.on('error', (e) => reject(new Error(`network error: ${e.message}`)));
      req.end(body);
    });
  }

  api(base, endpoint, payload, auth = false) {
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    let url = base.replace(/\/+$/, '') + endpoint;
    if (auth) url += '?' + new URLSearchParams({ token: this.token }).toString();
    return this.post(url, body, signHeaders(body, endpoint));
  }

  cipc(endpoint, payload, playerId) {
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    return this.post(this.cipcUrl.replace(/\/+$/, '') + endpoint, body, {
      'Authorization': this.token, // raw token, no prefix, for this service
      'Content-Type': 'application/json; charset=UTF-8',
      'User-Agent': `Tapo_APP/Linux/${APP_VERSION}_Android/Android ${os.release()}`,
      'X-Client-Id': playerId,
      'X-Source': 'tapo-app',
      'X-Brand': 'TPLINK',
      'X-Ca-Type': 'cloud-self',
      'X-Request-Signature': crypto.randomUUID().replace(/-/g, '').slice(0, 10),
    });
  }

  loginPayload(email, password) {
    return {
      appType: APP_NAME,
      appVersion: APP_VERSION,
      cloudPassword: password,
      cloudUserName: email,
      platform: `Android ${os.release()}`,
      refreshTokenNeeded: false,
      supportBindAccount: false,
      terminalMeta: '1',
      terminalName: 'tapo-cloud-view',
      terminalUUID: this.tuuid,
    };
  }

  /**
   * Log in. If the cloud wants MFA, returns { base, mfa } and does not set the
   * token yet. confirmHost is only asked when the regional host is not
   * *.tplinkcloud.com. Pass null to refuse that host.
   */
  async login(email, password, confirmHost) {
    const payload = this.loginPayload(email, password);
    let base = LOGIN_URL;
    let resp = await this.api(base, '/api/v2/account/login', payload);
    if (codeOf(resp) !== 0) throw new Error(`login rejected: code ${codeOf(resp)}`);
    let result = resultOf(resp);
    // Accounts in other regions are redirected to a regional server.
    if (codeOf(result) === -20212 && result.appServerUrl) {
      base = String(result.appServerUrl);
      const u = new URL(base);
      if (u.protocol !== 'https:') throw new Error('regional server is not HTTPS; refusing to send password');
      if (!u.hostname.endsWith('tplinkcloud.com')) {
        const ok = confirmHost ? await confirmHost(u.hostname) : false;
        if (!ok) throw new Error(`refusing to send password to ${u.hostname}`);
      }
      resp = await this.api(base, '/api/v2/account/login', payload);
      if (codeOf(resp) !== 0) throw new Error(`regional login rejected: code ${codeOf(resp)}`);
      result = resultOf(resp);
    }
    if (result.MFAProcessId) return { base, mfa: result };
    if (!result.token) throw new Error('login response has no token');
    this.token = String(result.token);
    return { base, mfa: null };
  }

  async sendMfa(base, email, password, choice) {
    const endpoint = choice === 1 ? '/api/v2/account/getPushVC4TerminalMFA'
      : '/api/v2/account/getEmailVC4TerminalMFA';
    const sent = await this.api(base, endpoint, {
      appType: APP_NAME, cloudPassword: password, cloudUserName: email, terminalUUID: this.tuuid,
    });
    if (codeOf(sent) !== 0 || codeOf(resultOf(sent)) !== 0) throw new Error('could not request MFA code');
  }

  async finishMfa(base, email, result, choice, code) {
    const checked = await this.api(base, '/api/v2/account/checkMFACodeAndLogin', {
      appType: APP_NAME, cloudUserName: email, code,
      MFAProcessId: String(result.MFAProcessId), MFAType: choice, terminalBindEnabled: true,
    });
    if (codeOf(checked) !== 0 || codeOf(resultOf(checked)) !== 0) throw new Error('MFA code rejected');
    const done = resultOf(checked);
    if (!done.token) throw new Error('login response has no token');
    this.token = String(done.token);
  }

  async mfa(base, email, password, result) {
    const supported = result.supportedMFATypes || [2];
    const choice = parseInt((await ask(`MFA method [${supported}] (2=email code, 1=Tapo app push) [2]: `)).trim() || '2', 10);
    await this.sendMfa(base, email, password, choice);
    const code = (await ask('MFA code: ')).trim();
    await this.finishMfa(base, email, result, choice, code);
  }

  async cameras(base) {
    const resp = await this.api(base, '/api/v2/common/getDeviceListByPage',
      { deviceTypeList: ['SMART.IPCAMERA'], index: 0, limit: 20 }, true);
    if (codeOf(resp) !== 0) throw new Error(`device list rejected: code ${codeOf(resp)}`);
    const list = resultOf(resp).deviceList;
    return Array.isArray(list) ? list : [];
  }

  async discoverCipc(base) {
    const resp = await this.api(base, '/api/v2/common/getAppServiceUrl',
      { serviceIds: ['cipc.api.cloud'] }, true);
    if (codeOf(resp) !== 0) throw new Error(`relay discovery rejected: code ${codeOf(resp)}`);
    const url = (resultOf(resp).serviceUrls || {})['cipc.api.cloud'];
    if (!url) throw new Error('relay service URL missing');
    this.cipcUrl = String(url).replace('http://', 'https://');
  }
}

// ------------------------------------------------------------ relay stream
/** Buffered async reader over the relay socket (pulls only when it needs data). */
class Reader {
  constructor(sock) {
    this.sock = sock;
    this.it = sock[Symbol.asyncIterator]();
    this.buf = Buffer.alloc(0);
  }

  async fill() {
    const { value, done } = await this.it.next();
    if (done) throw new Error('relay closed the connection');
    this.buf = Buffer.concat([this.buf, value]);
  }

  async until(sep) {
    const s = Buffer.from(sep, 'latin1');
    let i;
    while ((i = this.buf.indexOf(s)) < 0) {
      if (this.buf.length > 65536) throw new Error('relay header too large');
      await this.fill();
    }
    const data = this.buf.subarray(0, i);
    this.buf = this.buf.subarray(i + s.length);
    return data;
  }

  /** Stream exactly `length` bytes into sink as they arrive (low latency). */
  async copy(length, sink) {
    while (length > 0) {
      if (!this.buf.length) await this.fill();
      const take = this.buf.subarray(0, length);
      this.buf = this.buf.subarray(take.length);
      await sink.write(take);
      length -= take.length;
    }
  }

  close() { this.sock.destroy(); }
}

/** Replaceable for tests. */
function connectTls(host, port, ca) {
  return new Promise((resolve, reject) => {
    // Certificate + hostname verification stay on (servername is checked).
    const sock = tls.connect({ host, port, servername: host, ca }, () => {
      sock.setTimeout(20000, () => sock.destroy(new Error('relay timed out')));
      resolve(sock);
    });
    sock.setTimeout(15000, () => sock.destroy(new Error('relay connect timed out')));
    sock.once('error', reject);
  });
}

/** Ask the cloud for a relay, then open it. Returns a Reader on the stream. */
async function requestRelay(cloud, base, device, hd = true) {
  await cloud.discoverCipc(base);
  const playerId = crypto.randomUUID();
  const resp = await cloud.cipc('/v2/relay/request', {
    deviceId: String(device.deviceId || ''),
    dataTimeoutCount: 0,
    cloudType: 2,
    deviceType: device.deviceType || 'SMART.IPCAMERA',
    playerId,
    rootCaVer: '1',
    streamType: 0,
    preConnection: 0,
    resolution: hd ? 'HD' : 'SD',
  }, playerId);
  const info = resultOf(resp);
  if (codeOf(resp) !== 0) throw new Error(`relay rejected: code ${codeOf(resp)}`);
  const url = String(info.relayUrl || '');
  const token = String(info.relayToken || info.sessionToken || '');
  if (!url || !token) throw new Error('incomplete relay response');
  const parsed = new URL(url.includes('://') ? url : 'https://' + url);
  if (!parsed.hostname) throw new Error('relay has no hostname');
  const p = (parsed.pathname || '/') + (parsed.search ? parsed.search + '&' : '?') + 'retryTime=0';
  const headers = {
    'Host': parsed.hostname,
    'User-Agent': `Client=TP-Link_Tapo_Android Android ${APP_VERSION}/1.3`,
    'Keep-Relay': '3600',
    'Accept': '*/*',
    'Content-Type': 'multipart/mixed;boundary=--client-stream-boundary--',
    'Content-Length': '9223372036854775807',
    'X-token': token,
    'X-Client-Model': String(device.deviceModel || 'C200'),
    'X-Client-UUID': playerId,
    'X-Redirect-Times': '0',
    'X-Pull-Mode': '2',
    'X-Version': '2.0',
    'X-Arrive-Latency': '0',
    'Connection': 'Keep-alive',
  };
  if (info.elbCookie) headers.Cookie = String(info.elbCookie);
  const raw = `POST ${p} HTTP/1.1\r\n`
    + Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join('') + '\r\n';
  const sock = await module.exports.connectTls(parsed.hostname, Number(parsed.port) || 443, cloud.ca);
  sock.write(Buffer.from(raw, 'latin1'));
  return new Reader(sock);
}


function createH264Diagnostic() {
  let carry = Buffer.alloc(0);
  let reported = false;

  const profiles = {
    66: "Baseline",
    77: "Main",
    88: "Extended",
    100: "High",
    110: "High 10",
    122: "High 4:2:2",
    244: "High 4:4:4"
  };

  return function inspect(chunk) {
    if (reported) return;

    const data = Buffer.concat([carry, chunk]);
    carry = data.subarray(Math.max(0, data.length - 8));

    for (let i = 0; i < data.length - 8; i++) {
      let startLength = 0;

      if (data[i] === 0 && data[i + 1] === 0 &&
          data[i + 2] === 1) {
        startLength = 3;
      } else if (
        data[i] === 0 && data[i + 1] === 0 &&
        data[i + 2] === 0 && data[i + 3] === 1
      ) {
        startLength = 4;
      }

      if (!startLength) continue;

      const nal = data[i + startLength];

      // H.264 SPS (Sequence Parameter Set)
      if ((nal & 0x1f) !== 7) continue;

      const profileIdc = data[i + startLength + 1];
      const constraints = data[i + startLength + 2];
      const levelIdc = data[i + startLength + 3];

      if (!profileIdc || !levelIdc) continue;

      console.log("\n--- H.264 VIDEO DIAGNOSTIC ---");
      console.log("Profile:", profiles[profileIdc] || profileIdc);
      console.log("Profile ID:", profileIdc);
      console.log(
        "Constraint flags:",
        "0x" + constraints.toString(16).padStart(2, "0")
      );
      console.log("Level:", (levelIdc / 10).toFixed(1));
      console.log("------------------------------\n");

      reported = true;
      return;
    }
  };
}


/** Read the multipart relay response and write the MPEG-TS payloads to sink. */
async function pump(reader, sink) {
  const head = (await reader.until('\r\n\r\n')).toString('latin1');
  if (!head.startsWith('HTTP/1.1 200')) {
    throw new Error('relay refused the stream: ' + head.split('\r\n')[0]);
  }
  for (;;) {
    const line = await reader.until('\r\n');
    if (line.indexOf(BOUNDARY) < 0) continue; // blank lines / stray bytes between parts
    const part = {};
    for (;;) {
      const h = (await reader.until('\r\n')).toString('latin1');
      if (!h) break;
      const i = h.indexOf(':');
      if (i >= 0) part[h.slice(0, i).trim().toLowerCase()] = h.slice(i + 1).trim();
    }
    if (part['x-if-encrypt'] === '1') throw new Error('relay video is encrypted (not supported)');
    const length = parseInt(part['content-length'] || '0', 10) || 0;
    if (length > 0) await reader.copy(length, sink);
  }
}

/** Writes video to ffplay's stdin (with backpressure) and optionally to a .ts file. */
class Sink {
  constructor(stdin, recordPath) {
    this.stdin = stdin;
    this.closed = false;
    stdin.on('error', () => { this.closed = true; }); // EPIPE when the window closes
    this.record = recordPath ? fs.createWriteStream(recordPath, { flags: 'a' }) : null;
  }

  async write(buf) {
    if (this.closed) throw new Error('player closed');
    if (!this.stdin.write(buf)) await once(this.stdin, 'drain');
    if (this.record && !this.record.write(buf)) await once(this.record, 'drain');
  }

  close() { if (this.record) this.record.end(); }
}

function findFfplay(explicit) {
  if (explicit) return explicit;
  const names = process.platform === 'win32' ? ['ffplay.exe'] : ['ffplay'];
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    for (const n of names) {
      const f = path.join(dir, n);
      if (dir && fs.existsSync(f)) return f;
    }
  }
  return null;
}

// --------------------------------------------------------------- web viewer
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const sessions = new Map();

function cameraSummary(devices) {
  return devices.map((d, i) => ({
    index: i,
    name: d.alias || d.deviceName || 'camera',
    model: d.deviceModel || '',
  }));
}

function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return '';
}

function readBody(req, limit = 8192) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on('data', (c) => {
      n += c.length;
      if (n > limit) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj, extraHeaders) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function encodeWsBinary(buf) {
  const len = buf.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x82;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x82;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x82;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, buf]);
}

/** Read client frames so the socket does not stall. Answer pings. */
function readWsClient(socket, onClose) {
  let buf = Buffer.alloc(0);
  let closed = false;
  const finish = () => {
    if (closed) return;
    closed = true;
    onClose();
  };
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        const big = buf.readBigUInt64BE(2);
        if (big > BigInt(Number.MAX_SAFE_INTEGER)) { finish(); socket.destroy(); return; }
        len = Number(big);
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + len) return;
      let payload = buf.subarray(offset + maskLen, offset + maskLen + len);
      if (masked) {
        const mask = buf.subarray(offset, offset + 4);
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      }
      buf = buf.subarray(offset + maskLen + len);
      if (opcode === 0x8) { finish(); socket.end(); return; }
      if (opcode === 0x9 && payload.length < 126) {
        const pong = Buffer.alloc(2 + payload.length);
        pong[0] = 0x8A;
        pong[1] = payload.length;
        payload.copy(pong, 2);
        socket.write(pong);
      }
    }
  });
  socket.on('close', finish);
  socket.on('error', finish);
}

class WsSink {
  constructor(socket) {
    this.socket = socket;
    this.closed = false;
  }

  async write(buf) {
    if (this.closed || this.socket.destroyed) throw new Error('player closed');
    if (!this.socket.write(encodeWsBinary(buf))) await once(this.socket, 'drain');
  }

  close() { this.closed = true; }
}

const PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tapo cloud view</title>
<style>
  body { font: 16px/1.4 sans-serif; margin: 2rem; max-width: 980px; }
  form, section { margin: 1rem 0; }
  label { display: block; margin: 0.6rem 0; }
  input, select, button { font: inherit; padding: 0.3rem 0.5rem; }
  video { width: min(960px, 100%); background: #111; margin-top: 1rem; }
  #status { color: #444; min-height: 1.4em; }
</style>
</head>
<body>
<h1>Tapo cloud view</h1>
<p id="status">Log in with the Tapo account.</p>
<form id="login">
  <label>Email <input id="email" type="email" autocomplete="username" required></label>
  <label>Password <input id="password" type="password" autocomplete="current-password" required></label>
  <button type="submit">Log in</button>
</form>
<form id="mfa" hidden>
  <label>MFA method
    <select id="method">
      <option value="2">Email code</option>
      <option value="1">Tapo app push</option>
    </select>
  </label>
  <button type="button" id="send">Send code</button>
  <label>Code <input id="code" autocomplete="one-time-code"></label>
  <button type="submit">Confirm code</button>
</form>
<section id="watch" hidden>
  <label>Camera <select id="camera"></select></label>
  <label><input id="sd" type="checkbox"> Smaller stream (SD)</label>
  <button type="button" id="play">Show video</button>
  <button type="button" id="stop">Stop</button>
  <video id="video" autoplay muted controls playsinline></video>
</section>
<script src="/mpegts.min.js"></script>
<script>
const status = document.getElementById('status');
let player = null;

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('request failed (' + res.status + ')'));
  return data;
}

function showCameras(cameras) {
  document.getElementById('login').hidden = true;
  document.getElementById('mfa').hidden = true;
  const select = document.getElementById('camera');
  select.replaceChildren();
  for (const c of cameras) {
    const opt = document.createElement('option');
    opt.value = String(c.index);
    opt.textContent = c.name + (c.model ? ' (' + c.model + ')' : '');
    select.appendChild(opt);
  }
  document.getElementById('watch').hidden = false;
  status.textContent = 'Choose a camera.';
}

document.getElementById('login').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  status.textContent = 'Logging in...';
  try {
    const data = await post('/api/login', {
      email: document.getElementById('email').value.trim(),
      password: document.getElementById('password').value,
    });
    document.getElementById('password').value = '';
    if (data.mfa) {
      document.getElementById('login').hidden = true;
      document.getElementById('mfa').hidden = false;
      status.textContent = 'This account wants a verification code.';
      return;
    }
    showCameras(data.cameras);
  } catch (e) { status.textContent = e.message; }
});

document.getElementById('send').addEventListener('click', async () => {
  status.textContent = 'Requesting code...';
  try {
    await post('/api/mfa', { choice: Number(document.getElementById('method').value) });
    status.textContent = 'Code requested. Enter it below.';
  } catch (e) { status.textContent = e.message; }
});

document.getElementById('mfa').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  status.textContent = 'Checking code...';
  try {
    const data = await post('/api/mfa', {
      choice: Number(document.getElementById('method').value),
      code: document.getElementById('code').value.trim(),
    });
    showCameras(data.cameras);
  } catch (e) { status.textContent = e.message; }
});

document.getElementById('stop').addEventListener('click', () => {
  if (player) { player.destroy(); player = null; }
  status.textContent = 'Stopped.';
});

document.getElementById('play').addEventListener('click', () => {
  if (typeof mpegts === 'undefined' || !mpegts.getFeatureList().mseLivePlayback) {
    status.textContent = 'This browser cannot play the live stream.';
    return;
  }
  if (player) { player.destroy(); player = null; }
  const index = document.getElementById('camera').value;
  const sd = document.getElementById('sd').checked ? '&sd=1' : '';
  const url = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/stream?camera=' + index + sd;
  const video = document.getElementById('video');
  player = mpegts.createPlayer({ type: 'mse', isLive: true, url }, {
    enableWorker: false,
    liveBufferLatencyChasing: true,
  });
  player.attachMediaElement(video);
  player.on(mpegts.Events.ERROR, (kind, detail, info) => {
    status.textContent = 'Playback error: ' + ((info && info.msg) || detail || kind);
  });
  player.load();
  player.play();
  status.textContent = 'Connecting to the camera...';
  video.addEventListener('playing', () => { status.textContent = 'Live.'; }, { once: true });
});
</script>
</body>
</html>
`;

async function rememberCameras(session) {
  session.devices = await session.cloud.cameras(session.base);
  if (!session.devices.length) throw new Error('No cameras on this account.');
  session.password = '';
  session.mfa = null;
  return cameraSummary(session.devices);
}

function serve(port) {
  let activeStop = null;
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/') {
        const body = Buffer.from(PAGE, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': body.length,
          'Cache-Control': 'no-store',
        });
        res.end(body);
        return;
      }
      if (req.method === 'GET' && url.pathname === '/mpegts.min.js') {
        const file = path.join(__dirname, 'mpegts.min.js');
        const body = fs.readFileSync(file);
        res.writeHead(200, {
          'Content-Type': 'text/javascript; charset=utf-8',
          'Content-Length': body.length,
          'Cache-Control': 'no-store',
        });
        res.end(body);
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/login') {
        const body = JSON.parse((await readBody(req)).toString('utf8') || '{}');
        const email = String(body.email || '').trim();
        const password = String(body.password || '');
        if (!email || !password) throw new Error('email and password are required');
        const session = {
          cloud: new Cloud(),
          base: '',
          email,
          password,
          mfa: null,
          mfaSent: false,
          devices: null,
        };
        const logged = await session.cloud.login(email, password, null);
        session.base = logged.base;
        session.mfa = logged.mfa;
        const id = crypto.randomUUID();
        sessions.set(id, session);
        const cookie = `tapo=${encodeURIComponent(id)}; HttpOnly; SameSite=Strict; Path=/`;
        if (logged.mfa) {
          sendJson(res, 200, {
            mfa: true,
            methods: logged.mfa.supportedMFATypes || [2],
          }, { 'Set-Cookie': cookie });
          return;
        }
        const cameras = await rememberCameras(session);
        sendJson(res, 200, { cameras }, { 'Set-Cookie': cookie });
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/mfa') {
        const session = sessions.get(readCookie(req, 'tapo'));
        if (!session || !session.mfa) throw new Error('log in first');
        const body = JSON.parse((await readBody(req)).toString('utf8') || '{}');
        const choice = parseInt(body.choice, 10) === 1 ? 1 : 2;
        const code = String(body.code || '').trim();
        if (!code) {
          await session.cloud.sendMfa(session.base, session.email, session.password, choice);
          session.mfaChoice = choice;
          session.mfaSent = true;
          sendJson(res, 200, { sent: true });
          return;
        }
        if (!session.mfaSent || session.mfaChoice !== choice) {
          await session.cloud.sendMfa(session.base, session.email, session.password, choice);
          session.mfaChoice = choice;
        }
        await session.cloud.finishMfa(session.base, session.email, session.mfa, choice, code);
        const cameras = await rememberCameras(session);
        sendJson(res, 200, { cameras });
        return;
      }
      sendJson(res, 404, { error: 'not found' });
    } catch (e) {
      if (!res.headersSent) sendJson(res, 400, { error: e.message });
    }
  });

  server.on('upgrade', (req, socket) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const session = sessions.get(readCookie(req, 'tapo'));
    const key = req.headers['sec-websocket-key'];
    if (url.pathname !== '/stream' || !session || !session.devices || !key) {
      socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      return;
    }
    const index = parseInt(url.searchParams.get('camera') || '0', 10);
    const device = session.devices[index];
    if (!device) {
      socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      return;
    }
    const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    if (activeStop) activeStop();
    const hd = url.searchParams.get('sd') !== '1';
    const sink = new WsSink(socket);
    let current = null;
    let stopped = false;
    const stop = () => {
      stopped = true;
      sink.close();
      if (current) current.close();
      if (activeStop === stop) activeStop = null;
    };
    activeStop = stop;
    readWsClient(socket, stop);
    (async () => {
      while (!stopped) {
        try {
          current = await requestRelay(session.cloud, session.base, device, hd);
          await pump(current, sink);
        } catch (e) {
          if (stopped || e.message === 'player closed') break;
          console.log(`Stream problem: ${e.message} - retrying in 2 s`);
          await sleep(2000);
        } finally {
          if (current) current.close();
          current = null;
        }
      }
      if (!socket.destroyed) socket.end();
    })().catch((e) => console.error(e.message));
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      console.log(`Open http://127.0.0.1:${port}`);
      console.log('Log in on that page. The video is sent to the page over the WebSocket it opens.');
      resolve(server);
    });
  });
}

// -------------------------------------------------------------------- main
async function runCli(args) {
  const email = process.env.TAPO_EMAIL || (await ask('Tapo account email: ')).trim();
  const password = process.env.TAPO_PASS || (await askHidden('Tapo account password: '));
  const cloud = new Cloud();
  const confirmHost = async (host) => {
    const a = await ask(`Cloud asks to log in at ${host}. Send password there? [y/N] `);
    return a.trim().toLowerCase() === 'y';
  };
  const logged = await cloud.login(email, password, confirmHost); // password is never stored
  if (logged.mfa) await cloud.mfa(logged.base, email, password, logged.mfa);
  const base = logged.base;
  const devices = await cloud.cameras(base);
  if (!devices.length) throw new Error('No cameras on this account.');
  devices.forEach((d, i) => console.log(`[${i}] ${d.alias || d.deviceName}  (${d.deviceModel})`));
  if (args.list) return;

  let index = args.camera !== undefined ? parseInt(args.camera, 10)
    : (devices.length === 1 ? 0 : parseInt(await ask('Camera index: '), 10));
  const device = devices[index];
  if (!device) throw new Error('No such camera index.');
  const ffplay = findFfplay(args.ffplay);
  if (!ffplay) throw new Error('ffplay not found. Install FFmpeg or pass --ffplay PATH.');

  const player = spawn(ffplay, [
    '-window_title', `Tapo - ${device.alias || 'camera'}`, '-hide_banner', '-loglevel', 'warning',
    '-fflags', 'nobuffer', '-flags', 'low_delay', '-framedrop', '-sync', 'video',
    '-x', '960', '-y', '540',
    '-probesize', '32768', '-analyzeduration', '0', '-f', 'mpegts', '-i', 'pipe:0',
  ], { stdio: ['pipe', 'inherit', 'inherit'] });
  let playerExited = false;
  let current = null;
  player.on('error', (e) => { console.error(`Could not start ffplay: ${e.message}`); process.exit(1); });
  player.on('exit', () => { playerExited = true; if (current) current.close(); });
  const sink = new Sink(player.stdin, args.record);

  process.on('SIGINT', () => { player.kill(); process.exit(0); });
  while (!playerExited) { // reconnect until the window is closed
    try {
      current = await requestRelay(cloud, base, device, !args.sd);
      await pump(current, sink);
    } catch (e) {
      if (playerExited) break;
      console.log(`Stream problem: ${e.message} - retrying in 2 s`);
      await sleep(2000);
    } finally {
      if (current) current.close();
    }
  }
  sink.close();
  if (!playerExited) player.kill();
}

async function main() {
  const { values: args } = parseArgs({
    options: {
      list: { type: 'boolean' },
      camera: { type: 'string' },
      sd: { type: 'boolean' },
      record: { type: 'string' },
      ffplay: { type: 'string' },
      port: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (args.help) {
    console.log('usage: node tapo_cloud_view.js [--port 8787]');
    console.log('       node tapo_cloud_view.js [--list] [--camera N] [--sd] [--record FILE.ts] [--ffplay PATH]');
    return;
  }
  if (args.list || args.camera !== undefined || args.record || args.ffplay) {
    await runCli(args);
    return true;
  }
  const port = parseInt(args.port || '8787', 10);
  if (!port) throw new Error('invalid --port');
  return serve(port);
}

module.exports = { main, signHeaders, Cloud, Reader, requestRelay, pump, connectTls, codeOf, resultOf, serve };

if (require.main === module) {
  main().then((served) => {
    if (!served) process.exit(0);
  }, (e) => { console.error(`Error: ${e.message}`); process.exit(1); });
}
