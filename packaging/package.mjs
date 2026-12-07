/**
 * 把 dist/ 组装成可发布的平台包：
 *   node packaging/package.mjs --platform=win-x64 --dist=dist --out=out
 *
 * 只收程序文件与文档，绝不收 data/（凭据/统计/日志/secret.key）。产出：
 *   out/FWArmy-<version>-<platform>/
 *   out/FWArmy-<version>-<platform>.zip | .tar.gz
 *   out/FWArmy-<version>-<platform>.zip.sha256 | .tar.gz.sha256
 *   out/SHA256SUMS   （每种平台产物一行：<sha256>  <文件名>）
 *
 * 打包前强制校验（任何不一致直接报错退出，防止旧 dist 冒充新版本包）：
 *   package.json.version == dist/BUILD-INFO.txt 版本 == 二进制 --version
 *   dist/BUILD-INFO.txt 的 sha256 == 当前二进制实际哈希
 * 并从最终二进制重新生成/校验 BUILD-INFO（staging 内写入准确副本）。
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { packageFiles, SCREENSHOTS, SPONSOR_FILES } from './files.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (name, def) => {
  const hit = process.argv.find((a) => a === '--' + name || a.startsWith('--' + name + '='));
  if (!hit) return def;
  return hit.includes('=') ? hit.slice(hit.indexOf('=') + 1) : true;
};
const PLATFORM = String(arg('platform', ''));
const DIST = path.resolve(ROOT, String(arg('dist', 'dist')));
const OUT = path.resolve(ROOT, String(arg('out', 'out')));
const VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
const NAME = `FWArmy-${VERSION}-${PLATFORM}`;

if (!/^(win-x64|macos-x64|macos-arm64|linux-x64)$/.test(PLATFORM)) {
  console.error('用法：node packaging/package.mjs --platform=win-x64|macos-x64|macos-arm64|linux-x64');
  process.exit(2);
}
if (!fs.existsSync(DIST)) {
  console.error('dist 不存在：' + DIST);
  process.exit(2);
}

const EXE = PLATFORM.startsWith('win') ? 'FWArmy.exe' : 'FWArmy';
const BIN = path.join(DIST, EXE);

const die = (msg) => {
  console.error('打包拒绝：' + msg);
  process.exit(1);
};

const sha256File = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

/* ── 版本一致性硬门（R177f 防再发）──────────────────────────────────────────
 * 起因：0.8.5 的 CI 四平台全挂在 Installer smoke —— install.sh/install.ps1 的
 * **默认版本号**才是拼归档文件名用的，当时只改了注释里的示例 URL，默认值仍是
 * 0.8.4，于是构建产出 0.8.5、安装器去找 0.8.4，必然失败。本地门禁不跑安装器
 * 冒烟，所以漏到了 CI 才炸。这里在打包阶段就把所有版本位点对齐检查掉。 */
{
  const readIf = (rel) => { const p = path.join(ROOT, rel); return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null; };
  const checks = [];
  const sh = readIf('install.sh');
  if (sh !== null) {
    const m = /VERSION="\$\{FWARMY_VERSION:-([0-9][^}]*)\}"/.exec(sh);
    checks.push(['install.sh 默认 VERSION', m ? m[1] : '(未找到)']);
  }
  const ps = readIf('install.ps1');
  if (ps !== null) {
    const m = /\$env:FWARMY_VERSION\s*\)\s*\{\s*\$env:FWARMY_VERSION\s*\}\s*else\s*\{\s*'([^']+)'/.exec(ps);
    checks.push(['install.ps1 默认 $Version', m ? m[1] : '(未找到)']);
  }
  const srv = readIf('server.mjs');
  if (srv !== null) {
    const m = /export const VERSION = '([^']+)'/.exec(srv);
    checks.push(['server.mjs export VERSION', m ? m[1] : '(未找到)']);
  }
  for (const rel of ['README.md', '说明.md']) {
    const t = readIf(rel);
    if (t === null) continue;
    const urls = [...t.matchAll(/gitee\.com\/pondsi\/FWArmy\/releases\/download\/v([0-9][0-9A-Za-z.\-]*)\/install\.(?:sh|ps1)/g)].map((x) => x[1]);
    for (const v of urls) checks.push([`${rel} 里的 Gitee 安装地址版本`, v]);
  }
  const bad = checks.filter(([, v]) => v !== VERSION);
  if (bad.length) {
    die(`版本位点与 package.json（${VERSION}）不一致，发布必然在 Installer smoke 失败：\n`
      + bad.map(([k, v]) => `  - ${k} = ${v}`).join('\n')
      + '\n请把所有版本位点一起改（注意 install.sh/install.ps1 的**默认值**，不只是注释里的示例 URL）。');
  }
  console.log(`版本一致性校验通过：${checks.length} 个位点均为 ${VERSION}`);
}

// ── R187：Windows 脚本编码硬门 ────────────────────────────────────────────
// PowerShell 5.1 把**无 BOM 的 UTF-8** 按系统 ANSI（中文系统＝GBK）读。中文注释变乱码后，
// GBK 双字节配对可能吞掉行尾/下一行，**破坏紧随其后的代码**。
// 实测事故：install.ps1 第 90 行是中文注释、无 BOM，紧跟的 smoke test 语句被破坏 ⇒
// $pSmoke 为 null ⇒ **安装其实成功却报 "installed binary cannot run"**，
// 且**与安装路径是否含空格/中文无关**（纯 ASCII 路径同样失败）。
// 规则：随产品发布的 .ps1/.bat/.cmd **要么纯 ASCII，要么带 UTF-8 BOM**。
// （fwarmy-tray.ps1 含中文但带 BOM，合规；install.ps1 曾含中文且无 BOM，不合规。）
{
  const bad = [];
  // 只查**随产品发布的**脚本：仓库根一层的 .ps1/.bat/.cmd（install/tray/start/stop 等）
  // 与 DIST 内的文件。**不扫 out/ 旧产物与 scripts/ 本地工装**（它们不发布）。
  const targets = [];
  for (const e of fs.readdirSync(ROOT, { withFileTypes: true })) {
    if (e.isFile() && /\.(ps1|psm1|psd1|bat|cmd)$/i.test(e.name)) targets.push(path.join(ROOT, e.name));
  }
  if (fs.existsSync(DIST)) {
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => {
      const p = path.join(d, e.name);
      return e.isDirectory() ? walk(p) : [p];
    });
    for (const p of walk(DIST)) if (/\.(ps1|psm1|psd1|bat|cmd)$/i.test(p)) targets.push(p);
  }
  for (const f of targets) {
    const b = fs.readFileSync(f);
    const hasBom = b[0] === 0xEF && b[1] === 0xBB && b[2] === 0xBF;
    const nonAscii = [...b.toString('utf8')].some((c) => c.charCodeAt(0) > 127);
    if (nonAscii && !hasBom) bad.push(path.relative(ROOT, f));
  }
  if (bad.length) {
    die(`Windows 脚本编码不合规（含非 ASCII 且无 UTF-8 BOM）：\n  - ${bad.join('\n  - ')}\n`
      + 'PowerShell 5.1 会按 ANSI/GBK 误读，可能破坏后续代码（曾导致安装成功却报失败）。\n'
      + '修法：改成纯 ASCII（推荐，install.ps1 要支持 irm | iex），或加 UTF-8 BOM。');
  }
  console.log(`Windows 脚本编码校验通过：${targets.length} 个发布脚本均为纯 ASCII 或带 UTF-8 BOM`);
}

// ── 干净 staging：dist/data、server.log、secret.key 一律禁止 ──────────────
if (fs.existsSync(path.join(DIST, 'data'))) {
  die(`发现 ${path.join(DIST, 'data')}（运行时数据）。打包禁止携带 data/；请先删除 dist/data 再打包。`);
}
for (const forbidden of ['server.log', 'secret.key', 'credentials.json', 'config.json', 'stats.json', 'expand.json', 'security.json']) {
  if (fs.existsSync(path.join(DIST, forbidden))) {
    die(`发现禁止打包的文件：${path.join(DIST, forbidden)}`);
  }
}

// ── 强制校验版本 / BUILD-INFO / 二进制哈希 ─────────────────────────────
if (!fs.existsSync(BIN)) die('缺少二进制：' + BIN);
const binHash = sha256File(BIN);

const buildInfoPath = path.join(DIST, 'BUILD-INFO.txt');
if (!fs.existsSync(buildInfoPath)) die('缺少 BUILD-INFO.txt（应由 build-sea.mjs 生成）：' + buildInfoPath);
const buildInfoRaw = fs.readFileSync(buildInfoPath, 'utf8');
const infoLines = buildInfoRaw.split(/\r?\n/).filter((l) => l.trim() && !l.startsWith('#'));
const infoMap = {};
let infoVersion = '';
for (const line of infoLines) {
  const m = /^([A-Za-z0-9_]+)=(.*)$/.exec(line.trim());
  if (m) infoMap[m[1]] = m[2].trim();
  else if (/^FWArmy\s+/.test(line.trim())) infoVersion = line.trim().replace(/^FWArmy\s+/, '').trim();
}
if (!infoVersion) die('BUILD-INFO.txt 缺少首行版本（FWArmy <version>）');
if (infoVersion !== VERSION) {
  die(`版本不一致：package.json=${VERSION}，BUILD-INFO.txt=${infoVersion}。请重新运行 node build-sea.mjs（它会更新 BUILD-INFO）。`);
}
const infoHash = String(infoMap.sha256 || '').toLowerCase();
if (!infoHash) die('BUILD-INFO.txt 缺少 sha256=');
if (infoHash !== binHash) {
  die(`BUILD-INFO 的 sha256 与当前二进制不符：BUILD-INFO=${infoHash}，实际=${binHash}。旧 dist 不能冒充新版本包；请重新运行 node build-sea.mjs。`);
}

// 二进制 --version 必须可执行且版本一致（打包必须在目标平台上做）
const ver = spawnSync(BIN, ['--version'], { encoding: 'utf8', windowsHide: true, timeout: 30000 });
if (ver.error) die('无法执行二进制 --version：' + String(ver.error.message || ver.error));
const verText = String(ver.stdout || '') + String(ver.stderr || '');
if (ver.status !== 0) die(`二进制 --version 退出码 ${ver.status}：${verText.trim()}`);
if (!verText.includes(VERSION)) {
  die(`二进制 --version 输出不含版本 ${VERSION}：${verText.trim()}`);
}

console.log(JSON.stringify({
  ok: true,
  version: VERSION,
  platform: PLATFORM,
  binary: EXE,
  sha256: binHash,
  buildInfo: 'consistent',
}));

// ── 组装白名单 ────────────────────────────────────────────────────────
const files = packageFiles(PLATFORM);

// 打包禁止携带的路径片段（staging 后再断言一次）
const FORBIDDEN_NAME = /(^|[/\\])(data|server\.log|secret\.key|credentials\.json)$/i;

fs.mkdirSync(OUT, { recursive: true });
const stage = path.join(OUT, NAME);
fs.rmSync(stage, { recursive: true, force: true });
fs.mkdirSync(stage, { recursive: true });

for (const f of files) {
  const src = path.join(DIST, f);
  if (!fs.existsSync(src)) {
    console.error('缺少文件：' + src);
    process.exit(1);
  }
  const dst = path.join(stage, f);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}
const logo = path.join(DIST, 'assets', 'logo.svg');
if (!fs.existsSync(logo)) {
  console.error('缺少文件：' + logo);
  process.exit(1);
}
fs.mkdirSync(path.join(stage, 'assets'), { recursive: true });
fs.copyFileSync(logo, path.join(stage, 'assets', 'logo.svg'));
const ico = path.join(DIST, 'assets', 'fwarmy.ico');
if (fs.existsSync(ico)) fs.copyFileSync(ico, path.join(stage, 'assets', 'fwarmy.ico'));
for (const f of SPONSOR_FILES) {
  const src = path.join(DIST, f);
  if (!fs.existsSync(src)) { console.error('缺少赞助图片：', src); process.exit(1); }
  const dst = path.join(stage, f);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}
// README/说明.md 引用的界面截图（英文/中文）
for (const shot of SCREENSHOTS) {
  const sp = path.join(DIST, 'assets', shot);
  if (!fs.existsSync(sp)) { console.error('缺少 README 截图：', sp); process.exit(1); }
  fs.copyFileSync(sp, path.join(stage, 'assets', shot));
}

// 从最终二进制重新写一份准确的 BUILD-INFO（staging 内；数值与二进制一致）
const rebuiltInfo = [
  `# BUILD-INFO 由 build-sea.mjs 生成/更新；packaging/package.mjs 打包前强制校验并在此重写。`,
  `# 版本必须等于 package.json 与二进制 --version；sha256 必须等于二进制实际哈希。`,
  `FWArmy ${VERSION}`,
  `builtAt=${infoMap.builtAt || new Date().toISOString()}`,
  `node=${infoMap.node || process.version}`,
  `platform=${infoMap.platform || `${process.platform}-${process.arch}`}`,
  `exe=${EXE}`,
  `size=${fs.statSync(BIN).size}`,
  `sha256=${binHash}`,
].join('\n') + '\n';
fs.writeFileSync(path.join(stage, 'BUILD-INFO.txt'), rebuiltInfo, 'utf8');

// staging 干净断言：不得出现 data/、server.log、secret.key 等
(function assertClean(dir) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    const rel = path.relative(stage, p);
    if (FORBIDDEN_NAME.test(rel) || FORBIDDEN_NAME.test(ent.name)) {
      die('staging 中出现禁止打包的路径：' + rel);
    }
    if (ent.isDirectory()) assertClean(p);
  }
})(stage);

if (!PLATFORM.startsWith('win')) {
  fs.chmodSync(path.join(stage, 'FWArmy'), 0o755);
  for (const f of ['start.sh', 'stop.sh', 'fwarmy-headless.sh', 'fwarmy-console.sh', 'FWArmy.command', 'install.sh']) {
    const p = path.join(stage, f);
    if (fs.existsSync(p)) fs.chmodSync(p, 0o755);
  }
}

const isWin = PLATFORM.startsWith('win');
const archive = path.join(OUT, NAME + (isWin ? '.zip' : '.tar.gz'));
fs.rmSync(archive, { force: true });
let r;
if (isWin) {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    'Add-Type -AssemblyName System.IO.Compression',
    'Add-Type -AssemblyName System.IO.Compression.FileSystem',
    '$stage = $env:FWARMY_ZIP_STAGE; $archive = $env:FWARMY_ZIP_PATH; $name = $env:FWARMY_ZIP_NAME',
    '$zip = [System.IO.Compression.ZipFile]::Open($archive, [System.IO.Compression.ZipArchiveMode]::Create)',
    'try {',
    '  Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {',
    "    $rel = $_.FullName.Substring($stage.Length).TrimStart([char[]]@('\\','/')).Replace('\\','/')",
    "    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, ($name + '/' + $rel), [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null",
    '  }',
    '} finally { $zip.Dispose() }',
  ].join('; ');
  r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    stdio: 'inherit',
    env: { ...process.env, FWARMY_ZIP_STAGE: stage, FWARMY_ZIP_PATH: archive, FWARMY_ZIP_NAME: NAME },
  });
} else {
  r = spawnSync('tar', ['-czf', archive, '-C', OUT, NAME], { stdio: 'inherit' });
}
if (r.error) throw r.error;
if (r.status !== 0) throw new Error('打包失败（退出码 ' + r.status + '）');

const hash = sha256File(archive);
const size = fs.statSync(archive).size;
const base = path.basename(archive);
fs.writeFileSync(archive + '.sha256', `${hash}  ${base}\n`, 'utf8');

// SHA256SUMS：与最终包一致，每种平台产物一行 <sha256>  <文件名>
const sumsPath = path.join(OUT, 'SHA256SUMS');
let sums = new Map();
if (fs.existsSync(sumsPath)) {
  for (const line of fs.readFileSync(sumsPath, 'utf8').split(/\r?\n/)) {
    const m = /^([0-9a-fA-F]{64})\s\s(\S+)$/.exec(line.trim());
    if (m) sums.set(m[2], m[1].toLowerCase());
  }
}
sums.set(base, hash);
const body = [...sums.entries()].map(([name, h]) => `${h}  ${name}`).join('\n') + '\n';
fs.writeFileSync(sumsPath, body, 'utf8');

console.log(JSON.stringify({ archive: base, size, sha256: hash, sha256sums: path.basename(sumsPath) }));
