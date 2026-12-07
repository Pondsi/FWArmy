/**
 * 构建单文件 FWArmy（Node SEA）。
 *
 * 用法（在 fwarmy/ 下）：
 *   node build-sea.mjs              # 构建到 dist/ 并做一次启动冒烟
 *   node build-sea.mjs --skip-smoke # 只构建
 *   node build-sea.mjs --out=目录    # 指定输出目录
 *
 * 为什么必须“在目标系统上构建”：
 *   SEA 的做法是把一段 blob 注入到**当前 Node 可执行文件**里，所以 Windows 上只能产出 .exe，
 *   macOS 上只能产出 Mach-O，Linux 上只能产出 ELF；没有可靠的跨平台交叉注入。
 *   本脚本在 win32/darwin/linux 上都能跑；macOS 会自动 ad-hoc 签名（codesign --sign -）。
 *
 * 构建期需要联网下载两个构建工具（运行期完全不需要）：
 *   esbuild（把 ESM 打成 CJS 单文件）+ postject（把 blob 注入 Node 可执行文件）。
 * 版本固定，避免“今天能构建、明天不能”。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { distFiles, SCREENSHOTS, SPONSOR_FILES } from './packaging/files.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const BUILD = path.join(ROOT, '.build');
const OUT = path.resolve(ROOT, (process.argv.find((a) => a.startsWith('--out=')) || '').slice(6) || 'dist');
const SKIP_SMOKE = process.argv.includes('--skip-smoke');
const ESBUILD = 'esbuild@0.25.10';
const POSTJECT = 'postject@1.0.0-alpha.6';
const FUSE = 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2';
const EXE = process.platform === 'win32' ? 'FWArmy.exe' : 'FWArmy';
const PLATFORM = process.platform === 'win32' ? 'win-x64'
  : process.platform === 'darwin' ? 'macos-' + process.arch
    : process.platform === 'linux' ? 'linux-x64' : '';

const NPX = process.platform === 'win32' ? 'npx.cmd' : 'npx';
function run(cmd, args, opts = {}) {
  // 只有 .cmd 需要 shell；node/codesign 直接用绝对路径 spawn，避免 "C:\Program Files" 被空格拆开
  const needShell = process.platform === 'win32' && /\.(cmd|bat)$/i.test(cmd);
  const r = spawnSync(cmd, args, { cwd: ROOT, stdio: 'inherit', shell: needShell, ...opts });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(' ')} 失败（退出码 ${r.status}）`);
}
function npx(pkg, args) {
  run(NPX, ['--yes', pkg, ...args]);
}
function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}
function freePort() {
  return new Promise((resolve) => {
    const net = require('node:net');
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
const require = (await import('node:module')).createRequire(import.meta.url);

fs.rmSync(BUILD, { recursive: true, force: true });
fs.mkdirSync(BUILD, { recursive: true });
fs.mkdirSync(OUT, { recursive: true });

console.log('[1/5] 打包 ESM → CJS（esbuild）');
npx(ESBUILD, ['sea-main.mjs', '--bundle', '--platform=node', '--format=cjs', '--target=node20', `--outfile=${path.join(BUILD, 'sea-main.cjs')}`, '--log-level=warning']);
if (!fs.existsSync(path.join(BUILD, 'sea-main.cjs'))) throw new Error('esbuild 没有产出 sea-main.cjs');

console.log('[2/5] 生成 SEA blob');
const seaConfig = {
  main: '.build/sea-main.cjs',
  mainFormat: 'commonjs',
  output: '.build/sea-prep.blob',
  disableExperimentalSEAWarning: true,
  useSnapshot: false,
  useCodeCache: false,
  assets: { 'admin.html': 'admin.html', 'logo.svg': 'assets/logo.svg', 'help.html': 'help.html', 'fwarmy-tray.ps1': 'fwarmy-tray.ps1' }, // R136：托盘脚本内嵌——旧目录自动更新上来时从 asset 提取，不再依赖目录文件
};
// R135y：Windows 托盘模式——GUI 子系统（双击/start 无控制台窗口，托盘图标由 fwarmy-tray.ps1 提供；stdout 在管道重定向下仍可用）
if (process.platform === 'win32') seaConfig.windowsSubsystem = 'windows';
fs.writeFileSync(path.join(BUILD, 'sea-config.json'), JSON.stringify(seaConfig, null, 2));
run(process.execPath, ['--experimental-sea-config', path.join(BUILD, 'sea-config.json')]);
const blobPath = path.join(ROOT, seaConfig.output);
if (!fs.existsSync(blobPath)) throw new Error('没有产出 sea-prep.blob');

console.log('[3/5] 复制 Node 可执行文件并注入 blob');
const outExe = path.join(OUT, EXE);
fs.rmSync(outExe, { force: true });
fs.copyFileSync(process.execPath, outExe);
if (process.platform === 'darwin') {
  try { run('codesign', ['--remove-signature', outExe]); } catch { /* 未签名时忽略 */ }
}
const postArgs = [outExe, 'NODE_SEA_BLOB', blobPath, '--sentinel-fuse', FUSE];
if (process.platform === 'darwin') postArgs.push('--macho-segment-name', 'NODE_SEA');
npx(POSTJECT, postArgs);
if (process.platform === 'darwin') run('codesign', ['--sign', '-', outExe]);
if (process.platform !== 'win32') fs.chmodSync(outExe, 0o755);

if (process.platform === 'win32') {
  console.log('[3.5/5] 注入 logo 图标（resedit；缺依赖则跳过）');
  try {
    const { NtExecutable, NtExecutableResource, Data, Resource } = require('resedit');
    const icoPath = path.join(ROOT, 'assets', 'fwarmy.ico');
    if (fs.existsSync(icoPath)) {
      const data = fs.readFileSync(outExe);
      const exe = NtExecutable.from(data, { ignoreCert: true });
      const res = NtExecutableResource.from(exe);
      for (const e of [...res.entries]) if (e.type === 3 || e.type === 14) res.removeResourceEntry(e.type, e.id);
      const iconFile = Data.IconFile.from(fs.readFileSync(icoPath));
      Resource.IconGroupEntry.replaceIconsForResource(res.entries, 1, 0, iconFile.icons.map((it) => it.data));
      res.outputResource(exe);
      fs.writeFileSync(outExe, Buffer.from(exe.generate()));
      console.log('图标注入完成（assets/fwarmy.ico，' + iconFile.icons.length + ' 个尺寸）');
    }
  } catch (e) {
    throw new Error('Windows 图标注入失败（必须安装 resedit）：' + String((e && e.message) || e).slice(0, 160));
  }
  // R143：PE Subsystem 改为 GUI(2)——sea-config 的 windowsSubsystem 不生效、postject@1.0.0-alpha.6 不支持参数，直接改字节（0.6.7 起产物一直是 Console，双击弹控制台）
  try {
    const buf = fs.readFileSync(outExe);
    const peOff = buf.readUInt32LE(0x3C);
    const subOff = peOff + 24 + 68; // OptionalHeader.Subsystem（PE32/PE32+ 通用偏移）
    const before = buf.readUInt16LE(subOff);
    buf.writeUInt16LE(2, subOff);
    fs.writeFileSync(outExe, buf);
    console.log(`PE 子系统改为 GUI（${before} → 2）`);
  } catch (e) {
    throw new Error('PE 子系统修改失败（必须为 GUI）：' + String((e && e.message) || e).slice(0, 160));
  }
}

console.log('[4/5] 组装便携目录（启动脚本/说明/文档）');
for (const f of distFiles(PLATFORM)) {
  const src = path.join(ROOT, f);
  if (!fs.existsSync(src)) continue;
  const dst = path.join(OUT, f);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
  if (process.platform !== 'win32' && (f.endsWith('.sh') || f.endsWith('.command'))) fs.chmodSync(dst, 0o755);
}
for (const f of SPONSOR_FILES) {
  const src = path.join(ROOT, f);
  if (!fs.existsSync(src)) continue;
  const dst = path.join(OUT, f);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}
const logoSrc = path.join(ROOT, 'assets', 'logo.svg');
if (fs.existsSync(logoSrc)) {
  fs.mkdirSync(path.join(OUT, 'assets'), { recursive: true });
  fs.copyFileSync(logoSrc, path.join(OUT, 'assets', 'logo.svg'));
}
const icoSrc = path.join(ROOT, 'assets', 'fwarmy.ico');
if (fs.existsSync(icoSrc)) {
  fs.mkdirSync(path.join(OUT, 'assets'), { recursive: true });
  fs.copyFileSync(icoSrc, path.join(OUT, 'assets', 'fwarmy.ico'));
}
for (const shot of SCREENSHOTS) {
  const src = path.join(ROOT, 'assets', shot);
  if (fs.existsSync(src)) { fs.mkdirSync(path.join(OUT, 'assets'), { recursive: true }); fs.copyFileSync(src, path.join(OUT, 'assets', shot)); }
}
// R132：把解压后的文件夹图标设为 logo（Windows 要求 desktop.ini 带 hidden+system 属性，脚本一次性完成）
if (process.platform === 'win32') {
  // R187：生成的 .bat **必须纯 ASCII**。cmd.exe 按 OEM 码页读 .bat，无 BOM 的 UTF-8 中文
  // 会变乱码；在双字节 OEM 码页（如 CP936）下还可能吞掉行尾/下一行，破坏后续命令。
  const sfib = [
    '@echo off',
    'rem Set this folder icon to the FWArmy logo (Windows needs desktop.ini marked hidden+system).',
    'setlocal',
    'set "DIR=%~dp0"',
    '> "%DIR%desktop.ini" echo [.ShellClassInfo]',
    '>>"%DIR%desktop.ini" echo IconResource=%DIR%assets\\fwarmy.ico,0',
    'attrib +s +h "%DIR%desktop.ini"',
    'attrib +s "%DIR%"',
    'echo Done: folder icon set to the FWArmy logo (refresh Explorer to see it).',
    'pause',
    '',
  ].join('\r\n');
  fs.writeFileSync(path.join(OUT, 'set-folder-icon.bat'), sfib, 'utf8');
}
const info = [
  '# BUILD-INFO 由 build-sea.mjs 在构建单文件时生成/更新；请勿手改数值。',
  '# packaging/package.mjs 打包前会强制校验：本文件版本 == package.json == 二进制 --version，',
  '# 且 sha256 == 当前二进制实际哈希；任一不一致直接报错退出（旧 dist 不能冒充新版本包）。',
  `FWArmy ${JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version}`,
  `builtAt=${new Date().toISOString()}`,
  `node=${process.version}`,
  `platform=${process.platform}-${process.arch}`,
  `exe=${EXE}`,
  `size=${fs.statSync(outExe).size}`,
  `sha256=${sha256(outExe)}`,
].join('\n') + '\n';
fs.writeFileSync(path.join(OUT, 'BUILD-INFO.txt'), info, 'utf8');
console.log(info.trim());

if (!SKIP_SMOKE) {
  console.log('[5/5] 冒烟：--version + 启动/健康检查/关闭');
  const v = spawnSync(outExe, ['--version'], { encoding: 'utf8', windowsHide: true });
  if (v.status !== 0 || !/FWArmy/.test(String(v.stdout))) throw new Error('冒烟失败：--version 输出不对：' + String(v.stdout) + String(v.stderr));
  const port = await freePort();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fwarmy-sea-'));
  const child = (await import('node:child_process')).spawn(outExe, ['--server', '--port=' + port, '--host=127.0.0.1', '--data=' + tmp, '--no-open'], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
  let exited = false;
  child.once('exit', () => { exited = true; });
  try {
    let h = null;
    for (let i = 0; i < 80 && !h && !exited; i++) {
      await new Promise((r) => setTimeout(r, 100));
      try { h = await (await fetch(`http://127.0.0.1:${port}/api/health`, { signal: AbortSignal.timeout(500) })).json(); } catch { /* retry */ }
    }
    if (!h || h.server !== 'fwarmy-relay') throw new Error('冒烟失败：单文件没有起来或健康检查不对');
    const page = await (await fetch(`http://127.0.0.1:${port}/`)).text();
    if (!/FWArmy/.test(page) || !/id="credTable"/.test(page)) throw new Error('冒烟失败：管理页没有正确内嵌');
    /** 第 65 轮用户口径：首次启动**不自动生成**凭据，由管理页手动生成 */
    const fr = await (await fetch(`http://127.0.0.1:${port}/api/admin/first-credential`)).json();
    if (!fr.ok || fr.pending !== false || fr.token) throw new Error('冒烟失败：首次启动不应自动生成凭据');
    const mk = await (await fetch(`http://127.0.0.1:${port}/api/admin/credentials`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: '冒烟凭据', limits: { ratePerMin: 120, dailyRequests: 10, totalBytes: 1048576 } }),
    })).json();
    if (!mk.ok || !mk.token || mk.credential?.limits?.dailyRequests !== 10 || mk.credential?.limits?.totalBytes !== 1048576) {
      throw new Error('冒烟失败：手动生成凭据/新限额字段不生效');
    }
    await fetch(`http://127.0.0.1:${port}/api/admin/shutdown`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    for (let i = 0; i < 50 && !exited; i++) await new Promise((r) => setTimeout(r, 100));
  } finally {
    if (!exited) { try { child.kill(); } catch { /* noop */ } }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log('冒烟通过：单文件启动、管理页、手动凭据（新限额字段）、关闭均正常');
}
if (!process.argv.includes('--keep-build')) { try { fs.rmSync(BUILD, { recursive: true, force: true }); } catch { /* noop */ } }
console.log(`完成：${outExe}`);
