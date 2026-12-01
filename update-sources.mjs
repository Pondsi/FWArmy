// 更新源归一化与裁决（纯函数，Node SEA 自动打包）：GitHub + Gitee 双源，只选最高有效稳定版。
// 单源失败由调用方降级；同版本不同产物哈希/大小 => 冲突失败关闭，绝不静默选一个。

export function parseSemver(raw) {
  const s = String(raw || '').trim().replace(/^v/i, '');
  const m = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(s);
  if (!m) return null;
  const pre = m[4] ? m[4].split('.') : [];
  if (pre.some((x) => !/^[0-9A-Za-z-]+$/.test(x))) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre, raw: s };
}

export function compareVersion(a, b) {
  const A = parseSemver(a), B = parseSemver(b);
  if (!A || !B) throw new Error('invalid-semver');
  for (const k of ['major', 'minor', 'patch']) {
    if (A[k] !== B[k]) return A[k] < B[k] ? -1 : 1;
  }
  if (!A.pre.length && !B.pre.length) return 0;
  if (!A.pre.length) return 1;
  if (!B.pre.length) return -1;
  const n = Math.max(A.pre.length, B.pre.length);
  for (let i = 0; i < n; i++) {
    const x = A.pre[i], y = B.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    const xn = /^\d+$/.test(x), yn = /^\d+$/.test(y);
    if (xn && yn) return Number(x) < Number(y) ? -1 : 1;
    if (xn !== yn) return xn ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

function assetSuffix(platform) {
  if (platform === 'win-x64') return '-win-x64.zip';
  if (platform === 'macos-x64') return '-macos-x64.tar.gz';
  if (platform === 'macos-arm64') return '-macos-arm64.tar.gz';
  if (platform === 'linux-x64') return '-linux-x64.tar.gz';
  return '';
}

export function normalizeRelease(source, j, assets, platform) {
  if (!j || typeof j !== 'object') throw new Error('release-malformed');
  if (j.draft || j.prerelease) throw new Error('release-not-stable');
  const tag = String(j.tag_name || j.tag || '').trim();
  const version = tag.replace(/^v/i, '');
  if (!parseSemver(version)) throw new Error('release-invalid-semver');
  const suffix = assetSuffix(platform);
  const list = Array.isArray(assets) ? assets : [];
  const asset = suffix ? list.find((a) => String(a?.name || '').endsWith(suffix)) : null;
  const sums = list.find((a) => String(a?.name || '') === 'SHA256SUMS');
  return {
    source, version, tag,
    name: String(j.name || '').slice(0, 160),
    publishedAt: String(j.published_at || j.created_at || j.updated_at || ''),
    notes: String(j.body || j.description || '').slice(0, 6000),
    url: String(j.html_url || ''),
    sumsUrl: sums ? String(sums.browser_download_url || sums.url || '') : '',
    asset: asset ? {
      name: String(asset.name || ''), size: Number(asset.size) || 0,
      url: String(asset.browser_download_url || asset.url || ''),
      sha256: String(asset.digest || asset.sha256 || '').replace(/^sha256:/i, '').toLowerCase(),
    } : null,
  };
}

export function chooseUpdate(candidates) {
  const ok = candidates.filter((c) => c && c.ok && c.release && c.release.asset);
  if (!ok.length) return null;
  ok.sort((a, b) => compareVersion(b.release.version, a.release.version));
  const top = ok[0];
  const same = ok.filter((c) => compareVersion(c.release.version, top.release.version) === 0);
  for (const c of same.slice(1)) {
    const a = top.release.asset, b = c.release.asset;
    if (a.name !== b.name || a.size !== b.size || (a.sha256 && b.sha256 && a.sha256 !== b.sha256)) {
      const e = new Error('update-source-conflict');
      e.code = 'update-source-conflict';
      throw e;
    }
  }
  const alternates = same.slice(1).map((c) => c.release);
  return { ...top.release, alternates };
}
