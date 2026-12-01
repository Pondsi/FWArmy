export const PUBLIC_DOCS = ['README.md', 'LICENSE', 'SPONSORS.md', '说明.md'];
export const SCREENSHOTS = ['readme-admin.png', 'readme-admin-zh.png', 'readme-ports-en.png', 'readme-ports-zh.png'];
export const SPONSOR_FILES = ['sponsors/wxd.png', 'sponsors/zfbd.png'];

const PACKAGE_RUNTIME = {
  'win-x64': ['FWArmy.exe', 'start.bat', 'stop.bat', 'fwarmy-headless.bat', 'fwarmy-console.bat', 'fwarmy-tray.ps1', 'set-folder-icon.bat', 'help.html'],
  'macos-x64': ['FWArmy', 'FWArmy.command', 'start.sh', 'stop.sh', 'fwarmy-headless.sh', 'fwarmy-console.sh'],
  'macos-arm64': ['FWArmy', 'FWArmy.command', 'start.sh', 'stop.sh', 'fwarmy-headless.sh', 'fwarmy-console.sh'],
  'linux-x64': ['FWArmy', 'FWArmy.desktop', 'start.sh', 'stop.sh', 'fwarmy-headless.sh', 'fwarmy-console.sh'],
};

const DIST_SCRIPTS = {
  'win-x64': ['start.bat', 'stop.bat', 'fwarmy-headless.bat', 'fwarmy-console.bat', 'fwarmy-tray.ps1'],
  'macos-x64': ['start.sh', 'stop.sh', 'fwarmy-headless.sh', 'fwarmy-console.sh', 'FWArmy.command'],
  'macos-arm64': ['start.sh', 'stop.sh', 'fwarmy-headless.sh', 'fwarmy-console.sh', 'FWArmy.command'],
  'linux-x64': ['start.sh', 'stop.sh', 'fwarmy-headless.sh', 'fwarmy-console.sh', 'FWArmy.desktop'],
};

export function packageFiles(platform) {
  if (!PACKAGE_RUNTIME[platform]) throw new Error('unsupported-platform:' + platform);
  return [...PUBLIC_DOCS, 'install.sh', 'install.ps1', 'BUILD-INFO.txt', ...PACKAGE_RUNTIME[platform]];
}

export function distFiles(platform) {
  if (!DIST_SCRIPTS[platform]) throw new Error('unsupported-platform:' + platform);
  return [...PUBLIC_DOCS, 'admin.html', 'install.sh', 'install.ps1', 'FWArmy.command', 'FWArmy.desktop', 'help.html', ...DIST_SCRIPTS[platform]];
}
