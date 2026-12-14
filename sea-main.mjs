









import path from 'node:path';
import { startServer } from './server.mjs';
import { runCli, CLI_COMMANDS } from './ctl.mjs';





const rawArgs = process.argv.slice(1);
const args = (rawArgs[0] && path.resolve(rawArgs[0]) === path.resolve(process.execPath))
  ? rawArgs.slice(1)
  : rawArgs;
const first = String(args[0] || '').toLowerCase();
const isCli = CLI_COMMANDS.has(first) || first === '--version' || first === '-v' || first === '--help' || first === '-h';
const forceServer = args.includes('--server');

if (forceServer || !isCli) {
  const clean = args.filter((a) => a !== '--server');
  startServer({ argv: clean }).catch((e) => {
    console.error('FWArmy 启动失败：', (e && e.stack) || e);
    process.exit(1);
  });
} else {
  runCli(args).then((code) => process.exit(code));
}
