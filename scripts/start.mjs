import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const binName = process.platform === 'win32' ? 'blindpass-server.exe' : 'blindpass-server';
const serverBin = resolve(root, 'target', 'release', binName);

if (!existsSync(serverBin)) {
  console.error(`Missing ${serverBin}. Run "npm run build" first.`);
  process.exit(1);
}

const args = ['--bind', '127.0.0.1', '--port', '8788', '--static', resolve(root, 'app', 'dist'), '--open'];
const child = spawn(serverBin, args, { stdio: 'inherit', cwd: root });
child.on('exit', (code) => process.exit(code ?? 0));
process.on('SIGINT', () => child.kill('SIGINT'));
process.on('SIGTERM', () => child.kill('SIGTERM'));
