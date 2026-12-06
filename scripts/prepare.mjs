// npm "prepare" step: build the CLI (dist/cli.js) when it is missing.
//
// npm runs this after `npm install` / `npm ci` in a checkout and before packing
// a git dependency, which is how pre-commit installs the agent-xray hook from
// source. An existing dist/cli.js is left alone; run `npm run build:cli` to
// rebuild it after changing the source. Plain JavaScript so it runs on every
// supported Node version.

import { existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

if (!existsSync(join(root, 'dist', 'cli.js'))) {
  const vite = join(root, 'node_modules', 'vite', 'bin', 'vite.js');
  if (!existsSync(vite)) {
    console.warn('agent-xray: dist/cli.js is missing and Vite is not installed. Run "npm install", then "npm run build:cli".');
  } else {
    const result = spawnSync(process.execPath, [vite, 'build', '--config', 'vite.cli.config.ts', '--logLevel', 'warn'], { cwd: root, stdio: 'inherit' });
    process.exitCode = result.status ?? 1;
  }
}
