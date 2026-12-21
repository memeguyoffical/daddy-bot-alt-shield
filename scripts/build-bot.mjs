import { mkdir, stat } from 'node:fs/promises';
import { build } from 'esbuild';

await mkdir('dist/bot', { recursive: true });
await build({
  entryPoints: ['src/bot/index.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  packages: 'external',
  outfile: 'dist/bot/index.js',
  logLevel: 'warning',
});

const out = await stat('dist/bot/index.js');
console.log(`Built dist/bot/index.js (${(out.size / 1024).toFixed(1)} KiB). Run with: node dist/bot/index.js`);
