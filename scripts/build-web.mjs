import { copyFile, mkdir, stat } from 'node:fs/promises';
import { build } from 'esbuild';

await mkdir('dist/web/assets', { recursive: true });
await copyFile('src/web/verify.css', 'dist/web/assets/verify.css');

const result = await build({
  entryPoints: ['src/web/verify-client.ts'],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['es2020', 'chrome90', 'firefox90', 'safari15'],
  outfile: 'dist/web/assets/verify.js',
  define: { 'process.env.NODE_ENV': '"production"' },
  logLevel: 'warning',
  metafile: true,
});

const out = await stat('dist/web/assets/verify.js');
const inputs = Object.keys(result.metafile.inputs).filter((p) => p.includes('fingerprintjs'));
console.log(`Built dist/web/assets/verify.js (${(out.size / 1024).toFixed(1)} KiB), FingerprintJS bundled locally: ${inputs.length > 0 ? 'yes' : 'no'}.`);
