import fs from 'node:fs';
import path from 'node:path';
import { build } from 'esbuild';

const outDir = path.resolve('dist/renderer');
fs.mkdirSync(outDir, { recursive: true });

await build({
  entryPoints: ['src/renderer/app.ts', 'src/renderer/capture.ts'],
  outdir: outDir,
  bundle: true,
  platform: 'browser',
  target: ['chrome130'],
  format: 'iife',
  sourcemap: true,
});

for (const asset of ['index.html', 'capture.html', 'styles.css']) {
  fs.copyFileSync(path.resolve('src/renderer', asset), path.join(outDir, asset));
}

console.log('[build-renderer] Built renderer bundles into dist/renderer');
