import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const distDir = resolve(root, 'dist');

rmSync(distDir, { recursive: true, force: true });

const tscBin = resolve(root, 'node_modules', '.bin', 'tsc');
execFileSync(tscBin, ['-p', 'tsconfig.esm.json'], { cwd: root, stdio: 'inherit' });
execFileSync(tscBin, ['-p', 'tsconfig.cjs.json'], { cwd: root, stdio: 'inherit' });

mkdirSync(resolve(distDir, 'esm'), { recursive: true });
mkdirSync(resolve(distDir, 'cjs'), { recursive: true });

writeFileSync(
  resolve(distDir, 'esm', 'package.json'),
  JSON.stringify({ type: 'module' }, null, 2) + '\n',
);
writeFileSync(
  resolve(distDir, 'cjs', 'package.json'),
  JSON.stringify({ type: 'commonjs' }, null, 2) + '\n',
);

// Make CJS require('node-middleware') directly callable like app.use(earlyBlock())
// while preserving all named exports (earlyBlockProbes, hasPathTraversal, etc.).
const cjsIndexPath = resolve(distDir, 'cjs', 'index.js');
const cjsContent = readFileSync(cjsIndexPath, 'utf8');
writeFileSync(
  cjsIndexPath,
  `${cjsContent}\nmodule.exports = Object.assign(exports.earlyBlock, exports);\n`,
);

console.log('Build complete: dist/esm, dist/cjs, dist/types');
