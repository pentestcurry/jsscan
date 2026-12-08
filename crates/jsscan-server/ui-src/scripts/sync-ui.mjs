// Sync Vite output (dist/) into the Rust-embedded ../ui/ tree.
//
// The Rust server embeds ../ui with include_bytes! and serves precompressed
// .gz companions, so this step must:
//   1. copy dist/ -> ../ui/ (clean, deterministic names from vite.config.ts)
//   2. gzip every .js/.css beside its source (embedded, never recompressed
//      on the request path)
//   3. regenerate ../ui/manifest.json (chunk/font list) so src/ui.rs never
//      has to be hand-edited when a route is added — the build fails loudly
//      here instead of 404ing in the browser later.
//
// Usage: node scripts/sync-ui.mjs   (run after `pnpm build` / `vite build`)
import { createGzip } from 'node:zlib';
import { pipeline } from 'node:stream/promises';
import { createReadStream, createWriteStream, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const out = join(here, '..', '..', 'ui');

if (!existsSync(join(dist, 'app.js'))) {
  console.error(`sync-ui: ${dist}/app.js missing — run the Vite build first`);
  process.exit(1);
}

function walk(dir, base = dir, acc = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, base, acc);
    else acc.push(relative(base, full).split('\\').join('/'));
  }
  return acc;
}

const files = walk(dist).sort();
// Rollup names code-split CSS styles2.css regardless of source file.
// The Network VAPT sheet (imported by NetEngagementView) must land as
// netvapt.css — the stable name RouteView injects and ui.rs embeds.
// styles.css is the entry sheet by elimination; assert exactly one
// extra stylesheet so a future split fails here, not in the browser.
const extraCss = files.filter((f) => f.endsWith('.css') && f !== 'styles.css');
if (extraCss.length !== 1) {
  console.error(`sync-ui: expected exactly 1 code-split stylesheet, found ${extraCss.length} (${extraCss.join(', ')})`);
  process.exit(1);
}
const rename = new Map([[extraCss[0], 'netvapt.css']]);
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const chunks = [];
const fonts = [];
const outFiles = [];
for (const rel of files) {
  const outRel = rename.get(rel) ?? rel;
  outFiles.push(outRel);
  const dest = join(out, outRel);
  mkdirSync(dirname(dest), { recursive: true });
  const data = readFileSync(join(dist, rel));
  writeFileSync(dest, data);
  if (/\.(js|css)$/.test(rel)) {
    await pipeline(createReadStream(join(dist, rel)), createGzip({ level: 9 }), createWriteStream(`${dest}.gz`));
  }
  if (outRel.startsWith('chunks/') && outRel.endsWith('.js')) chunks.push(outRel.slice('chunks/'.length));
  if (outRel.startsWith('fonts/')) fonts.push(outRel);
}

const entry = ['app.js', 'styles.css', 'netvapt.css', 'index.html'].filter((n) => outFiles.includes(n));
const manifest = { entry, chunks: chunks.sort(), fonts: fonts.sort() };
writeFileSync(join(out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`sync-ui: ${files.length} files -> ${relative(join(here, '..', '..'), out)}/ (${manifest.chunks.length} chunks, ${manifest.fonts.length} fonts)`);
