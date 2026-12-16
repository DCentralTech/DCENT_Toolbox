// Tests for scripts/sync-fleet.mjs — the W13-H F-2 fleet-GUI mount wiring.
//
// Zero npm dependencies: Node's built-in test runner (node --test scripts/),
// matching the shell's no-test-framework scaffold posture. Run: npm test.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  rewriteIndexHtml,
  syncDist,
  writePlaceholder,
  DEFAULT_FLEET_DIST,
} from './sync-fleet.mjs';

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sync-fleet-test-'));
}

// ---------------------------------------------------------------------------
// Base-path rewrite (the mount-critical adaptation)
// ---------------------------------------------------------------------------

test('rewriteIndexHtml: root-absolute src/href become document-relative', () => {
  const html =
    '<script type="module" crossorigin src="/assets/index-ABC.js"></script>\n' +
    '<link rel="stylesheet" crossorigin href="/assets/index-DEF.css">';
  const out = rewriteIndexHtml(html);
  assert.equal(
    out,
    '<script type="module" crossorigin src="./assets/index-ABC.js"></script>\n' +
      '<link rel="stylesheet" crossorigin href="./assets/index-DEF.css">',
  );
});

test('rewriteIndexHtml: the real fleet-manager dist index.html shape rewrites fully', () => {
  // Byte-shape of projects/fleet-manager/dist/index.html as built by the
  // W13-H desk lane (vite default base "/", hashed asset names).
  const html = [
    '<!doctype html>',
    '<html lang="en">',
    '  <head>',
    '    <meta charset="UTF-8" />',
    '    <meta name="viewport" content="width=device-width, initial-scale=1.0" />',
    '    <meta name="color-scheme" content="dark" />',
    '    <title>DCENT Fleet Manager</title>',
    '    <script type="module" crossorigin src="/assets/index-rQU6tIrh.js"></script>',
    '    <link rel="stylesheet" crossorigin href="/assets/index-3WSoLanV.css">',
    '  </head>',
    '  <body>',
    '    <div id="root"></div>',
    '  </body>',
    '</html>',
  ].join('\n');
  const out = rewriteIndexHtml(html);
  assert.ok(!/src="\/assets\//.test(out), 'script ref must be relative');
  assert.ok(!/href="\/assets\//.test(out), 'stylesheet ref must be relative');
  // The rewrite prepends "." to the value: "/assets/x" -> "./assets/x".
  assert.match(out, /src="\.\/assets\/index-rQU6tIrh\.js"/);
  assert.match(out, /href="\.\/assets\/index-3WSoLanV\.css"/);
});

test('rewriteIndexHtml: absolute http(s) and protocol-relative URLs untouched', () => {
  const html =
    '<a href="https://d-central.tech/fund/">fund</a>' +
    '<script src="//cdn.example.com/x.js"></script>' +
    '<img src="data:image/png;base64,AAAA">';
  assert.equal(rewriteIndexHtml(html), html);
});

test('rewriteIndexHtml: already-relative and in-page fragment refs untouched', () => {
  const html = '<script src="./assets/a.js"></script><a href="#plan">plan</a>';
  assert.equal(rewriteIndexHtml(html), html);
});

test('rewriteIndexHtml: single-quoted root-absolute refs also rewrite', () => {
  assert.equal(
    rewriteIndexHtml("<link href='/assets/x.css'>"),
    "<link href='./assets/x.css'>",
  );
});

// ---------------------------------------------------------------------------
// syncDist (recursive copy + html rewrite + manifest)
// ---------------------------------------------------------------------------

test('syncDist: copies the tree, rewrites html, leaves assets byte-identical', () => {
  const src = tmpDir();
  const dest = tmpDir();
  fs.mkdirSync(path.join(src, 'assets'), { recursive: true });
  const assetJs = 'console.log("fleet");\n';
  const assetCss = 'body{background:#15171c}\n';
  fs.writeFileSync(
    path.join(src, 'index.html'),
    '<script type="module" src="/assets/index-XYZ.js"></script>' +
      '<link rel="stylesheet" href="/assets/index-XYZ.css">',
  );
  fs.writeFileSync(path.join(src, 'assets', 'index-XYZ.js'), assetJs);
  fs.writeFileSync(path.join(src, 'assets', 'index-XYZ.css'), assetCss);

  const manifest = syncDist({ src, dest });

  assert.equal(manifest.mode, 'synced');
  assert.equal(manifest.files.length, 3);
  assert.equal(manifest.rewrittenHtml.length, 1);
  assert.equal(
    fs.readFileSync(path.join(dest, 'index.html'), 'utf8'),
    '<script type="module" src="./assets/index-XYZ.js"></script>' +
      '<link rel="stylesheet" href="./assets/index-XYZ.css">',
  );
  // Asset bytes pass through untouched (hashed filenames must never drift).
  assert.equal(fs.readFileSync(path.join(dest, 'assets', 'index-XYZ.js'), 'utf8'), assetJs);
  assert.equal(fs.readFileSync(path.join(dest, 'assets', 'index-XYZ.css'), 'utf8'), assetCss);
});

test('syncDist: replaces a stale previous copy (no leftover hashed files)', () => {
  const src = tmpDir();
  const dest = tmpDir();
  fs.mkdirSync(path.join(src, 'assets'), { recursive: true });
  fs.writeFileSync(path.join(src, 'index.html'), '<script src="/assets/index-OLD.js"></script>');
  fs.writeFileSync(path.join(src, 'assets', 'index-OLD.js'), 'old');

  syncDist({ src, dest }); // first sync
  assert.ok(fs.existsSync(path.join(dest, 'assets', 'index-OLD.js')));

  // Simulate a rebuild with a new content hash: the old bundle is gone
  // from src, and dest must mirror that exactly (rmSync + fresh copy).
  fs.rmSync(path.join(src, 'assets', 'index-OLD.js'));
  fs.writeFileSync(path.join(src, 'index.html'), '<script src="/assets/index-NEW.js"></script>');
  fs.writeFileSync(path.join(src, 'assets', 'index-NEW.js'), 'new');

  syncDist({ src, dest }); // second sync must drop the stale bundle in dest
  assert.ok(fs.existsSync(path.join(dest, 'assets', 'index-NEW.js')));
  assert.ok(
    !fs.existsSync(path.join(dest, 'assets', 'index-OLD.js')),
    'stale hashed bundle must not survive a re-sync',
  );
});

// ---------------------------------------------------------------------------
// Honest placeholder
// ---------------------------------------------------------------------------

test('writePlaceholder: mounts an actionable not-built page', () => {
  const dest = tmpDir();
  const manifest = writePlaceholder(dest);
  const html = fs.readFileSync(path.join(dest, 'index.html'), 'utf8');
  assert.equal(manifest.mode, 'placeholder');
  assert.match(html, /DCENT Fleet Manager — not built/);
  assert.match(html, /npm run build/);
  assert.match(html, /projects\/fleet-manager/);
});

// ---------------------------------------------------------------------------
// Asset-presence gate against the REAL sibling build output
// ---------------------------------------------------------------------------

test('fleet GUI build output is present and mounts cleanly (asset-presence gate)', () => {
  const srcIndex = path.join(DEFAULT_FLEET_DIST, 'index.html');
  if (!fs.existsSync(srcIndex)) {
    assert.fail(
      `fleet GUI build output missing: ${srcIndex} not found. ` +
        'Run `npm install && npm run build` in projects/fleet-manager, then re-run this suite.',
    );
  }
  const dest = tmpDir();
  const manifest = syncDist({ src: DEFAULT_FLEET_DIST, dest });
  assert.equal(manifest.mode, 'synced');

  const mountedIndex = fs.readFileSync(path.join(dest, 'index.html'), 'utf8');
  // No root-absolute refs may remain: they would 404 against the shell root.
  assert.ok(!/(src|href)=["']\/(?!\/)/.test(mountedIndex), 'mounted index must be fully relative');

  // The hashed JS + CSS bundles the index references must actually be there.
  const jsRefs = [...mountedIndex.matchAll(/src="([^"]+\.js)"/g)].map((m) => m[1]);
  const cssRefs = [...mountedIndex.matchAll(/href="([^"]+\.css)"/g)].map((m) => m[1]);
  assert.ok(jsRefs.length >= 1, 'index.html must reference at least one JS bundle');
  assert.ok(cssRefs.length >= 1, 'index.html must reference at least one CSS bundle');
  for (const ref of [...jsRefs, ...cssRefs]) {
    const file = path.join(dest, ref);
    assert.ok(
      fs.existsSync(file) && fs.statSync(file).size > 0,
      `referenced asset must exist and be non-empty: ${ref}`,
    );
  }
});
