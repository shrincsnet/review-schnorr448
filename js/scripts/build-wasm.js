#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(SCRIPT_DIR, '..');

const VALID_OPTIMIZE_MODES = new Set([
  'ReleaseSmall',
  'ReleaseFast',
  'ReleaseSafe',
  'Debug',
]);

/**
 * Resolves the bundled (or repository-level) Zig and C header source trees.
 */
export function resolveZigSources(pkgRoot = PKG_ROOT) {
  const zigDir = path.join(pkgRoot, 'zig');
  const bundledProtoCApi = path.join(zigDir, 'src', 'c_api.zig');
  let protoSrc;
  let protoInclude;
  let decafRoot;

  if (fs.existsSync(bundledProtoCApi) && fs.statSync(bundledProtoCApi).isFile()) {
    protoSrc = fs.realpathSync(path.join(zigDir, 'src'));
    protoInclude = fs.realpathSync(path.join(zigDir, 'include'));
    decafRoot = path.join(zigDir, 'decaf448');
  } else {
    const repoRoot = path.resolve(pkgRoot, '..');
    protoSrc = path.join(repoRoot, 'src');
    protoInclude = path.join(repoRoot, 'include');
    decafRoot = path.join(repoRoot, 'deps', 'decaf448.zig');
  }

  const decafSrc = fs.realpathSync(path.join(decafRoot, 'src'));
  const decafInclude = fs.realpathSync(path.join(decafRoot, 'include'));
  const protoCApi = path.join(protoSrc, 'c_api.zig');
  const decafCApi = path.join(decafSrc, 'c_api.zig');
  const decafModRoot = path.join(decafSrc, 'root.zig');

  if (!fs.existsSync(protoCApi)) {
    throw new Error(`missing schnorr448 Zig sources under ${protoSrc}`);
  }
  if (!fs.existsSync(decafCApi) || !fs.existsSync(decafModRoot)) {
    throw new Error(
      `missing decaf448.zig sources under ${decafRoot}; initialize submodules with \`git submodule update --init --recursive\``,
    );
  }

  return {
    protoSrc,
    protoInclude,
    decafSrc,
    decafInclude,
    protoCApi,
    decafCApi,
    decafModRoot,
  };
}

function collectFilesSorted(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFilesSorted(full, out);
    } else if (entry.isFile() && (entry.name.endsWith('.zig') || entry.name.endsWith('.h'))) {
      out.push(full);
    }
  }
  out.sort();
  return out;
}

/**
 * Computes a non-cryptographic 64-bit FNV-1a cache stamp over source metadata and build settings.
 */
function computeSourceStamp(sources, zigBin, optimize) {
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const feed = (str) => {
    for (let i = 0; i < str.length; i++) {
      hash ^= BigInt(str.charCodeAt(i) & 0xff);
      hash = (hash * prime) & 0xffffffffffffffffn;
    }
  };

  feed(`zig=${zigBin}|opt=${optimize}|`);
  const dirs = [
    sources.protoSrc,
    sources.protoInclude,
    sources.decafSrc,
    sources.decafInclude,
  ];
  for (const dir of dirs) {
    for (const file of collectFilesSorted(dir)) {
      const st = fs.statSync(file);
      feed(`${path.basename(file)}:${st.size}:${Math.trunc(st.mtimeMs)};`);
    }
  }
  return hash.toString(16).padStart(16, '0');
}

/**
 * Returns the deterministic cache file path inside `os.tmpdir()` for the current Zig sources.
 */
export function getDefaultWasmCachePath(options = {}) {
  const zigBin = options.zigBin ?? process.env.ZIG ?? 'zig';
  const optimize = options.optimize ?? process.env.SCHNORR448_ZIG_OPTIMIZE ?? 'ReleaseSmall';
  if (!VALID_OPTIMIZE_MODES.has(optimize)) {
    throw new Error(`invalid SCHNORR448_ZIG_OPTIMIZE mode: ${optimize}`);
  }
  const sources = resolveZigSources(options.pkgRoot);
  const stamp = computeSourceStamp(sources, zigBin, optimize);
  return path.join(
    os.tmpdir(),
    'schnorr448-wasm-cache-v1',
    `schnorr448-${optimize}-${stamp}.wasm`,
  );
}

/**
 * Compiles `schnorr448.wasm` (`wasm32-freestanding`, zero imports) using isolated Zig cache dirs.
 *
 * When `options.outFile` is omitted, caches and reuses the compiled `.wasm` inside `os.tmpdir()`
 * so no untracked build artifacts are ever written into the repository tree.
 */
export function buildWasm(options = {}) {
  const zigBin = options.zigBin ?? process.env.ZIG ?? 'zig';
  const optimize = options.optimize ?? process.env.SCHNORR448_ZIG_OPTIMIZE ?? 'ReleaseSmall';
  if (!VALID_OPTIMIZE_MODES.has(optimize)) {
    throw new Error(`invalid SCHNORR448_ZIG_OPTIMIZE mode: ${optimize}`);
  }

  const sources = resolveZigSources(options.pkgRoot);
  const targetPath = options.outFile
    ? path.resolve(options.outFile)
    : getDefaultWasmCachePath({ zigBin, optimize, pkgRoot: options.pkgRoot });

  if (!options.force && !options.outFile && fs.existsSync(targetPath)) {
    const st = fs.statSync(targetPath);
    if (st.isFile() && st.size > 0) {
      return targetPath;
    }
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), `schnorr448-zig-${process.pid}-`));
  const localCacheDir = path.join(workDir, 'zig-local-cache');
  const globalCacheDir = path.join(workDir, 'zig-global-cache');
  fs.mkdirSync(localCacheDir, { recursive: true });
  fs.mkdirSync(globalCacheDir, { recursive: true });

  const env = {
    ...process.env,
    ZIG_LOCAL_CACHE_DIR: localCacheDir,
    ZIG_GLOBAL_CACHE_DIR: globalCacheDir,
  };

  try {
    const decafObj = path.join(workDir, 'decaf448.o');
    const builtWasm = path.join(workDir, 'schnorr448.wasm');

    execFileSync(
      zigBin,
      [
        'build-obj',
        `-O${optimize}`,
        '-target',
        'wasm32-freestanding',
        `-femit-bin=${decafObj}`,
        `-Mroot=${sources.decafCApi}`,
      ],
      { env, stdio: 'pipe' },
    );

    execFileSync(
      zigBin,
      [
        'build-exe',
        '-fno-entry',
        '-rdynamic',
        `-O${optimize}`,
        '-target',
        'wasm32-freestanding',
        `-femit-bin=${builtWasm}`,
        decafObj,
        '--dep',
        'decaf448',
        `-Mroot=${sources.protoCApi}`,
        `-Mdecaf448=${sources.decafModRoot}`,
      ],
      { env, stdio: 'pipe' },
    );

    const outDir = path.dirname(targetPath);
    fs.mkdirSync(outDir, { recursive: true });
    const stagePath = path.join(
      outDir,
      `.schnorr448.wasm.tmp.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}`,
    );
    fs.copyFileSync(builtWasm, stagePath);
    try {
      fs.renameSync(stagePath, targetPath);
    } catch (err) {
      try {
        fs.unlinkSync(stagePath);
      } catch {
        // Ignore cleanup failure on concurrent atomic rename race.
      }
      if (!fs.existsSync(targetPath)) {
        throw err;
      }
    }

    return targetPath;
  } catch (err) {
    const stderr = err && typeof err === 'object' && 'stderr' in err && err.stderr
      ? `\n${Buffer.from(err.stderr).toString('utf8')}`
      : '';
    throw new Error(
      `failed to compile schnorr448.wasm with \`${zigBin}\`: ${err instanceof Error ? err.message : String(err)}${stderr}`,
    );
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

function parseCliArgs(argv) {
  let outFile = process.env.SCHNORR448_WASM_OUT || undefined;
  let optimize = undefined;
  let force = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--out' || arg === '-o') {
      if (i + 1 >= argv.length) {
        throw new Error(`missing path argument after ${arg}`);
      }
      outFile = argv[++i];
    } else if (arg.startsWith('--out=')) {
      outFile = arg.slice('--out='.length);
    } else if (arg === '--optimize') {
      if (i + 1 >= argv.length) {
        throw new Error('missing mode argument after --optimize');
      }
      optimize = argv[++i];
    } else if (arg.startsWith('--optimize=')) {
      optimize = arg.slice('--optimize='.length);
    } else if (arg === '--force') {
      force = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  return { outFile, optimize, force };
}

const isDirectCli =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectCli) {
  const cliOpts = parseCliArgs(process.argv.slice(2));
  const builtPath = buildWasm(cliOpts);
  process.stdout.write(`${builtPath}\n`);
}
