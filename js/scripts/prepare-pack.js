#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildWasm } from './build-wasm.js';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..');
const WASM_DIR = path.join(PKG_ROOT, 'wasm');
const WASM_OUT = path.join(WASM_DIR, 'schnorr448.wasm');
const LICENSE_DST = path.join(PKG_ROOT, 'LICENSE');
const LICENSE_SRC = path.join(REPO_ROOT, 'LICENSE');

const cleanOnly = process.argv.includes('--clean');

if (cleanOnly) {
  fs.rmSync(WASM_DIR, { recursive: true, force: true });
  if (fs.existsSync(LICENSE_SRC) && fs.existsSync(LICENSE_DST)) {
    fs.rmSync(LICENSE_DST, { force: true });
  }
} else {
  fs.mkdirSync(WASM_DIR, { recursive: true });
  buildWasm({ outFile: WASM_OUT, force: true });
  if (fs.existsSync(LICENSE_SRC)) {
    fs.copyFileSync(LICENSE_SRC, LICENSE_DST);
  }
}
