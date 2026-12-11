import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parse } from '@babel/parser';

const root = fileURLToPath(new URL('../../', import.meta.url));
const require = createRequire(import.meta.url);
const compiler = join(dirname(require.resolve('typescript/package.json')), 'bin/tsc');

export function runCompiler(args, cwd = root) {
  try {
    return execFileSync(process.execPath, [compiler, ...args], { cwd, encoding: 'utf8' });
  } catch (error) {
    throw new Error(error.stdout?.trim() || error.stderr?.trim() || error.message, { cause: error });
  }
}

export function emitDeclarations() {
  const directory = mkdtempSync(join(tmpdir(), 'oidc-provider-declarations-'));
  try {
    runCompiler(['--project', 'tsconfig.types.json', '--outDir', directory]);
    const files = readdirSync(directory, { recursive: true }).filter((file) => file.endsWith('.d.ts'));
    return new Map(files.map((file) => [file.replaceAll('\\', '/'), readFileSync(join(directory, file), 'utf8')]));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function relativeImports(value, imports) {
  if (Array.isArray(value)) {
    for (const element of value) relativeImports(element, imports);
  } else if (value && typeof value === 'object' && typeof value.type === 'string') {
    const source = value.type === 'TSExternalModuleReference' ? value.expression : value.source;
    if (source?.type === 'StringLiteral' && source.value.startsWith('.')) imports.add(source.value);
    for (const child of Object.values(value)) relativeImports(child, imports);
  }
}

export function reachableDeclarations(files, entries) {
  const reachable = new Map();
  const pending = new Set(entries);
  for (const file of pending) {
    const declaration = files.get(file);
    if (declaration === undefined) throw new Error(`Missing declaration ${file}`);
    reachable.set(file, declaration);
    const ast = parse(declaration, { sourceType: 'module', plugins: ['typescript'] });
    const imports = new Set();
    relativeImports(ast.program, imports);
    for (const specifier of imports) {
      const target = posix.join(posix.dirname(file), specifier.replace(/\.js$/, '.d.ts'));
      if (!files.has(target)) throw new Error(`Could not resolve ${specifier} in ${file}`);
      pending.add(target);
    }
  }
  return reachable;
}
