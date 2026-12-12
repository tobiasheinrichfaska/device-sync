// docs/getting-started.md is one program split into blocks. This test extracts every ```ts block,
// typechecks the whole under strict TypeScript against src/index.ts, and runs it.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';
import { expect, it } from 'vitest';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SRC_INDEX = join(ROOT, 'src', 'index.ts');
const doc = readFileSync(join(ROOT, 'docs', 'getting-started.md'), 'utf8');
const blocks = [...doc.matchAll(/```ts\n([\s\S]*?)```/g)].map((m) => m[1] as string);
const program = blocks.join('\n');

it('the document has code blocks and imports only the package', () => {
  expect(blocks.length).toBeGreaterThanOrEqual(3);
  const specifiers = [...program.matchAll(/from '([^']+)'/g)].map((m) => m[1]);
  expect(new Set(specifiers)).toEqual(new Set(['device-sync']));
});

it('the blocks typecheck under strict TypeScript', () => {
  const virtual = join(ROOT, 'tests', '__getting-started.ts');
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    noUncheckedIndexedAccess: true,
    exactOptionalPropertyTypes: true,
    noImplicitOverride: true,
    noUnusedLocals: true,
    noUnusedParameters: true,
    verbatimModuleSyntax: true,
    isolatedModules: true,
    skipLibCheck: true,
    noEmit: true,
    allowImportingTsExtensions: true,
    types: ['node'],
    baseUrl: ROOT,
    paths: { 'device-sync': [SRC_INDEX] },
  };
  const host = ts.createCompilerHost(options);
  const read = host.readFile.bind(host);
  const exists = host.fileExists.bind(host);
  const get = host.getSourceFile.bind(host);
  host.fileExists = (f) => f === virtual || exists(f);
  host.readFile = (f) => (f === virtual ? program : read(f));
  host.getSourceFile = (f, lang, onError, shouldCreate) =>
    f === virtual
      ? ts.createSourceFile(f, program, lang, true)
      : get(f, lang, onError, shouldCreate);
  const checked = ts.createProgram([virtual], options, host);
  const diagnostics = ts
    .getPreEmitDiagnostics(checked)
    .filter((d) => d.file?.fileName === virtual)
    .map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n'));
  expect(diagnostics).toEqual([]);
});

it('the blocks run: three devices, invitations, and a note reaches everybody', async () => {
  const js = ts
    .transpileModule(program, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.ESNext,
        verbatimModuleSyntax: false,
      },
    })
    .outputText.replace(/from 'device-sync'/g, `from '${pathToFileURL(SRC_INDEX).href}'`);
  const dir = mkdtempSync(join(tmpdir(), 'getting-started-'));
  const file = join(dir, 'program.mjs');
  const logs: unknown[][] = [];
  const original = console.log;
  try {
    writeFileSync(file, js);
    console.log = (...args: unknown[]) => void logs.push(args);
    await import(/* @vite-ignore */ pathToFileURL(file).href);
  } finally {
    console.log = original;
    rmSync(dir, { recursive: true, force: true });
  }
  expect(logs[0]).toEqual(['Hello from the tablet', 'Hello from the tablet']);
  expect(logs[1]).toEqual([['Phone', 'Tablet']]);
});
