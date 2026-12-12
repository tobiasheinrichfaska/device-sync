// The code block of "Concurrent changes of the state" in docs/group.md uses the real signatures:
// it is extracted and typechecked under strict TypeScript against src/index.ts.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { expect, it } from 'vitest';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const SRC_INDEX = join(ROOT, 'src', 'index.ts');
const DOC = readFileSync(join(ROOT, 'docs', 'group.md'), 'utf8');
const start = DOC.indexOf('\n## Concurrent changes of the state');
const SECTION = DOC.slice(start, DOC.indexOf('\n## ', start + 4));
const program = [...SECTION.matchAll(/```ts\n([\s\S]*?)```/g)]
  .map((m) => m[1] as string)
  .join('\n');

it('the section has a code block that imports only the package', () => {
  expect(start).toBeGreaterThan(-1);
  expect(program).toContain('getGroupState(p.store, p.wrapKey, p.dataSet, { appId: p.appId })');
  expect(program).toContain('putGroupState(p.store, p.wrapKey, accepted.state');
  expect(program).toContain('await acceptGrant({');
  expect(new Set([...program.matchAll(/from '([^']+)'/g)].map((m) => m[1]))).toEqual(
    new Set(['device-sync']),
  );
});

it('the block typechecks under strict TypeScript', () => {
  const virtual = join(ROOT, 'tests', '__group-snippet.ts');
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
  const diagnostics = ts
    .getPreEmitDiagnostics(ts.createProgram([virtual], options, host))
    .filter((d) => d.file?.fileName === virtual)
    .map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n'));
  expect(diagnostics).toEqual([]);
});
