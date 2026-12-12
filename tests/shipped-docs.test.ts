// The npm tarball ships only the files named in package.json `files`. A shipped markdown file must not
// point to a file that is not shipped (the project instructions file, a private handover document).
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const ROOT = new URL('../', import.meta.url);
const pkg = JSON.parse(readFileSync(new URL('package.json', ROOT), 'utf8')) as { files: string[] };

function shipped(): string[] {
  const out: string[] = [];
  for (const f of pkg.files) {
    if (f.endsWith('.md') && !f.includes('*')) out.push(f);
    else if (f === 'docs/*.md')
      for (const d of readdirSync(new URL('docs/', ROOT)))
        if (d.endsWith('.md')) out.push(`docs/${d}`);
  }
  return out;
}

describe('shipped markdown files', () => {
  const files = shipped();
  it('are found', () => {
    expect(files).toEqual(expect.arrayContaining(['README.md', 'SECURITY.md', 'CHANGELOG.md']));
    expect(files.length).toBeGreaterThan(15);
  });
  it('never name the project instructions file or a private handover document', () => {
    for (const f of files) {
      const text = readFileSync(new URL(f, ROOT), 'utf8');
      expect(text, f).not.toMatch(/CLAUDE\.md/);
      expect(text, f).not.toMatch(/uebergabe/i);
    }
  });
  it('relative links point to a shipped file', () => {
    const set = new Set([...files, ...pkg.files]);
    for (const f of files) {
      const text = readFileSync(new URL(f, ROOT), 'utf8');
      for (const m of text.matchAll(/\]\((?!https?:|#|mailto:)([^)#\s]+)(?:#[^)]*)?\)/g)) {
        const base = f.includes('/') ? f.slice(0, f.lastIndexOf('/') + 1) : '';
        const target = new URL(m[1] as string, new URL(base, ROOT)).pathname.replace(
          new URL(ROOT).pathname,
          '',
        );
        expect(existsSync(new URL(target, ROOT)), `${f} -> ${m[1]}`).toBe(true);
        expect(set.has(target), `${f} -> ${m[1]} is not shipped`).toBe(true);
      }
    }
  });
});
