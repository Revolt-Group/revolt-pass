// @vitest-environment node

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect } from 'vitest';
import {
  compareSemverAsc,
  formatGitHubReleaseBody,
  parseChangelogEntries,
  resolveReleaseTitle,
} from './releaseNotes.ts';

describe('English GitHub Releases Changelog Parser & Sync Script', () => {
  it('sorts semantic versions in strict ascending order', () => {
    const versions = ['2.6.0', '1.0.0', '2.5.1', '1.4.1', '2.0.0', '1.2.1'];
    expect([...versions].sort(compareSemverAsc)).toEqual([
      '1.0.0',
      '1.2.1',
      '1.4.1',
      '2.0.0',
      '2.5.1',
      '2.6.0',
    ]);
  });

  it('parses all 16 documented versions from repository CHANGELOG.md in chronological order', () => {
    const changelogPath = path.resolve(process.cwd(), 'CHANGELOG.md');
    const markdown = fs.readFileSync(changelogPath, 'utf8');
    const entries = parseChangelogEntries(markdown);

    expect(entries.map((e) => e.tag)).toEqual([
      'v1.0.0',
      'v1.1.0',
      'v1.2.0',
      'v1.2.1',
      'v1.3.0',
      'v1.3.1',
      'v1.4.0',
      'v1.4.1',
      'v1.5.0',
      'v2.0.0',
      'v2.0.1',
      'v2.5.0',
      'v2.5.1',
      'v2.5.2',
      'v2.6.0',
      'v2.6.1',
    ]);

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      expect(entry.body.length).toBeGreaterThan(80);
      expect(resolveReleaseTitle(entry.version, entry.body)).toContain(entry.tag);

      const prevTag = i > 0 ? entries[i - 1].tag : null;
      const rendered = formatGitHubReleaseBody(entry, prevTag);
      expect(rendered).toContain('CHANGELOG.es.md');
      if (prevTag) {
        expect(rendered).toContain(`/compare/${prevTag}...${entry.tag}`);
      } else {
        expect(rendered).toContain(`/commits/${entry.tag}`);
      }
    }
  });

  it('derives a clean fallback English release title for future versions', () => {
    const futureBody = '### Added\n- **Native Desktop Application (Tauri v2 + Rust):** Ultra-lightweight binary.';
    expect(resolveReleaseTitle('2.7.0', futureBody)).toBe(
      'v2.7.0 — Native Desktop Application (Tauri v2 + Rust)'
    );
    expect(resolveReleaseTitle('9.9.9', 'Minor internal maintenance.')).toBe('Revolt Pass v9.9.9');
  });

  it('executes scripts/sync-github-releases.mjs --dry-run cleanly on Node', () => {
    const scriptPath = path.resolve(process.cwd(), 'scripts/sync-github-releases.mjs');
    const output = execFileSync(process.execPath, [scriptPath, '--dry-run'], {
      encoding: 'utf8',
    });

    expect(output).toContain('[dry-run] Parsed 16 CHANGELOG.md releases');
    expect(output).toContain('v1.0.0');
    expect(output).toContain('v2.6.0');
    expect(output).toContain('v2.6.1');
  });
});
