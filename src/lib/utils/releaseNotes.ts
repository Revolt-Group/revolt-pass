/**
 * Pure Keep-a-Changelog Parser & English GitHub Releases Formatter.
 * Runtime-agnostic TypeScript module (zero Node.js imports) powering verification
 * and mirrored cleanly by `scripts/sync-github-releases.mjs` for Node 20 CI runners.
 */

export interface ChangelogReleaseEntry {
  version: string; // e.g. "2.6.0"
  tag: string; // e.g. "v2.6.0"
  date: string; // e.g. "2026-12-01"
  body: string;
}

export const CURATED_RELEASE_TITLES: Readonly<Record<string, string>> = {
  '1.0.0': 'v1.0.0 — Zero-Knowledge Cryptographic Core & Offline-First PWA',
  '1.1.0': 'v1.1.0 — Multi-Device Session Control, FIDO2 Passkeys & Audit Log',
  '1.2.0': 'v1.2.0 — Full Bilingual Internationalization (ES/EN)',
  '1.2.1': 'v1.2.1 — AGPLv3 Open-Source Release, Private Instance Mode & Security Policies',
  '1.3.0': 'v1.3.0 — Security Health Scorecard & HaveIBeenPwned k-Anonymity',
  '1.3.1': 'v1.3.1 — Edge Security Hardening & Sliding Session Token Rotation',
  '1.4.0': 'v1.4.0 — Universal Importers, Open Exporters & YubiKey FIDO2 Support',
  '1.4.1': 'v1.4.1 — Protobuf QR Carousel Exporter & Universal Account QR Viewer',
  '1.5.0': 'v1.5.0 — Argon2id Memory-Hard KDF, Web Push & BYOK Email Alerts',
  '2.0.0': 'v2.0.0 — Polymorphic Secrets Suite, D1 Snapshots, Trash Bin & Emergency Kit',
  '2.0.1': 'v2.0.1 — Open-Source Community Health, CI/CD & Coverage Gates',
  '2.5.0': 'v2.5.0 — ECDH P-384 Secure Sharing, MV3 Browser Extension & Duress Decoy Vault',
  '2.5.1': 'v2.5.1 — ADR-020 ZK Auth Verifier, Cross-Device Sync, MV3 Build & E2EE Folders',
  '2.5.2': 'v2.5.2 — Supply-Chain Dependency Hardening (0 Vulns) & Zero-Warning Builds',
  '2.6.0': 'v2.6.0 — Zero-Knowledge CLI (rpctl), Ephemeral Env Injection & OpenSSH Agent',
  '2.6.1': 'v2.6.1 — Comprehensive UX, Security, MV3 Extension & CLI Hardening',
};

const VERSION_HEADING_RE = /^##\s+\[(\d+\.\d+\.\d+)\]\s*-\s*(\d{4}-\d{2}-\d{2})\s*$/;

/**
 * Deterministic ascending SemVer comparator (`1.0.0` < `1.1.0` < `2.6.0`).
 */
export function compareSemverAsc(a: string, b: string): number {
  const cleanA = a.replace(/^v/i, '').split('.').map((n) => Number.parseInt(n, 10));
  const cleanB = b.replace(/^v/i, '').split('.').map((n) => Number.parseInt(n, 10));
  for (let i = 0; i < 3; i++) {
    const diff = (cleanA[i] || 0) - (cleanB[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Parses all `## [X.Y.Z] - YYYY-MM-DD` sections from a Keep-a-Changelog file
 * and returns them sorted in ascending chronological SemVer order.
 */
export function parseChangelogEntries(markdown: string): ChangelogReleaseEntry[] {
  const lines = markdown.split(/\r?\n/);
  const entries: ChangelogReleaseEntry[] = [];

  let currentVersion: string | null = null;
  let currentDate: string | null = null;
  let bodyLines: string[] = [];

  const flush = (): void => {
    if (!currentVersion || !currentDate) return;
    // Strip leading/trailing blank lines and trailing horizontal rules (`---`)
    let start = 0;
    let end = bodyLines.length;
    while (start < end && bodyLines[start].trim() === '') start += 1;
    while (end > start && (bodyLines[end - 1].trim() === '' || bodyLines[end - 1].trim() === '---')) {
      end -= 1;
    }
    const body = bodyLines.slice(start, end).join('\n').trim();
    entries.push({
      version: currentVersion,
      tag: `v${currentVersion}`,
      date: currentDate,
      body,
    });
  };

  for (const line of lines) {
    const match = line.match(VERSION_HEADING_RE);
    if (match) {
      flush();
      currentVersion = match[1];
      currentDate = match[2];
      bodyLines = [];
    } else if (currentVersion) {
      bodyLines.push(line);
    }
  }
  flush();

  return entries.sort((a, b) => compareSemverAsc(a.version, b.version));
}

/**
 * Resolves a human-friendly English GitHub Release title for a version.
 * Uses curated titles for historical milestones and automatically derives a clean
 * English title from the first bold bullet heading for future releases.
 */
export function resolveReleaseTitle(version: string, body: string): string {
  const cleanVersion = version.replace(/^v/i, '');
  const curated = CURATED_RELEASE_TITLES[cleanVersion];
  if (curated) return curated;

  const firstBoldMatch = body.match(/^-\s+\*\*([^*]+?):?\*\*/m);
  if (firstBoldMatch && firstBoldMatch[1].trim()) {
    const heading = firstBoldMatch[1].trim().replace(/:$/, '');
    return `v${cleanVersion} — ${heading}`;
  }

  return `Revolt Pass v${cleanVersion}`;
}

/**
 * Formats the English GitHub Release Markdown body from a `CHANGELOG.md` entry,
 * appending a `Full Changelog` compare link and a Spanish `CHANGELOG.es.md` pointer.
 */
export function formatGitHubReleaseBody(
  entry: ChangelogReleaseEntry,
  prevTag: string | null,
  repoSlug = 'Revolt-Group/revolt-pass'
): string {
  const diffLink = prevTag
    ? `**Full Changelog:** [\`${prevTag}...${entry.tag}\`](https://github.com/${repoSlug}/compare/${prevTag}...${entry.tag})`
    : `**Full Changelog:** [\`${entry.tag}\`](https://github.com/${repoSlug}/commits/${entry.tag})`;

  const footer = [
    '---',
    `${diffLink} · 🇪🇸 **Notas en español:** [CHANGELOG.es.md](https://github.com/${repoSlug}/blob/main/CHANGELOG.es.md)`,
  ].join('\n');

  return `${entry.body}\n\n${footer}`;
}
