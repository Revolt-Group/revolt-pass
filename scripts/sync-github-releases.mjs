#!/usr/bin/env node
/**
 * Idempotent English GitHub Releases Synchronizer for Revolt Pass.
 * - Parses `CHANGELOG.md` (Keep a Changelog format) in ascending SemVer order.
 * - Matches every existing `vX.Y.Z` Git tag and creates or updates its English GitHub Release.
 * - Marks ONLY the highest SemVer tag as `Latest` (`make_latest: "true"`).
 * - Uploads built release artifacts (MV3 extension ZIP, `rpctl` CLI bundle, `SHA256SUMS.txt`)
 *   to the target release when `--assets-dir <dir>` is supplied.
 *
 * Zero external runtime dependencies (Node.js 20+ built-ins only).
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const CURATED_RELEASE_TITLES = {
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
const SEMVER_TAG_RE = /^v\d+\.\d+\.\d+$/;

function compareSemverAsc(a, b) {
  const partsA = a.replace(/^v/i, '').split('.').map((n) => Number.parseInt(n, 10));
  const partsB = b.replace(/^v/i, '').split('.').map((n) => Number.parseInt(n, 10));
  for (let i = 0; i < 3; i++) {
    const diff = (partsA[i] || 0) - (partsB[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function parseChangelogEntries(markdown) {
  const lines = markdown.split(/\r?\n/);
  const entries = [];

  let currentVersion = null;
  let currentDate = null;
  let bodyLines = [];

  const flush = () => {
    if (!currentVersion || !currentDate) return;
    let start = 0;
    let end = bodyLines.length;
    while (start < end && bodyLines[start].trim() === '') start += 1;
    while (end > start && (bodyLines[end - 1].trim() === '' || bodyLines[end - 1].trim() === '---')) {
      end -= 1;
    }
    entries.push({
      version: currentVersion,
      tag: `v${currentVersion}`,
      date: currentDate,
      body: bodyLines.slice(start, end).join('\n').trim(),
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

function resolveReleaseTitle(version, body) {
  const cleanVersion = version.replace(/^v/i, '');
  if (CURATED_RELEASE_TITLES[cleanVersion]) {
    return CURATED_RELEASE_TITLES[cleanVersion];
  }
  const firstBold = body.match(/^-\s+\*\*([^*]+?):?\*\*/m);
  if (firstBold && firstBold[1].trim()) {
    return `v${cleanVersion} — ${firstBold[1].trim().replace(/:$/, '')}`;
  }
  return `Revolt Pass v${cleanVersion}`;
}

function formatGitHubReleaseBody(entry, prevTag, repoSlug) {
  const diffLink = prevTag
    ? `**Full Changelog:** [\`${prevTag}...${entry.tag}\`](https://github.com/${repoSlug}/compare/${prevTag}...${entry.tag})`
    : `**Full Changelog:** [\`${entry.tag}\`](https://github.com/${repoSlug}/commits/${entry.tag})`;

  return [
    entry.body,
    '',
    '---',
    `${diffLink} · 🇪🇸 **Notas en español:** [CHANGELOG.es.md](https://github.com/${repoSlug}/blob/main/CHANGELOG.es.md)`,
  ].join('\n');
}

function parseCliFlags(argv) {
  let dryRun = false;
  let assetsDir = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--assets-dir' && argv[i + 1]) {
      assetsDir = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg.startsWith('--assets-dir=')) {
      assetsDir = path.resolve(arg.slice('--assets-dir='.length));
    }
  }
  return { dryRun, assetsDir };
}

function getLocalSemverTags() {
  const raw = execFileSync('git', ['tag', '-l', 'v*'], { encoding: 'utf8' });
  return new Set(
    raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((tag) => SEMVER_TAG_RE.test(tag))
  );
}

function getAssetContentType(fileName) {
  if (fileName.endsWith('.zip')) return 'application/zip';
  if (fileName.endsWith('.mjs') || fileName.endsWith('.js')) return 'application/javascript';
  if (fileName.endsWith('.txt')) return 'text/plain; charset=utf-8';
  return 'application/octet-stream';
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function githubRequest(url, token, options = {}) {
  const res = await fetch(url, {
    ...options,
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'RevoltPass-ReleaseSync/2.6.1',
      ...(options.headers || {}),
    },
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`GitHub API ${options.method || 'GET'} ${url} failed (HTTP ${res.status}): ${errText}`);
  }

  if (res.status === 204) return null;
  return res.json();
}

async function uploadReleaseAssets(repo, release, assetsDir, token) {
  if (!assetsDir || !fs.existsSync(assetsDir)) return;

  const files = fs
    .readdirSync(assetsDir)
    .filter((name) => fs.statSync(path.join(assetsDir, name)).isFile())
    .sort();

  if (files.length === 0) return;

  const existingByName = new Map((release.assets || []).map((a) => [a.name, a]));

  for (const fileName of files) {
    const existingAsset = existingByName.get(fileName);
    if (existingAsset) {
      await githubRequest(
        `https://api.github.com/repos/${repo}/releases/assets/${existingAsset.id}`,
        token,
        { method: 'DELETE' }
      );
      process.stdout.write(`  Replaced existing asset ${fileName} on ${release.tag_name}\n`);
    }

    const fileBytes = fs.readFileSync(path.join(assetsDir, fileName));
    const uploadUrl = `https://uploads.github.com/repos/${repo}/releases/${release.id}/assets?name=${encodeURIComponent(fileName)}`;
    await githubRequest(uploadUrl, token, {
      method: 'POST',
      headers: {
        'Content-Type': getAssetContentType(fileName),
        'Content-Length': String(fileBytes.byteLength),
      },
      body: fileBytes,
    });
    process.stdout.write(`  Uploaded asset ${fileName} (${fileBytes.byteLength} bytes) to ${release.tag_name}\n`);
  }
}

async function main() {
  const { dryRun, assetsDir } = parseCliFlags(process.argv.slice(2));
  const repoSlug = process.env.GITHUB_REPOSITORY || 'Revolt-Group/revolt-pass';
  const changelogPath = path.resolve(process.cwd(), 'CHANGELOG.md');
  const markdown = fs.readFileSync(changelogPath, 'utf8');

  const allEntries = parseChangelogEntries(markdown);
  const existingTags = getLocalSemverTags();

  const taggedEntries = allEntries.filter((entry) => existingTags.has(entry.tag));
  const untaggedEntries = allEntries.filter((entry) => !existingTags.has(entry.tag));

  if (dryRun) {
    process.stdout.write(
      `[dry-run] Parsed ${allEntries.length} CHANGELOG.md releases (${taggedEntries.length} tagged locally, ${untaggedEntries.length} untagged).\n`
    );
    let prevTag = null;
    for (const entry of allEntries) {
      const title = resolveReleaseTitle(entry.version, entry.body);
      const tagged = existingTags.has(entry.tag) ? 'TAGGED' : 'UNTAGGED';
      const body = formatGitHubReleaseBody(entry, prevTag, repoSlug);
      process.stdout.write(`  [${tagged}] ${entry.tag} (${entry.date}) -> "${title}" (${body.length} chars)\n`);
      prevTag = entry.tag;
    }
    return;
  }

  const token = process.env.GITHUB_TOKEN;
  if (!token) {
    throw new Error('GITHUB_TOKEN environment variable is required outside --dry-run mode.');
  }

  if (taggedEntries.length === 0) {
    process.stdout.write('No matching Git tags found for CHANGELOG.md entries. Nothing to publish.\n');
    return;
  }

  const existingReleases = await githubRequest(
    `https://api.github.com/repos/${repoSlug}/releases?per_page=100`,
    token
  );
  const releaseByTag = new Map((existingReleases || []).map((r) => [r.tag_name, r]));

  const pkgJson = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8'));
  const expectedPackageTag = `v${pkgJson.version}`;
  const highestTag = taggedEntries[taggedEntries.length - 1].tag;
  const assetTargetTag =
    process.env.GITHUB_REF_TYPE === 'tag' && process.env.GITHUB_REF_NAME && existingTags.has(process.env.GITHUB_REF_NAME)
      ? process.env.GITHUB_REF_NAME
      : highestTag;
  const shouldUploadAssets = Boolean(assetsDir) && assetTargetTag === expectedPackageTag;

  let prevTag = null;
  let targetReleaseRecord = null;

  for (const entry of taggedEntries) {
    const title = resolveReleaseTitle(entry.version, entry.body);
    const body = formatGitHubReleaseBody(entry, prevTag, repoSlug);
    const isLatest = entry.tag === highestTag;
    const existing = releaseByTag.get(entry.tag);

    let activeRelease = existing;

    if (!existing) {
      activeRelease = await githubRequest(
        `https://api.github.com/repos/${repoSlug}/releases`,
        token,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tag_name: entry.tag,
            name: title,
            body,
            draft: false,
            prerelease: false,
            make_latest: isLatest ? 'true' : 'false',
          }),
        }
      );
      process.stdout.write(`Created GitHub Release ${entry.tag}${isLatest ? ' (Latest)' : ''}\n`);
      // Brief sequential pause so GitHub assigns strictly ascending published_at timestamps
      await sleep(1200);
    } else if (existing.name !== title || existing.body !== body) {
      activeRelease = await githubRequest(
        `https://api.github.com/repos/${repoSlug}/releases/${existing.id}`,
        token,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: title,
            body,
            make_latest: isLatest ? 'true' : 'false',
          }),
        }
      );
      process.stdout.write(`Updated GitHub Release ${entry.tag}${isLatest ? ' (Latest)' : ''}\n`);
    } else {
      process.stdout.write(`Up-to-date GitHub Release ${entry.tag}\n`);
    }

    if (entry.tag === assetTargetTag) {
      targetReleaseRecord = activeRelease;
    }

    prevTag = entry.tag;
  }

  if (targetReleaseRecord && shouldUploadAssets) {
    await uploadReleaseAssets(repoSlug, targetReleaseRecord, assetsDir, token);
  } else if (assetsDir && !shouldUploadAssets) {
    process.stdout.write(
      `Skipping asset upload: target release ${assetTargetTag} does not match package.json version ${expectedPackageTag}.\n`
    );
  }

  process.stdout.write(`GitHub Releases sync complete (${taggedEntries.length} releases verified; latest: ${highestTag}).\n`);
}

main().catch((err) => {
  process.stderr.write(`Release sync failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
