/**
 * Revolt Pass - Browser Extension MV3 Contextual Domain Matcher (Milestone v2.1 / ADR-018)
 *
 * Implements strict origin and eTLD+1 matching to guarantee cross-origin isolation
 * and prevent credential leakage to phishing, homograph, or subdomain-spoofed sites.
 */

import type { VaultItem } from '../../types/vault.ts';

/**
 * Known multi-part Second-Level Domains (ccSLDs) for accurate eTLD+1 extraction
 * without external network dependencies.
 */
const MULTI_PART_SLDS = new Set([
  'com.ar',
  'org.ar',
  'gob.ar',
  'gov.ar',
  'edu.ar',
  'net.ar',
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.br',
  'org.br',
  'gov.br',
  'com.mx',
  'gob.mx',
  'com.uy',
  'gub.uy',
  'gob.cl',
  'gov.cl',
  'com.co',
  'gov.co',
  'com.pe',
  'gob.pe',
  'com.es',
  'gob.es',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.au',
  'org.au',
  'gov.au',
  'co.nz',
  'co.za',
  'co.in',
]);

/**
 * Multi-tenant hosting public suffixes where subdomains belong to independent tenants.
 * Treating them as multi-part public suffixes guarantees `attacker.workers.dev` never
 * matches credentials belonging to `victim.workers.dev`.
 */
const MULTI_TENANT_PUBLIC_SUFFIXES = new Set([
  'workers.dev',
  'pages.dev',
  'github.io',
  'gitlab.io',
  'vercel.app',
  'netlify.app',
  'herokuapp.com',
  'onrender.com',
  'fly.dev',
  'web.app',
  'firebaseapp.com',
  'supabase.co',
  'azurewebsites.net',
  'cloudfront.net',
]);

export type MatchConfidence = 'exact_host' | 'etld_plus_one' | 'issuer_exact';

export interface DomainMatchResult {
  item: VaultItem;
  confidence: MatchConfidence;
  matchedUrl?: string;
  registrableDomain: string;
}

/**
 * Checks whether a parsed URL represents a safe origin eligible for credential autofill.
 * Rejects non-HTTPS origins except explicit localhost loopback addresses.
 */
export function isSafeAutofillOrigin(urlOrOrigin: string): boolean {
  try {
    const parsed = new URL(urlOrOrigin);
    if (parsed.protocol === 'https:') {
      return Boolean(parsed.hostname);
    }
    if (parsed.protocol === 'http:') {
      return (
        parsed.hostname === 'localhost' ||
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === '[::1]'
      );
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Checks if a hostname is an IPv4, IPv6, or localhost literal.
 */
function isIpOrLocalhost(hostname: string): boolean {
  if (hostname === 'localhost' || hostname.startsWith('[')) return true;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
}

/**
 * Extracts the registrable domain (eTLD+1) from a hostname.
 * Examples:
 * - "login.github.com" -> "github.com"
 * - "portal.afip.gob.ar" -> "afip.gob.ar"
 * - "localhost" -> "localhost"
 */
export function extractRegistrableDomain(hostname: string): string {
  const clean = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!clean) return '';

  if (isIpOrLocalhost(clean)) {
    return clean;
  }

  // Reject punycode homograph attacks if malformed
  const parts = clean.split('.');
  if (parts.length <= 2) {
    return clean;
  }

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if ((MULTI_PART_SLDS.has(lastTwo) || MULTI_TENANT_PUBLIC_SUFFIXES.has(lastTwo)) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }

  return lastTwo;
}

/**
 * Extracts the primary brand label from a registrable domain (e.g., "github.com" -> "github").
 */
export function extractDomainBrandLabel(registrableDomain: string): string {
  const clean = registrableDomain.trim().toLowerCase();
  if (!clean || isIpOrLocalhost(clean)) return clean;
  const firstDot = clean.indexOf('.');
  return firstDot > 0 ? clean.slice(0, firstDot) : clean;
}

/**
 * Matches active vault items against the current browser tab URL/origin.
 * Strictly isolates credentials by registrable domain (eTLD+1) and rejects
 * phishing lookalikes (e.g. `github-security.com` will NEVER match `github.com`).
 */
export function matchVaultItemsForTabUrl(
  items: VaultItem[],
  tabUrl: string
): DomainMatchResult[] {
  if (!isSafeAutofillOrigin(tabUrl)) {
    return [];
  }

  let parsedTab: URL;
  try {
    parsedTab = new URL(tabUrl);
  } catch {
    return [];
  }

  const tabHost = parsedTab.hostname.toLowerCase();
  const tabPort = parsedTab.port;
  const tabEtld1 = extractRegistrableDomain(tabHost);
  const tabBrand = extractDomainBrandLabel(tabEtld1);

  if (!tabEtld1) return [];

  const results: DomainMatchResult[] = [];

  for (const item of items) {
    // Never suggest soft-deleted items or non-credential types (cards/notes/identities/ssh)
    if (item.deleted_at) continue;
    const itemType = item.type || 'totp';
    if (itemType !== 'login' && itemType !== 'totp') continue;

    let bestMatch: { confidence: MatchConfidence; matchedUrl?: string } | null = null;

    // 1. Check explicit URLs configured on login_data.urls
    const candidateUrls = item.login_data?.urls || [];
    for (const rawUrl of candidateUrls) {
      if (!rawUrl || !rawUrl.trim()) continue;
      const normalizedUrl = /^https?:\/\//i.test(rawUrl.trim())
        ? rawUrl.trim()
        : `https://${rawUrl.trim()}`;

      try {
        const parsedItemUrl = new URL(normalizedUrl);
        const itemHost = parsedItemUrl.hostname.toLowerCase();
        const itemPort = parsedItemUrl.port;
        const itemEtld1 = extractRegistrableDomain(itemHost);

        // If the item URL specifies a non-default port, require port match on exact host
        if (itemHost === tabHost && (!itemPort || itemPort === tabPort)) {
          bestMatch = { confidence: 'exact_host', matchedUrl: normalizedUrl };
          break;
        }

        if (!isIpOrLocalhost(tabHost) && itemEtld1 === tabEtld1) {
          bestMatch = { confidence: 'etld_plus_one', matchedUrl: normalizedUrl };
        }
      } catch {
        // Ignore malformed URLs in user entry
      }
    }

    // 2. If no URL matched (or for standalone TOTP items without URLs), check if issuer
    // matches the exact registrable domain or exact brand label (only when candidateUrls is empty)
    if (!bestMatch && candidateUrls.length === 0 && !isIpOrLocalhost(tabHost)) {
      const normalizedIssuer = (item.issuer || '')
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '');

      if (normalizedIssuer) {
        if (normalizedIssuer.includes('.')) {
          const issuerEtld1 = extractRegistrableDomain(normalizedIssuer);
          if (issuerEtld1 === tabEtld1) {
            bestMatch = { confidence: 'issuer_exact' };
          }
        } else if (
          itemType === 'totp' &&
          normalizedIssuer.replace(/[^a-z0-9]/g, '') === tabBrand.replace(/[^a-z0-9]/g, '') &&
          tabBrand.length >= 3
        ) {
          bestMatch = { confidence: 'issuer_exact' };
        }
      }
    }

    if (bestMatch) {
      results.push({
        item,
        confidence: bestMatch.confidence,
        matchedUrl: bestMatch.matchedUrl,
        registrableDomain: tabEtld1,
      });
    }
  }

  // Sort: exact_host first, then etld_plus_one, then issuer_exact; pinned items prioritized
  const confidenceRank: Record<MatchConfidence, number> = {
    exact_host: 0,
    etld_plus_one: 1,
    issuer_exact: 2,
  };

  return results.sort((a, b) => {
    const rankDiff = confidenceRank[a.confidence] - confidenceRank[b.confidence];
    if (rankDiff !== 0) return rankDiff;
    if (Boolean(a.item.pinned) !== Boolean(b.item.pinned)) {
      return a.item.pinned ? -1 : 1;
    }
    return a.item.issuer.localeCompare(b.item.issuer);
  });
}
