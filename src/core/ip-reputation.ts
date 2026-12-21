import { getDailyUsage, getIpCache, incrementDailyUsage, setIpCache } from './db/index.js';
import type { AsnFlag, DbClient } from './types.js';

export interface IpReputationInput {
  db: DbClient;
  rawIp: string;
  ipHash: string;
  apiKey: string | undefined;
  fetchImpl?: typeof fetch;
  now?: number;
  timeoutMs?: number;
  dailyCap?: number;
  cacheTtlMs?: number;
}

export interface IpReputationResult {
  asnFlag: AsnFlag;
  source: 'cache' | 'api' | 'no_key' | 'cap' | 'error';
}

/**
 * Classifies a raw IP through proxycheck.io without ever persisting or logging
 * the IP. The cache and daily usage rows are keyed by the HMAC ip hash only.
 * Any failure, timeout or exhausted quota fails open to "unknown".
 */
export async function checkIpReputation(input: IpReputationInput): Promise<IpReputationResult> {
  const now = input.now ?? Date.now();
  const apiKey = input.apiKey?.trim();
  const dailyCap = input.dailyCap ?? 1000;
  const cacheTtlMs = input.cacheTtlMs ?? 86_400_000;
  const timeoutMs = input.timeoutMs ?? 3000;

  const cached = await getIpCache(input.db, input.ipHash, now);
  if (cached) return { asnFlag: cached, source: 'cache' };
  if (!apiKey) return { asnFlag: 'unknown', source: 'no_key' };

  // Keep a small safety margin below the advertised free quota.
  const softCap = dailyCap > 100 ? dailyCap - 20 : dailyCap;
  const used = await getDailyUsage(input.db, 'proxycheck', now);
  if (used >= softCap) return { asnFlag: 'unknown', source: 'cap' };

  const fetchImpl = input.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let asnFlag: AsnFlag = 'unknown';
  let source: IpReputationResult['source'] = 'error';

  try {
    await incrementDailyUsage(input.db, 'proxycheck', now);
    const url = new URL(`https://proxycheck.io/v2/${encodeURIComponent(input.rawIp.trim())}`);
    url.searchParams.set('key', apiKey);
    url.searchParams.set('vpn', '1');
    url.searchParams.set('asn', '1');
    url.searchParams.set('risk', '1');
    const response = await fetchImpl(url.toString(), { signal: controller.signal });
    if (response.ok) {
      const data = (await response.json()) as Record<string, unknown>;
      asnFlag = classifyProxycheckResponse(data, input.rawIp);
      source = 'api';
    }
  } catch {
    asnFlag = 'unknown';
    source = 'error';
  } finally {
    clearTimeout(timer);
  }

  // Cache definitive answers only. An outage must not pin an IP to "unknown" for 24h.
  if (asnFlag !== 'unknown') {
    try {
      await setIpCache(input.db, input.ipHash, asnFlag, now, cacheTtlMs);
    } catch {
      // Cache write failure must not fail verification.
    }
  }
  return { asnFlag, source };
}

function truthyYes(value: unknown): boolean {
  return value === true || value === 'yes' || value === 1 || value === '1';
}

/** Exported for unit tests; never logs or returns raw provider data. */
export function classifyProxycheckResponse(data: Record<string, unknown>, rawIp: string): AsnFlag {
  if (!data || data.status !== 'ok') return 'unknown';
  let entry: Record<string, unknown> | null = null;
  const direct = data[rawIp.trim()];
  if (direct && typeof direct === 'object') entry = direct as Record<string, unknown>;
  if (!entry) {
    for (const [key, value] of Object.entries(data)) {
      if (key === 'status' || !value || typeof value !== 'object') continue;
      entry = value as Record<string, unknown>;
      break;
    }
  }
  if (!entry) return 'unknown';
  if (!truthyYes(entry.proxy)) {
    return 'clean';
  }
  const kind = `${String(entry.type ?? '')} ${String(entry.category ?? '')} ${String(entry.provider ?? '')}`.toLowerCase();
  if (kind.includes('tor')) return 'tor';
  if (kind.includes('vpn')) return 'vpn';
  return 'proxy';
}
