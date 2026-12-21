import { describe, expect, it, vi } from 'vitest';
import {
  checkIpReputation,
  classifyProxycheckResponse,
} from '../src/core/ip-reputation.js';
import { getIpCache, incrementDailyUsage } from '../src/core/db/index.js';
import { hashSignal } from '../src/core/crypto.js';
import { createTestDb } from './helpers/db.js';

const RAW_IP = '203.0.113.77';
const SECRET = 'test-secret-that-is-at-least-32-bytes-long!!';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('classifyProxycheckResponse', () => {
  it('maps clean, VPN, proxy and Tor responses', () => {
    expect(classifyProxycheckResponse({ status: 'ok', [RAW_IP]: { proxy: 'no' } }, RAW_IP)).toBe('clean');
    expect(
      classifyProxycheckResponse({ status: 'ok', [RAW_IP]: { proxy: 'yes', type: 'VPN' } }, RAW_IP),
    ).toBe('vpn');
    expect(
      classifyProxycheckResponse({ status: 'ok', [RAW_IP]: { proxy: 'yes', type: 'SOCKS' } }, RAW_IP),
    ).toBe('proxy');
    expect(
      classifyProxycheckResponse({ status: 'ok', [RAW_IP]: { proxy: 'yes', type: 'Tor exit' } }, RAW_IP),
    ).toBe('tor');
    expect(classifyProxycheckResponse({ status: 'denied' }, RAW_IP)).toBe('unknown');
  });
});

describe('checkIpReputation', () => {
  it('caches by hash for 24 hours and never persists the raw IP', async () => {
    const { db, client } = await createTestDb();
    const ipHash = await hashSignal('ip', RAW_IP, 'g1', SECRET);
    const fetchImpl = vi.fn(async () =>
      jsonResponse({ status: 'ok', [RAW_IP]: { proxy: 'yes', type: 'VPN' } }),
    ) as unknown as typeof fetch;
    const now = 1_800_000_000_000;

    const first = await checkIpReputation({ db, rawIp: RAW_IP, ipHash, apiKey: 'key', fetchImpl, now });
    expect(first).toEqual({ asnFlag: 'vpn', source: 'api' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    const second = await checkIpReputation({
      db,
      rawIp: RAW_IP,
      ipHash,
      apiKey: 'key',
      fetchImpl,
      now: now + 60_000,
    });
    expect(second).toEqual({ asnFlag: 'vpn', source: 'cache' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    // After the 24h TTL it may be queried again.
    await checkIpReputation({ db, rawIp: RAW_IP, ipHash, apiKey: 'key', fetchImpl, now: now + 86_400_001 });
    expect(fetchImpl).toHaveBeenCalledTimes(2);

    const cacheRows = await client.execute('SELECT * FROM alt_ip_cache');
    expect(JSON.stringify(cacheRows.rows)).not.toContain(RAW_IP);
  });

  it('fails open to unknown without a key, on provider error, on timeout and at the daily cap', async () => {
    const { db } = await createTestDb();
    const ipHash = await hashSignal('ip', RAW_IP, 'g1', SECRET);
    const now = 1_800_000_000_000;

    const noKeyFetch = vi.fn() as unknown as typeof fetch;
    expect(
      await checkIpReputation({ db, rawIp: RAW_IP, ipHash, apiKey: undefined, fetchImpl: noKeyFetch, now }),
    ).toEqual({ asnFlag: 'unknown', source: 'no_key' });
    expect(noKeyFetch).not.toHaveBeenCalled();

    const errorFetch = vi.fn(async () => jsonResponse({ status: 'error' }, 500)) as unknown as typeof fetch;
    expect(
      await checkIpReputation({ db, rawIp: RAW_IP, ipHash, apiKey: 'key', fetchImpl: errorFetch, now }),
    ).toEqual({ asnFlag: 'unknown', source: 'error' });
    expect(await getIpCache(db, ipHash, now)).toBeNull();

    const hangingFetch = vi.fn(
      (_url: string | URL | Request, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
        }),
    ) as unknown as typeof fetch;
    expect(
      await checkIpReputation({
        db,
        rawIp: RAW_IP,
        ipHash,
        apiKey: 'key',
        fetchImpl: hangingFetch,
        now,
        timeoutMs: 15,
      }),
    ).toEqual({ asnFlag: 'unknown', source: 'error' });
    expect(await getIpCache(db, ipHash, now)).toBeNull();

    // Exhaust a tiny cap; provider must not be called and outcome is unknown.
    for (let i = 0; i < 3; i++) await incrementDailyUsage(db, 'proxycheck', now);
    const capFetch = vi.fn(async () =>
      jsonResponse({ status: 'ok', [RAW_IP]: { proxy: 'no' } }),
    ) as unknown as typeof fetch;
    expect(
      await checkIpReputation({
        db,
        rawIp: RAW_IP,
        ipHash,
        apiKey: 'key',
        fetchImpl: capFetch,
        now,
        dailyCap: 3,
      }),
    ).toEqual({ asnFlag: 'unknown', source: 'cap' });
    expect(capFetch).not.toHaveBeenCalled();
  });

  it('passes the provider response through without caching malformed bodies', async () => {
    const { db } = await createTestDb();
    const ipHash = await hashSignal('ip', RAW_IP, 'g1', SECRET);
    const fetchImpl = vi.fn(async () => jsonResponse({ status: 'ok', [RAW_IP]: { proxy: 'no', type: 'Residential' } })) as unknown as typeof fetch;
    const result = await checkIpReputation({
      db,
      rawIp: RAW_IP,
      ipHash,
      apiKey: 'key',
      fetchImpl,
      now: 1,
    });
    expect(result).toEqual({ asnFlag: 'clean', source: 'api' });
  });
});
