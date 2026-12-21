import { describe, expect, it } from 'vitest';
import {
  hashSignal,
  hmacSha256Hex,
  normalizeSignalValue,
  randomToken,
  signToken,
  timingSafeEqualHex,
  verifyToken,
} from '../src/core/crypto.js';

const SECRET = 'test-secret-that-is-at-least-32-bytes-long!!';

describe('hashSignal', () => {
  it('is deterministic per guild, kind and normalized value', async () => {
    const a = await hashSignal('ip', ' 2001:DB8::1 ', 'g1', SECRET);
    const b = await hashSignal('ip', '2001:db8::1', 'g1', SECRET);
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
  });

  it('uses the documented HMAC input and domain separation', async () => {
    const expected = await hmacSha256Hex(SECRET, 'ip:g1:203.0.113.9');
    expect(await hashSignal('ip', '203.0.113.9', 'g1', SECRET)).toBe(expected);

    const asIp = await hashSignal('ip', 'same-value', 'g1', SECRET);
    const asFp = await hashSignal('fp', 'same-value', 'g1', SECRET);
    const otherGuild = await hashSignal('ip', 'same-value', 'g2', SECRET);
    expect(asIp).not.toBe(asFp);
    expect(asIp).not.toBe(otherGuild);
  });

  it('normalizes IPv4-mapped IPv6 and preserves opaque cookie casing', () => {
    expect(normalizeSignalValue('ip', '::ffff:203.0.113.5')).toBe('203.0.113.5');
    expect(normalizeSignalValue('cookie', '  AbC_x ')).toBe('AbC_x');
    expect(normalizeSignalValue('phone', '+1 (555) 010-9999')).toBe('+15550109999');
  });
});

describe('timingSafeEqualHex', () => {
  it('accepts equal hex in either case and rejects different values or lengths', () => {
    expect(timingSafeEqualHex('ABCDEF', 'abcdef')).toBe(true);
    expect(timingSafeEqualHex('abcdef', 'abcdeg')).toBe(false);
    expect(timingSafeEqualHex('abcdef', 'abcde')).toBe(false);
    expect(timingSafeEqualHex('not-hex!', 'not-hex!')).toBe(false);
  });
});

describe('signed tokens', () => {
  it('round-trips and rejects tampering, wrong purpose and expiry', async () => {
    const now = 1_700_000_000_000;
    const token = await signToken(SECRET, 'session', { u: '42', exp: now + 60_000 }, now);
    expect(await verifyToken(SECRET, 'session', token, now + 1000)).toEqual({ u: '42', exp: now + 60_000 });
    expect(await verifyToken(SECRET, 'other', token, now + 1000)).toBeNull();
    expect(await verifyToken(SECRET, 'session', token + 'x', now + 1000)).toBeNull();
    expect(await verifyToken(SECRET, 'session', token, now + 60_001)).toBeNull();
  });

  it('generates URL-safe random tokens of the requested entropy', () => {
    const a = randomToken(32);
    const b = randomToken(32);
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(a.length).toBeGreaterThanOrEqual(42);
  });
});
