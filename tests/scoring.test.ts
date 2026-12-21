import { describe, expect, it } from 'vitest';
import { scoreAltRisk, type AltRiskInput, type RiskMatch } from '../src/core/scoring.js';

function input(overrides: Partial<AltRiskInput> = {}): AltRiskInput {
  return {
    accountAgeHours: 500,
    defaultAvatar: false,
    asnFlag: 'clean',
    matches: [],
    whitelistedUserIds: [],
    raidMode: false,
    joinBurst: false,
    bannedInviteOrNameMatch: false,
    config: {
      min_account_age_hours: 24,
      trust_bypass_days: 365,
      vpn_policy: 'review',
      raid_mode_enabled: false,
    },
    ...overrides,
  };
}

function match(overrides: Partial<RiskMatch> = {}): RiskMatch {
  return {
    userId: '2',
    status: 'verified',
    cookie: false,
    fp: false,
    phone: false,
    ip: false,
    ...overrides,
  };
}

describe('scoreAltRisk', () => {
  it('scores a clean user as clean with zero risk', () => {
    const result = scoreAltRisk(input());
    expect(result.score).toBe(0);
    expect(result.tier).toBe('clean');
    expect(result.signals).toEqual([]);
  });

  it('treats an IP-only match as shared network, not an alt', () => {
    const result = scoreAltRisk(input({ matches: [match({ ip: true })] }));
    expect(result.score).toBe(20);
    expect(result.tier).toBe('shared_ip');
    expect(result.signals).toContain('ip_match');
    expect(result.deviceMatch).toBe(false);
  });

  it('keeps IP-only plus VPN in the shared network tier', () => {
    const result = scoreAltRisk(input({ matches: [match({ ip: true })], asnFlag: 'vpn' }));
    expect(result.score).toBe(40);
    expect(result.tier).toBe('shared_ip');
  });

  it('waives single-VPN and new-account noise for aged accounts during normal operation', () => {
    const result = scoreAltRisk(
      input({
        accountAgeHours: 400 * 24,
        asnFlag: 'vpn',
        defaultAvatar: false,
      }),
    );
    expect(result.score).toBe(0);
    expect(result.tier).toBe('clean');
    expect(result.vpnFlag).toBe(true);
  });

  it('does not waive VPN noise when raid mode is enabled', () => {
    const result = scoreAltRisk(
      input({
        accountAgeHours: 400 * 24,
        asnFlag: 'proxy',
        raidMode: true,
        config: { ...input().config, raid_mode_enabled: true },
      }),
    );
    expect(result.score).toBe(35);
    expect(result.tier).toBe('shared_ip');
  });

  it('scores cookie and fingerprint matches independently and together', () => {
    expect(scoreAltRisk(input({ matches: [match({ cookie: true })] }))).toMatchObject({ score: 55, tier: 'shared_ip' });
    expect(scoreAltRisk(input({ matches: [match({ fp: true })] }))).toMatchObject({ score: 45, tier: 'shared_ip' });
    expect(scoreAltRisk(input({ matches: [match({ cookie: true, fp: true })] }))).toMatchObject({
      score: 75,
      tier: 'likely_alt',
    });
  });

  it('does not add duplicate weights for several accounts sharing the same signal', () => {
    const result = scoreAltRisk(
      input({
        matches: [
          match({ userId: '2', cookie: true, fp: true }),
          match({ userId: '3', cookie: true, fp: true }),
          match({ userId: '4', fp: true }),
        ],
      }),
    );
    expect(result.score).toBe(75);
    expect(result.tier).toBe('likely_alt');
  });

  it('forces ban evasion for a banned device match and never for a banned IP-only match', () => {
    const device = scoreAltRisk(input({ matches: [match({ status: 'banned', cookie: true })] }));
    expect(device).toMatchObject({ score: 90, tier: 'ban_evasion', bannedLink: true });
    expect(device.signals).toEqual(expect.arrayContaining(['banned_link', 'cookie_match']));

    const ipOnly = scoreAltRisk(input({ matches: [match({ status: 'banned', ip: true })] }));
    expect(ipOnly).toMatchObject({ score: 35, tier: 'shared_ip', bannedLink: false });
  });

  it('does not waive noise when a banned IP-only link exists on an old account', () => {
    const result = scoreAltRisk(
      input({
        accountAgeHours: 400 * 24,
        asnFlag: 'vpn',
        matches: [match({ status: 'banned', ip: true })],
      }),
    );
    expect(result.score).toBe(55);
    expect(result.tier).toBe('shared_ip');
  });

  it('suppresses whitelisted pairs completely, including banned-device links', () => {
    const result = scoreAltRisk(
      input({
        matches: [match({ userId: '99', status: 'banned', cookie: true, fp: true })],
        whitelistedUserIds: ['99'],
      }),
    );
    expect(result).toMatchObject({ score: 0, tier: 'clean', bannedLink: false, deviceMatch: false });
    expect(result.signals).toEqual([]);
  });

  it('stacks supporting signals, caps at 100 and escalates high scores', () => {
    const result = scoreAltRisk(
      input({
        matches: [match({ cookie: true, fp: true })],
        asnFlag: 'vpn',
        accountAgeHours: 2,
        defaultAvatar: true,
        joinBurst: true,
        bannedInviteOrNameMatch: true,
      }),
    );
    expect(result.score).toBe(100);
    expect(result.tier).toBe('ban_evasion');
  });

  it('adds weak account signals without crossing tiers alone', () => {
    const result = scoreAltRisk(
      input({
        accountAgeHours: 2,
        defaultAvatar: true,
        joinBurst: true,
        bannedInviteOrNameMatch: true,
        config: { ...input().config, min_account_age_hours: 24 },
      }),
    );
    expect(result.score).toBe(55);
    expect(result.tier).toBe('shared_ip');
    expect(result.signals).toEqual(
      expect.arrayContaining(['new_account', 'default_avatar', 'join_burst', 'banned_similar']),
    );
  });

  it('forces ban_evasion for a high score even without a banned link', () => {
    const result = scoreAltRisk(
      input({ matches: [match({ cookie: true, fp: true })], asnFlag: 'vpn' }),
    );
    expect(result.score).toBe(95);
    expect(result.tier).toBe('ban_evasion');
    expect(result.bannedLink).toBe(false);
  });

  it('treats phone matches as strong duplicate signals', () => {
    const result = scoreAltRisk(input({ matches: [match({ phone: true })] }));
    expect(result.score).toBe(75);
    expect(result.tier).toBe('likely_alt');
    expect(result.signals).toContain('phone_match');
  });
});
