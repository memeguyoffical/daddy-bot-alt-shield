import { describe, expect, it } from 'vitest';
import { guardAltAction, type AltActor, type AltTarget } from '../src/core/permissions.js';

const actor = (overrides: Partial<AltActor> = {}): AltActor => ({
  id: 'mod',
  isOwner: false,
  highestRolePosition: 10,
  hasAltRole: false,
  permissions: { moderateMembers: false, banMembers: false, manageGuild: false, administrator: false },
  ...overrides,
});

const target = (overrides: Partial<AltTarget> = {}): AltTarget => ({
  id: 'target',
  isOwner: false,
  highestRolePosition: 5,
  ...overrides,
});

const base = { botHighestRolePosition: 20, guildOwnerId: 'owner', target: target() };

describe('guardAltAction', () => {
  it('requires a moderation permission or mapped alt role for moderation actions', () => {
    expect(guardAltAction({ ...base, action: 'timeout', actor: actor() }).ok).toBe(false);
    expect(
      guardAltAction({
        ...base,
        action: 'timeout',
        actor: actor({ permissions: { ...actor().permissions, moderateMembers: true } }),
      }).ok,
    ).toBe(true);
    expect(guardAltAction({ ...base, action: 'mute', actor: actor({ hasAltRole: true }) }).ok).toBe(true);
    expect(
      guardAltAction({
        ...base,
        action: 'whitelist',
        actor: actor({ permissions: { ...actor().permissions, moderateMembers: true } }),
      }).ok,
    ).toBe(true);
  });

  it('requires native Ban Members permission for bans; the mapped alt role alone is not enough', () => {
    expect(guardAltAction({ ...base, action: 'ban', actor: actor({ hasAltRole: true }) }).ok).toBe(false);
    expect(
      guardAltAction({
        ...base,
        action: 'ban',
        actor: actor({ permissions: { ...actor().permissions, banMembers: true } }),
      }).ok,
    ).toBe(true);
  });

  it('rejects the guild owner, self-targets, equal roles, higher roles and targets above the bot', () => {
    const mod = actor({ permissions: { ...actor().permissions, moderateMembers: true } });
    expect(guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ isOwner: true }) }).ok).toBe(false);
    expect(guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ id: 'mod' }) }).ok).toBe(false);
    expect(guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ highestRolePosition: 10 }) }).ok).toBe(false);
    expect(guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ highestRolePosition: 15 }) }).ok).toBe(false);
    expect(
      guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ highestRolePosition: 25 }) }).ok,
    ).toBe(false);
    expect(guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ highestRolePosition: 4 }) }).ok).toBe(true);
  });

  it('allows a non-owner moderator only up to the bot hierarchy as well', () => {
    const mod = actor({
      highestRolePosition: 30,
      permissions: { ...actor().permissions, moderateMembers: true },
    });
    expect(guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ highestRolePosition: 20 }) }).ok).toBe(false);
    expect(guardAltAction({ ...base, action: 'mute', actor: mod, target: target({ highestRolePosition: 19 }) }).ok).toBe(true);
  });

  it('lets a non-owner Ban Members moderator ban below their hierarchy but never the owner', () => {
    const mod = actor({ permissions: { ...actor().permissions, banMembers: true } });
    expect(guardAltAction({ ...base, action: 'ban', actor: mod }).ok).toBe(true);
    expect(
      guardAltAction({ ...base, action: 'ban', actor: mod, target: target({ id: 'owner', isOwner: true }) }).ok,
    ).toBe(false);
  });

  it('allows a non-owner alt-role holder without native Moderate Members to timeout lower roles', () => {
    const mod = actor({ hasAltRole: true });
    expect(guardAltAction({ ...base, action: 'timeout', actor: mod }).ok).toBe(true);
  });

  it('restricts config and purge to guild managers/administrators', () => {
    expect(guardAltAction({ ...base, action: 'config', actor: actor() }).ok).toBe(false);
    expect(
      guardAltAction({
        ...base,
        action: 'config',
        actor: actor({ permissions: { ...actor().permissions, manageGuild: true } }),
      }).ok,
    ).toBe(true);
    expect(
      guardAltAction({
        ...base,
        action: 'purge',
        actor: actor({ permissions: { ...actor().permissions, manageGuild: true } }),
      }).ok,
    ).toBe(false);
    expect(
      guardAltAction({
        ...base,
        action: 'purge',
        actor: actor({ permissions: { ...actor().permissions, administrator: true } }),
      }).ok,
    ).toBe(true);
  });

  it('returns a human-readable reason when an action is allowed or denied', () => {
    const denied = guardAltAction({ ...base, action: 'ban', actor: actor({ hasAltRole: true }) });
    expect(denied.ok).toBe(false);
    if (!denied.ok) expect(denied.reason.length).toBeGreaterThan(5);
    const allowed = guardAltAction({ ...base, action: 'mute', actor: actor({ hasAltRole: true }) });
    expect(allowed).toEqual({ ok: true, reason: 'allowed' });
  });
});
