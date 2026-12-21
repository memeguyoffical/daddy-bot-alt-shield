export type AltAction =
  | 'timeout'
  | 'mute'
  | 'release'
  | 'ban'
  | 'whitelist'
  | 'whitelist_manage'
  | 'panel'
  | 'stats'
  | 'config'
  | 'purge'
  | 'check_perms';

export interface AltPermissions {
  moderateMembers: boolean;
  banMembers: boolean;
  manageGuild: boolean;
  administrator: boolean;
}

export interface AltActor {
  id: string;
  isOwner: boolean;
  highestRolePosition: number;
  hasAltRole: boolean;
  permissions: AltPermissions;
}

export interface AltTarget {
  id: string;
  isOwner: boolean;
  highestRolePosition: number;
}

export type GuardResult = { ok: true; reason: 'allowed' } | { ok: false; reason: string };

export interface GuardInput {
  action: AltAction;
  actor: AltActor;
  target: AltTarget;
  botHighestRolePosition: number;
  guildOwnerId: string;
}

const MODERATION_ACTIONS: ReadonlySet<AltAction> = new Set([
  'timeout',
  'mute',
  'release',
  'whitelist',
]);
const STAFF_VIEW_ACTIONS: ReadonlySet<AltAction> = new Set([
  'panel',
  'stats',
  'check_perms',
  'whitelist_manage',
]);

/**
 * Server-side authorization. Permission bits are computed from the live guild
 * member at click time, never trusted from message components.
 */
export function guardAltAction(input: GuardInput): GuardResult {
  const { action, actor, target, botHighestRolePosition, guildOwnerId } = input;
  const perms = actor.permissions;
  const isAdmin = actor.isOwner || perms.administrator;

  if (action === 'config') {
    if (isAdmin || perms.manageGuild) return { ok: true, reason: 'allowed' };
    return { ok: false, reason: 'You need Manage Server permission to configure alt protection.' };
  }

  if (action === 'purge') {
    if (isAdmin) return { ok: true, reason: 'allowed' };
    return { ok: false, reason: 'Only server administrators can purge stored alt data.' };
  }

  const staffAccess =
    isAdmin || actor.hasAltRole || perms.moderateMembers || perms.banMembers;
  if (STAFF_VIEW_ACTIONS.has(action)) {
    return staffAccess
      ? { ok: true, reason: 'allowed' }
      : { ok: false, reason: 'You do not have permission to use alt moderation tools.' };
  }

  if (MODERATION_ACTIONS.has(action)) {
    if (!(isAdmin || actor.hasAltRole || perms.moderateMembers)) {
      return {
        ok: false,
        reason: 'You need Moderate Members permission or the configured alt moderator role.',
      };
    }
  } else if (action === 'ban') {
    if (!(isAdmin || perms.banMembers)) {
      return { ok: false, reason: 'You need Ban Members permission to ban a member.' };
    }
  }

  // Every mutating action passes hierarchy checks, including whitelist/release.
  const mutating = MODERATION_ACTIONS.has(action) || action === 'ban';
  if (mutating) {
    if (target.id === guildOwnerId || target.isOwner) {
      return { ok: false, reason: 'The server owner cannot be targeted.' };
    }
    if (target.id === actor.id) {
      return { ok: false, reason: 'You cannot run this action on yourself.' };
    }
    if (!actor.isOwner && target.highestRolePosition >= actor.highestRolePosition) {
      return {
        ok: false,
        reason: 'Target has an equal or higher role than yours.',
      };
    }
    if (target.highestRolePosition >= botHighestRolePosition) {
      return {
        ok: false,
        reason: 'Target has an equal or higher role than the bot. Move the bot role higher.',
      };
    }
  }

  return { ok: true, reason: 'allowed' };
}
