import { ChannelType, PermissionFlagsBits, type Guild, type PermissionResolvable } from 'discord.js';
import type { GuildConfig } from '../core/types.js';

const TEXT_TYPES = new Set<ChannelType>([
  ChannelType.GuildText,
  ChannelType.GuildAnnouncement,
  ChannelType.GuildForum,
]);
const VOICE_TYPES = new Set<ChannelType>([ChannelType.GuildVoice, ChannelType.GuildStageVoice]);

type OverwriteContainer = {
  permissionOverwrites: { cache: Map<string, { allow: { has(bit: bigint): boolean }; deny: { has(bit: bigint): boolean } }> };
};

function everyoneAllowed(guild: Guild, channel: OverwriteContainer & { parent?: OverwriteContainer | null }, bit: bigint): boolean {
  let allowed = guild.roles.everyone.permissions.has(bit as PermissionResolvable);
  const nodes: Array<OverwriteContainer | null | undefined> = [channel.parent, channel];
  for (const node of nodes) {
    const overwrite = node?.permissionOverwrites.cache.get(guild.id);
    if (!overwrite) continue;
    if (overwrite.deny.has(bit)) allowed = false;
    else if (overwrite.allow.has(bit)) allowed = true;
  }
  return allowed;
}

function roleExplicitlyDenied(
  channel: OverwriteContainer & { parent?: OverwriteContainer | null },
  roleId: string,
  bit: bigint,
): boolean {
  const own = channel.permissionOverwrites.cache.get(roleId);
  if (own?.deny.has(bit)) return true;
  if (own?.allow.has(bit)) return false;
  const parent = channel.parent?.permissionOverwrites.cache.get(roleId);
  return Boolean(parent?.deny.has(bit));
}

export interface PermissionAuditResult {
  checked: number;
  findings: string[];
  truncated: number;
  notes: string[];
}

/**
 * Read-only audit. It never edits channel overwrites. A finding is emitted for
 * every channel where @everyone can still see and post/connect, or where a
 * configured Quarantine/Muted role lacks an explicit Denied override for the
 * relevant bit. Channels hidden from @everyone are not reported as posting or
 * voice gaps because denied View Channel already prevents both.
 */
export function auditGuildPermissions(
  guild: Guild,
  config: Pick<GuildConfig, 'quarantine_role_id' | 'muted_role_id'>,
  maxFindings = 15,
): PermissionAuditResult {
  const notes: string[] = [];
  if (!config.quarantine_role_id) notes.push('Quarantine role is not configured; only @everyone access was audited for it.');
  if (!config.muted_role_id) notes.push('Muted role is not configured; only @everyone access was audited for it.');

  const perChannel: string[] = [];
  let checked = 0;
  for (const channel of guild.channels.cache.values()) {
    if (channel.isThread()) continue;
    if (!('permissionOverwrites' in channel)) continue;
    const isText = TEXT_TYPES.has(channel.type as ChannelType);
    const isVoice = VOICE_TYPES.has(channel.type as ChannelType);
    if (!isText && !isVoice) continue;
    checked++;

    const issues: string[] = [];
    const typed = channel as unknown as OverwriteContainer & { parent?: OverwriteContainer | null };
    const everyoneCanView = everyoneAllowed(guild, typed, PermissionFlagsBits.ViewChannel);
    if (isText) {
      const bit = PermissionFlagsBits.SendMessages;
      if (everyoneCanView && everyoneAllowed(guild, typed, bit)) issues.push('@everyone can **Send Messages**');
      if (config.quarantine_role_id && !roleExplicitlyDenied(typed, config.quarantine_role_id, bit)) {
        issues.push('Quarantine lacks a Denied override for **Send Messages**');
      }
      if (config.muted_role_id && !roleExplicitlyDenied(typed, config.muted_role_id, bit)) {
        issues.push('Muted lacks a Denied override for **Send Messages**');
      }
    }
    if (isVoice) {
      const bit = PermissionFlagsBits.Connect;
      if (everyoneCanView && everyoneAllowed(guild, typed, bit)) issues.push('@everyone can **Connect**');
      if (config.quarantine_role_id && !roleExplicitlyDenied(typed, config.quarantine_role_id, bit)) {
        issues.push('Quarantine lacks a Denied override for **Connect**');
      }
      if (config.muted_role_id && !roleExplicitlyDenied(typed, config.muted_role_id, bit)) {
        issues.push('Muted lacks a Denied override for **Connect**');
      }
    }

    if (issues.length > 0) {
      perChannel.push(`<#${channel.id}> (${channel.name}): ${issues.join('; ')}`);
    }
  }

  const findings = perChannel.slice(0, maxFindings);
  return {
    checked,
    findings,
    truncated: Math.max(0, perChannel.length - findings.length),
    notes,
  };
}
