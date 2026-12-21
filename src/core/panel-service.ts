import { getClusterIdentities, getLatestSignalEvent, getPanel, savePanel, deletePanel, getGuildAsset, setGuildAsset, getGuildConfig } from './db/index.js';
import { DiscordApiError, type DiscordRest } from './discord-api.js';
import {
  buildPanel,
  buildVerifyCard,
  clampText,
  PANEL_PAGE_SIZE,
  type PanelPayload,
  type PanelIdentityView,
} from './panel.js';
import type { ConfidenceTier, DbClient, GuildConfig, PanelRow, SignalCode } from './types.js';

export interface PanelMeta {
  tier: ConfidenceTier;
  score: number;
  signals: SignalCode[];
}

export interface RefreshPanelInput {
  db: DbClient;
  discord: DiscordRest;
  guildId: string;
  groupTag: string;
  now: number;
  meta?: PanelMeta;
  liveStatuses?: Record<string, string>;
  page?: number;
  lastAction?: string | null;
  fallbackChannelId?: string | null;
}

export interface RefreshPanelResult {
  panel: PanelRow;
  payload: PanelPayload;
}

function derivePanelMeta(
  identities: Awaited<ReturnType<typeof getClusterIdentities>>,
  latest: { signals: SignalCode[]; riskScore: number } | null,
): PanelMeta {
  let top = identities[0];
  for (const identity of identities) {
    if (identity.risk_score > (top?.risk_score ?? -1)) top = identity;
  }
  const score = Math.max(top?.risk_score ?? 0, latest?.riskScore ?? 0);
  let tier: ConfidenceTier = top?.confidence_tier ?? 'shared_ip';
  if (score > (top?.risk_score ?? 0)) {
    tier = score >= 86 ? 'ban_evasion' : score >= 61 ? 'likely_alt' : score >= 26 ? 'shared_ip' : 'clean';
  }
  return { tier, score, signals: latest?.signals ?? [] };
}

/**
 * Renders and posts/edits the persistent panel for a cluster. Returns null when
 * there is no cluster and no panel channel. Callers handle Discord errors.
 */
export async function refreshClusterPanel(input: RefreshPanelInput): Promise<RefreshPanelResult | null> {
  const identities = await getClusterIdentities(input.db, input.guildId, input.groupTag);
  if (identities.length === 0) return null;
  const existing = await getPanel(input.db, input.guildId, input.groupTag);

  let meta = input.meta;
  if (!meta && existing) meta = { tier: existing.tier, score: existing.score, signals: existing.signals };
  if (!meta) {
    const latest = await getLatestSignalEvent(input.db, input.guildId, input.groupTag);
    meta = derivePanelMeta(identities, latest);
  }

  const views: PanelIdentityView[] = identities.map((identity) => ({
    identity,
    liveStatus: input.liveStatuses?.[identity.user_id] ?? null,
  }));
  const desiredPage = input.page ?? existing?.page ?? 0;
  const payload = buildPanel({
    groupTag: input.groupTag,
    tier: meta.tier,
    score: meta.score,
    signals: meta.signals,
    identities: views,
    page: desiredPage,
    lastAction: input.lastAction !== undefined ? input.lastAction : existing?.last_action,
    nowMs: input.now,
  });

  let channelId = existing?.channel_id ?? input.fallbackChannelId ?? null;
  if (!channelId) return null;

  let messageId = existing?.message_id ?? null;
  let channelChanged = false;
  const messagePayload = {
    flags: payload.flags,
    components: payload.components,
    allowed_mentions: { parse: [] },
  };

  if (existing && existing.channel_id === channelId && messageId) {
    try {
      await input.discord.editMessage(channelId, messageId, messagePayload);
    } catch (error) {
      if (error instanceof DiscordApiError && error.status === 404) {
        messageId = null;
        // If the whole panel channel was deleted, move the panel to the
        // configured fallback channel instead of trying to post into a dead id.
        if (
          error.discordCode === 10003 &&
          input.fallbackChannelId &&
          input.fallbackChannelId !== channelId
        ) {
          channelId = input.fallbackChannelId;
          channelChanged = true;
        }
      } else {
        throw error;
      }
    }
  } else {
    channelChanged = Boolean(existing);
    messageId = null;
  }

  if (!messageId) {
    const created = await input.discord.createMessage(channelId, messagePayload);
    messageId = created.id;
    if (channelChanged && existing) {
      await input.discord.deleteMessage(existing.channel_id, existing.message_id).catch(() => undefined);
    }
  }

  const panel: PanelRow = {
    guild_id: input.guildId,
    group_tag: input.groupTag,
    channel_id: channelId,
    message_id: messageId,
    page: payload.page,
    last_action: input.lastAction !== undefined ? input.lastAction : existing?.last_action ?? null,
    tier: meta.tier,
    score: meta.score,
    signals: meta.signals,
    updated_at: input.now,
  };
  await savePanel(input.db, panel);
  return { panel, payload };
}

/** Deletes a merged-away cluster's panel message and database row. */
export async function deleteClusterPanel(input: {
  db: DbClient;
  discord: DiscordRest;
  guildId: string;
  groupTag: string;
}): Promise<void> {
  const panel = await getPanel(input.db, input.guildId, input.groupTag);
  if (!panel) return;
  await input.discord.deleteMessage(panel.channel_id, panel.message_id).catch(() => undefined);
  await deletePanel(input.db, input.guildId, input.groupTag);
}

export function verifyUrl(baseUrl: string, guildId: string): string {
  return `${baseUrl.replace(/\/+$/, '')}/verify?guild=${encodeURIComponent(guildId)}`;
}

/** Posts or edits the /verify card and remembers its location. */
export async function publishVerifyCard(input: {
  db: DbClient;
  discord: DiscordRest;
  guildId: string;
  channelId: string;
  baseUrl: string;
  now: number;
}): Promise<{ channelId: string; messageId: string; url: string }> {
  const url = verifyUrl(input.baseUrl, input.guildId);
  const payload = buildVerifyCard(url);
  const existing = await getGuildAsset(input.db, input.guildId, 'verify_card');
  let messageId: string | null = existing?.messageId ?? null;

  if (existing && existing.channelId === input.channelId && messageId) {
    try {
      await input.discord.editMessage(input.channelId, messageId, {
        flags: payload.flags,
        components: payload.components,
      });
    } catch (error) {
      if (error instanceof DiscordApiError && error.status === 404) messageId = null;
      else throw error;
    }
  } else {
    messageId = null;
  }

  if (!messageId) {
    const created = await input.discord.createMessage(input.channelId, {
      flags: payload.flags,
      components: payload.components,
    });
    messageId = created.id;
    if (existing && existing.channelId !== input.channelId) {
      await input.discord.deleteMessage(existing.channelId, existing.messageId).catch(() => undefined);
    }
  }

  await setGuildAsset(input.db, input.guildId, 'verify_card', input.channelId, messageId, input.now);
  return { channelId: input.channelId, messageId, url };
}

export function truncateActionSummary(value: string): string {
  return clampText(value, 250);
}

export { PANEL_PAGE_SIZE };
export type { GuildConfig };
