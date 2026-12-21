import {
  countRecentJoins,
  findBannedInviteCodeMatch,
  findEarliestClusterTag,
  findMatches,
  getGuildConfig,
  getIdentity,
  getPanel,
  getRecentBannedNames,
  getWhitelistedOthers,
  insertSignalEvent,
  reassignClusters,
  saveVerificationIdentity,
} from '../core/db/index.js';
import type { DiscordRest } from '../core/discord-api.js';
import { hashSignal, hmacSha256Hex, randomGroupTag } from '../core/crypto.js';
import { checkIpReputation } from '../core/ip-reputation.js';
import { deleteClusterPanel, refreshClusterPanel } from '../core/panel-service.js';
import { verifyPhoneOtp, type PhoneOtpAdapter } from '../core/phone-otp.js';
import { applyRoleOps, planOutcomeRoleOps } from '../core/role-sync.js';
import { isSimilarUsername, normalizeUsername, scoreAltRisk } from '../core/scoring.js';
import type {
  ConfidenceTier,
  DbClient,
  GuildConfig,
  IdentityStatus,
  SignalCode,
  SignalHashes,
} from '../core/types.js';
import { verifyTurnstile } from './turnstile.js';

export type SubmitStatus =
  | 'verified'
  | 'review'
  | 'quarantined'
  | 'blocked_vpn'
  | 'rate_limited'
  | 'turnstile_failed'
  | 'not_configured'
  | 'error';

export interface SubmitVerificationInput {
  db: DbClient;
  discord: DiscordRest;
  secret: string;
  now: number;
  guildId: string;
  userId: string;
  username: string;
  accountCreatedAt: number;
  defaultAvatar: boolean;
  rawIp: string;
  rawCookie: string | null;
  fpVisitorId: string | null;
  turnstileToken: string;
  phoneVerificationToken?: string | null;
  phoneOtpAdapter?: PhoneOtpAdapter;
  turnstileSecret: string;
  proxycheckApiKey?: string;
  enablePhoneOtp: boolean;
  fetchImpl?: typeof fetch;
}

export interface SubmitResult {
  httpStatus: number;
  status: SubmitStatus;
  message: string;
}

const RATE_WINDOW_MS = 10 * 60 * 1000;
const BANNED_SIMILARITY_WINDOW_MS = 30 * 86_400_000;

function boundedSignal(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 512) return null;
  return trimmed;
}

function signalLabels(signals: SignalCode[]): string {
  if (signals.length === 0) return 'none';
  return signals.join(', ').replace(/_/g, ' ');
}

/**
 * Runs the complete verification pipeline after an authenticated OAuth
 * callback. Callers supply only in-memory raw signals. The order protects
 * free quotas: validate/rate-limit -> Turnstile -> cached IP reputation ->
 * hash -> score -> persist -> roles -> staff notifications.
 */
export async function submitVerification(input: SubmitVerificationInput): Promise<SubmitResult> {
  const { db, discord, secret, now, guildId, userId } = input;

  const config = await getGuildConfig(db, guildId);
  if (!config) {
    return {
      httpStatus: 503,
      status: 'not_configured',
      message: 'Verification is not configured for this server yet.',
    };
  }

  const rawIp = input.rawIp.trim();
  const ipHash = await hashSignal('ip', rawIp, guildId, secret);

  // Rate-limit on opaque HMAC buckets so hashes stay uniform and short-lived.
  const userBucket = `u:${(await hmacSha256Hex(secret, `rate:user:${guildId}:${userId}`)).slice(0, 40)}`;
  const ipBucket = `i:${(await hmacSha256Hex(secret, `rate:ip:${guildId}:${ipHash}`)).slice(0, 40)}`;
  const userAllowed = await consumeLimit(db, userBucket, now);
  const ipAllowed = await consumeLimit(db, ipBucket, now);
  if (!userAllowed || !ipAllowed) {
    return {
      httpStatus: 429,
      status: 'rate_limited',
      message: 'Too many verification attempts. Please wait 10 minutes and try again.',
    };
  }

  const turnstileOk = await verifyTurnstile({
    token: input.turnstileToken,
    secret: input.turnstileSecret,
    remoteIp: rawIp,
    fetchImpl: input.fetchImpl,
  });
  if (!turnstileOk) {
    return {
      httpStatus: 403,
      status: 'turnstile_failed',
      message: 'The verification check could not be confirmed. Complete it again and retry.',
    };
  }

  const reputation = await checkIpReputation({
    db,
    rawIp,
    ipHash,
    apiKey: input.proxycheckApiKey,
    fetchImpl: input.fetchImpl,
    now,
  });
  const asnFlag = reputation.asnFlag;

  const cookieValue = boundedSignal(input.rawCookie);
  const fpValue = boundedSignal(input.fpVisitorId);
  let phoneValue: string | null = null;
  if (input.enablePhoneOtp && input.phoneVerificationToken && input.phoneOtpAdapter) {
    const verified = await verifyPhoneOtp(input.phoneOtpAdapter, {
      guildId,
      userId,
      token: input.phoneVerificationToken,
      now,
    });
    phoneValue = verified?.e164 ?? null;
  }

  const [cookieHash, fpHash, phoneHash] = await Promise.all([
    cookieValue ? hashSignal('cookie', cookieValue, guildId, secret) : Promise.resolve(null),
    fpValue ? hashSignal('fp', fpValue, guildId, secret) : Promise.resolve(null),
    phoneValue ? hashSignal('phone', phoneValue, guildId, secret) : Promise.resolve(null),
  ]);
  const hashes: SignalHashes = { ip: ipHash, cookie: cookieHash, fp: fpHash, phone: phoneHash };

  const existing = await getIdentity(db, guildId, userId);
  const matches = await findMatches(db, guildId, userId, hashes);
  const whitelisted = await getWhitelistedOthers(db, guildId, userId);
  const joinBurst = (await countRecentJoins(db, guildId, now - 30_000, now)) >= 5;

  const usernameNormalized = normalizeUsername(input.username);
  let nameSimilar = false;
  if (usernameNormalized.length >= 3) {
    const bannedNames = await getRecentBannedNames(db, guildId, now);
    nameSimilar = bannedNames.some((name) => isSimilarUsername(name, usernameNormalized));
  }
  const inviteSimilar = await findBannedInviteCodeMatch(
    db,
    guildId,
    existing?.invite_code ?? null,
    now - BANNED_SIMILARITY_WINDOW_MS,
  );

  const accountAgeHours =
    input.accountCreatedAt > 0 ? Math.max(0, (now - input.accountCreatedAt) / 3_600_000) : null;

  const risk = scoreAltRisk({
    accountAgeHours,
    defaultAvatar: input.defaultAvatar,
    asnFlag,
    matches: matches.map((m) => ({
      userId: m.identity.user_id,
      status: m.identity.status,
      cookie: m.match.cookie,
      fp: m.match.fp,
      phone: m.match.phone,
      ip: m.match.ip,
    })),
    whitelistedUserIds: whitelisted,
    raidMode: config.raid_mode_enabled,
    joinBurst,
    bannedInviteOrNameMatch: nameSimilar || inviteSimilar,
    config,
  });

  if (config.vpn_policy === 'block_verify' && risk.vpnFlag) {
    return {
      httpStatus: 200,
      status: 'blocked_vpn',
      message:
        'A VPN, proxy, or Tor connection was detected and this server requires verification without one. Disable it and try again. No penalty has been applied.',
    };
  }

  // --- Cluster selection: strong links only; IP-only never merges clusters. ---
  const suppressed = new Set(whitelisted);
  const strongTags = matches
    .filter(
      (m) =>
        !suppressed.has(m.identity.user_id) &&
        (m.match.cookie || m.match.fp || m.match.phone),
    )
    .map((m) => m.identity.group_tag);
  const candidateTags = [...(existing ? [existing.group_tag] : []), ...strongTags];
  const groupTag = (await findEarliestClusterTag(db, guildId, candidateTags)) ?? randomGroupTag();
  const mergedTags = [...new Set(candidateTags)].filter((tag) => tag && tag !== groupTag);

  // Capture old panels before the cluster rows are reassigned.
  const mergedPanels = [];
  for (const tag of mergedTags) {
    const panel = await getPanel(db, guildId, tag);
    if (panel) mergedPanels.push({ tag, panel });
  }

  type Outcome = {
    status: IdentityStatus;
    result: 'verified' | 'review' | 'quarantined';
    verifiedAt: number | null;
    panelNeeded: boolean;
    sharedNotice: boolean;
  };

  let outcome: Outcome;
  if (risk.tier === 'clean') {
    outcome = { status: 'verified', result: 'verified', verifiedAt: now, panelNeeded: false, sharedNotice: false };
  } else if (risk.tier === 'shared_ip') {
    if (risk.bannedIpOnly) {
      // Banned-account IP match without any device match: hold for staff review
      // (never auto-ban and never merge clusters on weak network evidence).
      outcome = {
        status: config.quarantine_role_id ? 'quarantined' : 'unverified',
        result: 'quarantined',
        verifiedAt: null,
        panelNeeded: true,
        sharedNotice: false,
      };
    } else if (config.raid_mode_enabled) {
      outcome = { status: 'unverified', result: 'review', verifiedAt: null, panelNeeded: false, sharedNotice: true };
    } else {
      outcome = { status: 'verified', result: 'verified', verifiedAt: now, panelNeeded: false, sharedNotice: true };
    }
  } else {
    outcome = {
      status: config.quarantine_role_id ? 'quarantined' : 'unverified',
      result: 'quarantined',
      verifiedAt: null,
      panelNeeded: true,
      sharedNotice: false,
    };
  }

  // --- Persist identity, history, cluster merge and the signal event. --------
  await reassignClusters(db, guildId, groupTag, mergedTags);
  await saveVerificationIdentity(db, {
    guildId,
    userId,
    hashes,
    asnFlag,
    riskScore: risk.score,
    tier: risk.tier,
    groupTag,
    status: outcome.status,
    accountCreatedAt: input.accountCreatedAt,
    inviteCode: existing?.invite_code ?? null,
    verifiedAt: outcome.verifiedAt,
    now,
  });
  await insertSignalEvent(db, {
    guildId,
    userId,
    groupTag,
    signals: risk.signals,
    riskScore: risk.score,
    now,
  });

  // Remove panels belonging to clusters that were merged into the chosen tag.
  for (const merged of mergedPanels) {
    await deleteClusterPanel({ db, discord, guildId, groupTag: merged.tag }).catch(() => undefined);
  }

  // --- Apply Discord roles; queue failures for the bot's retry loop. --------
  const reason = `Alt protection: ${risk.tier} (${risk.score})`;
  const ops = planOutcomeRoleOps(config, outcome.status);
  await applyRoleOps({ discord, db, guildId, userId, ops, reason, now });

  // --- Optional automatic evasion action. Never a permanent ban. ------------
  let autoSummary: string | null = null;
  if (risk.tier === 'ban_evasion' && config.auto_action_ban_evasion && !outcome.sharedNotice) {
    autoSummary = 'Auto action failed; manual review required.';
    try {
      await discord.timeoutMember(guildId, userId, now + 86_400_000, 'Alt protection: ban evasion');
      autoSummary = `Auto: 24h timeout applied (<@${userId}>)`;
    } catch {
      try {
        await discord.kickMember(guildId, userId, 'Alt protection: ban evasion (kick fallback)');
        autoSummary = `Auto: kicked (<@${userId}>) after timeout was unavailable`;
      } catch {
        // Keep the failure summary; account remains quarantined.
      }
    }
  }

  // --- Staff notifications. Failures never undo a persisted verification. ---
  if (outcome.panelNeeded) {
    await refreshClusterPanel({
      db,
      discord,
      guildId,
      groupTag,
      now,
      meta: { tier: risk.tier, score: risk.score, signals: risk.signals },
      fallbackChannelId: config.staff_alert_channel_id,
      lastAction: autoSummary ?? undefined,
    }).catch(() => null);
  } else {
    // An existing panel for this cluster must also reflect clean/re-verified state changes.
    const existingPanel = await getPanel(db, guildId, groupTag).catch(() => null);
    if (existingPanel) {
      await refreshClusterPanel({
        db,
        discord,
        guildId,
        groupTag,
        now,
        meta: { tier: risk.tier, score: risk.score, signals: risk.signals },
        lastAction: autoSummary ?? undefined,
      }).catch(() => null);
    }
  }
  if (!outcome.panelNeeded && outcome.sharedNotice && config.staff_alert_channel_id) {
    const held = outcome.result === 'review';
    const content = `**Shared Network Notice** — <@${userId}> ${
      held ? 'is held in Unverified because raid mode is active' : 'passed verification'
    } with a low-confidence network match (score ${risk.score}; signals: ${signalLabels(risk.signals)}). No action is required unless this looks suspicious.`;
    await discord
      .createMessage(config.staff_alert_channel_id, { content, allowed_mentions: { parse: [] } })
      .catch(() => undefined);
  }

  if (outcome.result === 'verified') {
    return {
      httpStatus: 200,
      status: 'verified',
      message:
        risk.tier === 'shared_ip'
          ? 'You are verified. Your network is shared with other members, so staff received a low-priority notice. No action is needed from you.'
          : 'You are verified. Welcome to the server!',
    };
  }
  if (outcome.result === 'review') {
    return {
      httpStatus: 200,
      status: 'review',
      message:
        'Verification received. Because raid mode is active, your account is being held briefly for staff review.',
    };
  }
  return {
    httpStatus: 200,
    status: 'quarantined',
    message:
      'Verification received. Your account has been held for staff review. A moderator will release or contact you if needed.',
  };
}

async function consumeLimit(db: DbClient, bucket: string, now: number): Promise<boolean> {
  const { consumeRateLimit } = await import('../core/db/index.js');
  return consumeRateLimit(db, bucket, 5, RATE_WINDOW_MS, now);
}

export type { ConfidenceTier, GuildConfig };
