import type { AsnFlag, ConfidenceTier, GuildConfig, IdentityStatus, SignalCode } from './types.js';

export interface RiskMatch {
  userId: string;
  status: IdentityStatus;
  cookie: boolean;
  fp: boolean;
  phone: boolean;
  ip: boolean;
}

export interface AltRiskInput {
  accountAgeHours: number | null;
  defaultAvatar: boolean;
  asnFlag: AsnFlag;
  matches: RiskMatch[];
  whitelistedUserIds?: string[];
  raidMode: boolean;
  joinBurst: boolean;
  bannedInviteOrNameMatch: boolean;
  config: Pick<
    GuildConfig,
    'min_account_age_hours' | 'trust_bypass_days' | 'vpn_policy' | 'raid_mode_enabled'
  >;
}

export interface AltRiskResult {
  score: number;
  tier: ConfidenceTier;
  signals: SignalCode[];
  deviceMatch: boolean;
  bannedLink: boolean;
  vpnFlag: boolean;
  newAccount: boolean;
  ipOnlyMatch: boolean;
  /** A banned account shares only the network hash. Staff review, never auto-ban. */
  bannedIpOnly: boolean;
}

const SIGNAL_ORDER: SignalCode[] = [
  'banned_link',
  'cookie_match',
  'fp_match',
  'phone_match',
  'ip_match',
  'vpn_flag',
  'new_account',
  'default_avatar',
  'join_burst',
  'banned_similar',
];

/**
 * Pure scoring engine. Weights for the same category are never added twice:
 * matching three accounts on the same fingerprint is still one fingerprint match.
 */
export function scoreAltRisk(input: AltRiskInput): AltRiskResult {
  const suppressed = new Set(input.whitelistedUserIds ?? []);
  const matches = input.matches.filter((m) => !suppressed.has(m.userId));
  const found = new Set<SignalCode>();

  let strongScore = 0;
  let strongDeviceActive = false;
  let bannedDevice = false;
  let bannedLink = false;
  let bannedIpOnly = false;
  let activeIpOnly = false;
  let otherBanned = false;

  for (const m of matches) {
    const device = m.cookie || m.fp || m.phone;
    if (m.cookie) found.add('cookie_match');
    if (m.fp) found.add('fp_match');
    if (m.phone) found.add('phone_match');

    if (m.status === 'banned') {
      otherBanned = true;
      if (device) {
        bannedDevice = true;
        bannedLink = true;
        found.add('banned_link');
        strongScore = Math.max(strongScore, 90);
      } else if (m.ip) {
        bannedIpOnly = true;
        found.add('ip_match');
      }
      continue;
    }

    if (device) {
      strongDeviceActive = true;
      if (m.cookie && m.fp) strongScore = Math.max(strongScore, 75);
      else if (m.cookie) strongScore = Math.max(strongScore, 55);
      else if (m.fp) strongScore = Math.max(strongScore, 45);
      else if (m.phone) strongScore = Math.max(strongScore, 75);
    } else if (m.ip) {
      activeIpOnly = true;
      found.add('ip_match');
    }
  }

  const ipOnlyMatch = activeIpOnly || bannedIpOnly;
  const deviceMatch = bannedDevice || strongDeviceActive;
  const vpnFlag = input.asnFlag === 'vpn' || input.asnFlag === 'proxy' || input.asnFlag === 'tor';
  const newAccount =
    input.accountAgeHours !== null && input.accountAgeHours < input.config.min_account_age_hours;
  const raidMode = input.raidMode || input.config.raid_mode_enabled;

  /** Older accounts get single-VPN and new-account noise waived unless anything stronger exists. */
  const trustBypass =
    input.accountAgeHours !== null &&
    input.accountAgeHours > input.config.trust_bypass_days * 24 &&
    !raidMode &&
    !deviceMatch &&
    !otherBanned;

  let score = strongScore;
  if (activeIpOnly) score += 20;
  if (bannedIpOnly) score += 35;

  if (vpnFlag) {
    found.add('vpn_flag');
    if (!trustBypass) score += 20;
  }
  if (newAccount) {
    found.add('new_account');
    if (!trustBypass) score += 15;
  }
  if (input.defaultAvatar) {
    found.add('default_avatar');
    score += 10;
  }
  if (input.joinBurst || raidMode) {
    found.add('join_burst');
    score += 15;
  }
  if (input.bannedInviteOrNameMatch) {
    found.add('banned_similar');
    score += 15;
  }

  score = Math.min(100, score);

  let tier: ConfidenceTier;
  // An IP-only link carries the shared_ip tag even at +20, since it must surface
  // as a low-urgency shared-network notice instead of disappearing as "clean".
  if (bannedLink || score >= 86) tier = 'ban_evasion';
  else if (score >= 61) tier = 'likely_alt';
  else if (score >= 26 || ipOnlyMatch) tier = 'shared_ip';
  else tier = 'clean';

  return {
    score,
    tier,
    signals: SIGNAL_ORDER.filter((code) => found.has(code)),
    deviceMatch,
    bannedLink,
    vpnFlag,
    newAccount,
    ipOnlyMatch,
    bannedIpOnly,
  };
}

/** Simple normalized edit distance ratio, 0..1. */
export function usernameSimilarity(a: string, b: string): number {
  const left = normalizeUsername(a);
  const right = normalizeUsername(b);
  if (!left || !right) return 0;
  if (left === right) return 1;
  const maxLen = Math.max(left.length, right.length);
  const distance = levenshtein(left, right, 64);
  return maxLen === 0 ? 0 : 1 - distance / maxLen;
}

export function normalizeUsername(value: string): string {
  return value.normalize('NFKC').toLowerCase().replace(/[\s_\-.,]+/g, '');
}

export function isSimilarUsername(a: string, b: string, threshold = 0.8): boolean {
  const left = normalizeUsername(a);
  const right = normalizeUsername(b);
  if (left.length < 3 || right.length < 3) return false;
  return usernameSimilarity(a, b) >= threshold;
}

function levenshtein(a: string, b: string, maxDistance: number): number {
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const value = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost);
      current[j] = value;
      if (value < rowMin) rowMin = value;
    }
    if (rowMin > maxDistance) return maxDistance + 1;
    previous = current;
  }
  return previous[b.length];
}
