import type { AltIdentity, ConfidenceTier, IdentityStatus, SignalCode } from './types.js';

export const IS_COMPONENTS_V2 = 1 << 15;
export const EPHEMERAL = 1 << 6;
export const PANEL_PAGE_SIZE = 8;

export interface PanelIdentityView {
  identity: AltIdentity;
  liveStatus?: string | null;
}

export interface BuildPanelInput {
  groupTag: string;
  tier: ConfidenceTier;
  score: number;
  signals: SignalCode[];
  identities: PanelIdentityView[];
  page: number;
  lastAction?: string | null;
  nowMs?: number;
}

export interface PanelPayload {
  flags: number;
  components: unknown[];
  page: number;
  totalPages: number;
  allowed_mentions: { parse: string[] };
}

const SIGNAL_LABELS: Record<SignalCode, string> = {
  banned_link: 'Banned Link',
  cookie_match: 'Cookie Match',
  fp_match: 'Browser FP Match',
  phone_match: 'Phone Match',
  ip_match: 'Shared IP',
  vpn_flag: 'VPN / Proxy',
  new_account: 'New Account',
  default_avatar: 'Default Avatar',
  join_burst: 'Join Burst',
  banned_similar: 'Banned Name / Invite Similarity',
};

const TIER_LABEL: Record<ConfidenceTier, string> = {
  clean: 'Clean',
  shared_ip: 'Shared Network',
  likely_alt: 'Likely Alt',
  ban_evasion: 'Ban Evasion',
};

const TIER_COLOR: Record<ConfidenceTier, number> = {
  clean: 0x57f287,
  shared_ip: 0xfee75c,
  likely_alt: 0xe67e22,
  ban_evasion: 0xed4245,
};

const STATUS_LABEL: Record<IdentityStatus, string> = {
  verified: 'Active',
  unverified: 'Unverified',
  quarantined: 'Quarantined',
  flagged_shared_ip: 'Shared Network',
  whitelisted: 'Whitelisted',
  left: 'Left',
  banned: 'Banned',
};

export function statusLabel(status: IdentityStatus, liveStatus?: string | null): string {
  if (liveStatus === 'Timed Out' || liveStatus === 'Muted') return liveStatus;
  return STATUS_LABEL[status] ?? status;
}

export function clampText(value: string, max: number): string {
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  return clean.length <= max ? clean : `${clean.slice(0, Math.max(0, max - 1))}…`;
}

function displayAgeDays(accountCreatedAt: number, nowMs: number): string {
  if (!accountCreatedAt || accountCreatedAt <= 0) return 'age unknown';
  const days = Math.max(0, Math.floor((nowMs - accountCreatedAt) / 86_400_000));
  return `${days}d old`;
}

function accountLine(view: PanelIdentityView, nowMs: number): string {
  const id = view.identity.user_id;
  const invite = view.identity.invite_code
    ? `Invite \`${clampText(view.identity.invite_code.replace(/[`\r\n]/g, ''), 24)}\``
    : 'Invite unknown';
  const verified = view.identity.verified_at
    ? `Verified <t:${Math.floor(view.identity.verified_at / 1000)}:R>`
    : 'Not verified';
  const status = statusLabel(view.identity.status, view.liveStatus);
  return `> <@${id}> (\`${id}\`) — **${status}** • ${displayAgeDays(
    view.identity.account_created_at,
    nowMs,
  )} • ${invite} • ${verified}`;
}

/** Builds the Components V2 moderation panel. Contains no hashes or raw identifiers. */
export function buildPanel(input: BuildPanelInput): PanelPayload {
  const nowMs = input.nowMs ?? Date.now();
  const totalPages = Math.max(1, Math.ceil(input.identities.length / PANEL_PAGE_SIZE));
  const page = Math.min(Math.max(0, Math.floor(input.page)), totalPages - 1);
  const pageItems = input.identities.slice(page * PANEL_PAGE_SIZE, (page + 1) * PANEL_PAGE_SIZE);
  const tag = input.groupTag.replace(/[^A-Za-z0-9]/g, '').slice(0, 12).toUpperCase();
  const tier = input.tier in TIER_LABEL ? input.tier : 'shared_ip';

  const summary = [
    `## #${tag} • ${TIER_LABEL[tier]}`,
    `**Risk score:** ${Math.max(0, Math.min(100, Math.floor(input.score)))}/100 • **Linked accounts:** ${input.identities.length}`,
    `**Signals:** ${
      input.signals.length
        ? input.signals.map((code) => SIGNAL_LABELS[code] ?? code).join(', ')
        : 'None recorded'
    }`,
  ].join('\n');

  const accountsText = pageItems.length
    ? pageItems.map((view) => accountLine(view, nowMs)).join('\n')
    : 'No accounts are linked to this cluster.';

  const selectOptions = [
    {
      label: 'All Linked Accounts (Active Only)',
      value: 'all',
      description: 'Target every active member currently in this cluster',
    },
    ...pageItems.map((view) => ({
      label: clampText(`User ${view.identity.user_id}`, 100),
      value: view.identity.user_id,
      description: clampText(
        `${statusLabel(view.identity.status, view.liveStatus)} • ${displayAgeDays(
          view.identity.account_created_at,
          nowMs,
        )} • risk ${view.identity.risk_score}`,
        100,
      ),
    })),
  ].slice(0, 25);

  const actionButton = (action: string, label: string, style: number) => ({
    type: 2,
    style,
    label,
    custom_id: `alt:act:${action}:${tag}`,
  });

  const pageButton = (label: string, target: number, disabled: boolean) => ({
    type: 2,
    style: 2,
    label,
    custom_id: `alt:page:${tag}:${target}`,
    disabled,
  });

  const footer = [
    `Page ${page + 1}/${totalPages} • Pick targets in the menu, then choose an action. Bans and timeouts require confirmation.`,
    input.lastAction ? `Last action: ${clampText(input.lastAction, 220)}` : null,
  ]
    .filter(Boolean)
    .join('\n');

  const container = {
    type: 17,
    accent_color: TIER_COLOR[tier as ConfidenceTier],
    components: [
      { type: 10, content: summary },
      { type: 14, divider: true, spacing: 1 },
      { type: 10, content: accountsText },
      { type: 14, divider: true, spacing: 1 },
      {
        type: 1,
        components: [
          {
            type: 3,
            custom_id: `alt:select:${tag}`,
            placeholder: 'Select target account(s)…',
            min_values: 1,
            max_values: Math.min(25, selectOptions.length),
            options: selectOptions,
          },
        ],
      },
      {
        type: 1,
        components: [
          actionButton('timeout', 'Timeout', 1),
          actionButton('mute', 'Mute', 2),
          actionButton('release', 'Unmute / Release', 2),
          actionButton('ban', 'Ban', 4),
          actionButton('whitelist', 'Whitelist', 3),
        ],
      },
      {
        type: 1,
        components: [
          pageButton('Prev', page - 1, page <= 0),
          pageButton('Next', page + 1, page >= totalPages - 1),
        ],
      },
      { type: 10, content: footer },
    ],
  };

  return {
    flags: IS_COMPONENTS_V2,
    components: [container],
    page,
    totalPages,
    allowed_mentions: { parse: [] },
  };
}

export function buildVerifyCard(url: string): { flags: number; components: unknown[] } {
  return {
    flags: IS_COMPONENTS_V2,
    components: [
      {
        type: 17,
        accent_color: 0x5865f2,
        components: [
          {
            type: 9,
            components: [
              {
                type: 10,
                content:
                  '## Verify to enter the server\nClick **Verify**, sign in with Discord, and complete a quick browser check. Only a one-way hash of verification signals is stored — never your raw IP, cookies, or browser ID.',
              },
            ],
            accessory: {
              type: 2,
              style: 5,
              label: 'Verify',
              url,
            },
          },
          {
            type: 14,
            divider: true,
            spacing: 1,
          },
          {
            type: 10,
            content:
              'Takes about a minute. If the button does not open, contact a server moderator.',
          },
        ],
      },
    ],
  };
}
