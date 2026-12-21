import { describe, expect, it } from 'vitest';
import {
  buildPanel,
  buildVerifyCard,
  IS_COMPONENTS_V2,
  PANEL_PAGE_SIZE,
  type PanelIdentityView,
} from '../src/core/panel.js';
import type { AltIdentity } from '../src/core/types.js';

function identity(i: number, overrides: Partial<AltIdentity> = {}): AltIdentity {
  return {
    guild_id: 'g1',
    user_id: `1000000000000000${i}`,
    ip_hash: 'a'.repeat(64),
    cookie_hash: 'b'.repeat(64),
    fp_hash: 'c'.repeat(64),
    optional_phone_hash: null,
    asn_flag: 'clean',
    risk_score: 75,
    confidence_tier: 'likely_alt',
    group_tag: '8F3A1C',
    status: 'quarantined',
    account_created_at: Date.UTC(2020, 0, 1),
    invite_code: 'inviteCode',
    verified_at: null,
    last_checked_at: Date.UTC(2026, 0, 1),
    ...overrides,
  };
}

function textContents(payload: { components: unknown[] }): string[] {
  const out: string[] = [];
  const visit = (node: unknown) => {
    if (!node || typeof node !== 'object') return;
    const obj = node as Record<string, unknown>;
    if (obj.type === 10 && typeof obj.content === 'string') out.push(obj.content);
    if (Array.isArray(obj.components)) obj.components.forEach(visit);
  };
  payload.components.forEach(visit);
  return out;
}

function countComponents(payload: { components: unknown[] }): number {
  let count = 0;
  const visit = (node: unknown) => {
    if (!node || typeof node !== 'object') return;
    const obj = node as Record<string, unknown>;
    count++;
    if (Array.isArray(obj.components)) obj.components.forEach(visit);
    if (obj.accessory) visit(obj.accessory);
  };
  payload.components.forEach(visit);
  return count;
}

describe('buildPanel', () => {
  const views = (n: number): PanelIdentityView[] =>
    Array.from({ length: n }, (_, i) => ({ identity: identity(i) }));

  it('builds a Components V2 container with pagination, select and action buttons', () => {
    const payload = buildPanel({
      groupTag: '8F3A1C',
      tier: 'likely_alt',
      score: 75,
      signals: ['cookie_match', 'fp_match'],
      identities: views(3),
      page: 0,
      lastAction: 'Timeout: <@1> for 1h',
      nowMs: Date.UTC(2026, 0, 2),
    });
    expect(payload.flags).toBe(IS_COMPONENTS_V2);
    expect(payload.totalPages).toBe(1);
    const json = JSON.stringify(payload);
    expect(json).toContain('#8F3A1C');
    expect(json).toContain('Likely Alt');
    expect(json).toContain('Cookie Match');
    expect(json).toContain('Browser FP Match');
    expect(json).toContain('alt:select:8F3A1C');
    expect(json).toContain('alt:act:timeout:8F3A1C');
    expect(json).toContain('alt:act:ban:8F3A1C');
    expect(json).toContain('alt:act:whitelist:8F3A1C');
    expect(json).toContain('Last action: Timeout');
  });

  it('paginates more than eight accounts, clamps the page and exposes only current page targets', () => {
    const many = views(19);
    const first = buildPanel({
      groupTag: '8F3A1C',
      tier: 'likely_alt',
      score: 75,
      signals: [],
      identities: many,
      page: 0,
      nowMs: 2_000_000_000_000,
    });
    expect(first.totalPages).toBe(3);
    expect(first.page).toBe(0);
    const firstJson = JSON.stringify(first);
    expect(firstJson).toContain('Prev');
    expect(firstJson).toContain('Next');
    expect(firstJson.match(/alt:page:8F3A1C:/g)?.length).toBeGreaterThanOrEqual(2);

    const last = buildPanel({
      groupTag: '8F3A1C',
      tier: 'likely_alt',
      score: 75,
      signals: [],
      identities: many,
      page: 99,
      nowMs: 2_000_000_000_000,
    });
    expect(last.page).toBe(2);
    const visible = textContents(last).join('\n');
    const firstVisible = textContents(first).join('\n');
    expect((firstVisible.match(/<@1000000000000000/g) ?? []).length).toBeGreaterThanOrEqual(PANEL_PAGE_SIZE);
    expect((visible.match(/<@1000000000000000/g) ?? []).length).toBeLessThanOrEqual(PANEL_PAGE_SIZE);

    const lastJson = JSON.stringify(last);
    expect(lastJson).toContain('"disabled":true');
    expect(lastJson).toContain('"label":"Next"');
  });

  it('never includes hashes, raw identifiers or exceeds Discord V2 limits', () => {
    const payload = buildPanel({
      groupTag: '8F3A1C',
      tier: 'ban_evasion',
      score: 90,
      signals: ['banned_link', 'cookie_match'],
      identities: views(25),
      page: 1,
      nowMs: 2_000_000_000_000,
    });
    const json = JSON.stringify(payload);
    expect(json).not.toContain('a'.repeat(64));
    expect(json).not.toContain('b'.repeat(64));
    expect(json).not.toContain('c'.repeat(64));
    expect(countComponents(payload)).toBeLessThanOrEqual(40);
    for (const text of textContents(payload)) expect(text.length).toBeLessThanOrEqual(4000);
    // Select options: "all" plus at most 8 current-page accounts.
    const container = payload.components[0] as { components: Array<Record<string, unknown>> };
    const selectRow = container.components.find(
      (c) => c.type === 1 && Array.isArray(c.components) && (c.components as Array<Record<string, unknown>>)[0]?.type === 3,
    ) as { components: Array<{ options: unknown[]; max_values: number }> };
    expect(selectRow.components[0].options.length).toBeLessThanOrEqual(9);
    expect(selectRow.components[0].options.length).toBeLessThanOrEqual(25);
  });

  it('shows live timeout/mute status offline overrides', () => {
    const payload = buildPanel({
      groupTag: 'ABCDEF',
      tier: 'shared_ip',
      score: 40,
      signals: ['ip_match', 'vpn_flag'],
      identities: [
        { identity: identity(1, { status: 'quarantined' }), liveStatus: 'Timed Out' },
        { identity: identity(2, { status: 'quarantined' }), liveStatus: 'Muted' },
      ],
      page: 0,
      nowMs: 2_000_000_000_000,
    });
    const text = textContents(payload).join('\n');
    expect(text).toContain('Timed Out');
    expect(text).toContain('Muted');
    expect(text).toContain('Shared Network');
  });
});

describe('buildVerifyCard', () => {
  it('renders a Components V2 card with a link button to the verification portal', () => {
    const url = 'https://verify.example.workers.dev/verify?guild=123';
    const payload = buildVerifyCard(url);
    expect(payload.flags).toBe(IS_COMPONENTS_V2);
    const json = JSON.stringify(payload);
    expect(json).toContain('"style":5');
    expect(json).toContain(url);
    expect(json).toContain('Verify');
  });
});
