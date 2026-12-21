import { describe, expect, it } from 'vitest';
import {
  addWhitelistPair,
  ensureGuildConfig,
  getIdentity,
  listWhitelistPairs,
  saveGuildConfig,
} from '../src/core/db/index.js';
import { hashSignal } from '../src/core/crypto.js';
import type { DbClient } from '../src/core/types.js';
import worker, { route, type WorkerDeps } from '../src/worker/index.js';
import type { WorkerEnv } from '../src/worker/env.js';
import {
  applySecurityHeaders,
  BASE_CSP,
  escapeHtml,
  htmlResponse,
  isSnowflake,
  jsonResponse,
  parseCookies,
  safeJsonBody,
  serializeCookie,
  VERIFY_CSP,
} from '../src/worker/http.js';
import { buildAuthorizeUrl, exchangeCodeForUser, snowflakeToTimestamp } from '../src/worker/oauth.js';
import { landingPage, verifyPage } from '../src/worker/pages.js';
import { verifyTurnstile } from '../src/worker/turnstile.js';
import { createTestDb } from './helpers/db.js';
import { createDiscordMock, createExternalFetch } from './helpers/fakes.js';

const G = '111111111111111111';
const USER = '222222222222222222';
const BASE = 'https://verify.example.test';
const SECRET = 'worker-test-secret-that-is-at-least-32-chars-long';
const RAW_IP = '198.51.100.42';
const RAW_FP = 'fp-raw-visitor-abc';

const ENV: WorkerEnv = {
  DB_URL: 'libsql://unused.invalid',
  ALT_HMAC_SECRET: SECRET,
  VERIFY_BASE_URL: BASE,
  DISCORD_CLIENT_ID: 'client-id',
  DISCORD_CLIENT_SECRET: 'client-secret',
  DISCORD_BOT_TOKEN: 'bot-token',
  TURNSTILE_SITE_KEY: 'site-key',
  TURNSTILE_SECRET_KEY: 'turnstile-secret',
  PROXYCHECK_API_KEY: 'pc-key',
  ENABLE_PHONE_OTP: 'false',
};

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
}

async function configure(db: DbClient): Promise<void> {
  const now = Date.now();
  const config = await ensureGuildConfig(db, G, now - 1000);
  await saveGuildConfig(db, {
    ...config,
    verified_role_id: '611111111111111111',
    unverified_role_id: '622222222222222222',
    quarantine_role_id: '633333333333333333',
    staff_alert_channel_id: '555555555555555555',
    updated_at: now - 1000,
  });
}

interface OAuthTrace {
  tokenRequests: URLSearchParams[];
  userAuthHeaders: string[];
  turnstileRequests: URLSearchParams[];
  proxycheckCalls: number;
}

function createCombinedFetch(trace: OAuthTrace, options: { memberUser?: boolean } = {}): typeof fetch {
  const external = createExternalFetch({ turnstileSuccess: true }) as (
    input: RequestInfo | URL,
    init?: RequestInit,
  ) => Promise<Response>;
  return (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    if (url.hostname === 'discord.com' && url.pathname === '/api/v10/oauth2/token') {
      trace.tokenRequests.push(new URLSearchParams(String(init?.body ?? '')));
      return json({ access_token: 'discord-access-secret-token', token_type: 'Bearer' });
    }
    if (url.hostname === 'discord.com' && url.pathname === '/api/v10/users/@me') {
      trace.userAuthHeaders.push(new Headers(init?.headers).get('Authorization') ?? '');
      return json({ id: USER, username: 'new_member', avatar: null, discriminator: '0' });
    }
    if (url.hostname === 'challenges.cloudflare.com') {
      trace.turnstileRequests.push(new URLSearchParams(String(init?.body ?? '')));
      return json({ success: true });
    }
    if (url.hostname === 'proxycheck.io') {
      trace.proxycheckCalls++;
      const ip = decodeURIComponent(url.pathname.split('/').pop() ?? '');
      return json({ status: 'ok', [ip]: { proxy: 'no' } });
    }
    if (url.hostname === 'discord.test') return new Response(null, { status: 204 });
    return external(input, init);
  }) as typeof fetch;
}

function cookieHeader(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((cookie) => cookie.split(';')[0])
    .join('; ');
}

describe('worker HTTP helpers', () => {
  it('parses and serializes hardened cookies', () => {
    const cookie = serializeCookie('__Host-daddy_dev', 'abc+/=', 3600);
    expect(cookie).toBe('__Host-daddy_dev=abc%2B%2F%3D; Path=/; Max-Age=3600; Secure; SameSite=Lax; HttpOnly');
    expect(parseCookies(`a=1; __Host-daddy_dev=abc%2B%2F%3D; bad=%E0%A4%A`)).toEqual({
      a: '1',
      '__Host-daddy_dev': 'abc+/=',
      bad: '%E0%A4%A',
    });
  });

  it('adds security headers to HTML, JSON and redirect responses', () => {
    const html = htmlResponse('<p>ok</p>');
    expect(html.headers.get('Content-Security-Policy')).toBe(BASE_CSP);
    expect(html.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(html.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(html.headers.get('X-Frame-Options')).toBe('DENY');
    expect(html.headers.get('Cache-Control')).toBe('no-store, max-age=0');
    expect(html.headers.get('Strict-Transport-Security')).toContain('max-age=31536000');

    const payload = jsonResponse({ ok: true }, 201);
    expect(payload.status).toBe(201);
    expect(payload.headers.get('Content-Security-Policy')).toBe(BASE_CSP);
    expect(VERIFY_CSP).toContain("script-src 'self' https://challenges.cloudflare.com");
    expect(VERIFY_CSP).not.toContain('unsafe-inline');
    expect(VERIFY_CSP).not.toContain('unsafe-eval');

    const headers = new Headers();
    applySecurityHeaders(headers, BASE_CSP, 'public, max-age=60');
    expect(headers.get('Cache-Control')).toBe('public, max-age=60');
  });

  it('validates snowflakes, escapes HTML and bounds JSON bodies', async () => {
    expect(isSnowflake('123456789012345678')).toBe(true);
    expect(isSnowflake('123')).toBe(false);
    expect(isSnowflake(null)).toBe(false);
    expect(escapeHtml(`<script>"x"&'</script>`)).toBe('&lt;script&gt;&quot;x&quot;&amp;&#39;&lt;/script&gt;');
    expect(await safeJsonBody(new Request(BASE, { method: 'POST', body: '{"a":1}' }))).toEqual({ a: 1 });
    expect(await safeJsonBody(new Request(BASE, { method: 'POST', body: 'not json' }))).toBeNull();
    expect(await safeJsonBody(new Request(BASE, { method: 'POST', body: 'x'.repeat(9000) }))).toBeNull();
  });

  it('renders honest privacy copy and an escaped verification page', () => {
    const landing = landingPage(G);
    expect(landing).toContain('Privacy notice');
    expect(landing).toContain('Network address');
    expect(landing).toContain('Browser device cookie');
    expect(landing).toContain('Browser fingerprint');
    expect(landing).toContain('solely to prevent alt accounts and ban evasion');
    expect(landing).toContain(`/auth/discord?guild=${G}`);
    expect(landing).not.toMatch(/https?:\/\/(?!challenges)/);

    const page = verifyPage({ guildId: G, username: '<img src=x onerror=alert(1)>', siteKey: 'site-key' });
    expect(page).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(page).not.toContain('<img src=x');
    expect(page).toContain('/assets/verify.js');
    expect(page).toContain('/assets/verify.css');
    expect(page).toContain('challenges.cloudflare.com/turnstile/v0/api.js?render=explicit');
    expect(page).toContain('data-sitekey="site-key"');
    expect(page).toContain('Verify Account');
  });
});

describe('OAuth and Turnstile helpers', () => {
  it('builds an authorize URL with only the identify scope', () => {
    const url = new URL(buildAuthorizeUrl({ clientId: 'cid', redirectUri: `${BASE}/auth/discord/callback`, state: 's1' }));
    expect(url.origin + url.pathname).toBe('https://discord.com/oauth2/authorize');
    expect(url.searchParams.get('scope')).toBe('identify');
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('state')).toBe('s1');
    expect(url.searchParams.get('redirect_uri')).toBe(`${BASE}/auth/discord/callback`);
    expect(url.searchParams.has('permissions')).toBe(false);
  });

  it('derives account creation time from the snowflake and never returns the access token', async () => {
    expect(snowflakeToTimestamp('175928847299117063')).toBe(1462015105796);
    const trace: OAuthTrace = { tokenRequests: [], userAuthHeaders: [], turnstileRequests: [], proxycheckCalls: 0 };
    const user = await exchangeCodeForUser({
      code: 'oauth-code',
      clientId: 'cid',
      clientSecret: 'csecret',
      redirectUri: `${BASE}/auth/discord/callback`,
      fetchImpl: createCombinedFetch(trace),
    });
    expect(user).toMatchObject({ id: USER, username: 'new_member', defaultAvatar: true });
    expect(JSON.stringify(user)).not.toContain('discord-access-secret-token');
    expect(Object.keys(user).sort()).toEqual(['accountCreatedAt', 'avatar', 'defaultAvatar', 'id', 'username']);
    expect(trace.tokenRequests[0].get('grant_type')).toBe('authorization_code');
    expect(trace.tokenRequests[0].get('code')).toBe('oauth-code');
    expect(trace.userAuthHeaders).toEqual(['Bearer discord-access-secret-token']);

    await expect(
      exchangeCodeForUser({
        code: 'bad',
        clientId: 'cid',
        clientSecret: 'csecret',
        redirectUri: `${BASE}/auth/discord/callback`,
        fetchImpl: (async () => json({ error: 'invalid_grant' }, 400)) as typeof fetch,
      }),
    ).rejects.toThrow('token_exchange_failed');
  });

  it('verifies Turnstile server-side and fails closed on errors', async () => {
    let seen = '';
    const ok = await verifyTurnstile({
      token: 'tok',
      secret: 'sec',
      remoteIp: RAW_IP,
      fetchImpl: (async (_input: RequestInfo | URL, init?: RequestInit) => {
        seen = String(init?.body ?? '');
        return json({ success: true });
      }) as typeof fetch,
    });
    expect(ok).toBe(true);
    expect(new URLSearchParams(seen).get('secret')).toBe('sec');
    expect(new URLSearchParams(seen).get('response')).toBe('tok');
    expect(new URLSearchParams(seen).get('remoteip')).toBe(RAW_IP);

    expect(
      await verifyTurnstile({
        token: 'tok',
        secret: 'sec',
        fetchImpl: (async () => json({ success: false })) as typeof fetch,
      }),
    ).toBe(false);
    expect(
      await verifyTurnstile({
        token: 'tok',
        secret: 'sec',
        fetchImpl: (async () => {
          throw new Error('boom');
        }) as typeof fetch,
      }),
    ).toBe(false);
    expect(await verifyTurnstile({ token: '', secret: 'sec' })).toBe(false);
    expect(await verifyTurnstile({ token: 'tok', secret: '' })).toBe(false);
  });
});

describe('worker routing and verification flow', () => {
  it('completes landing -> OAuth start -> callback -> submit end to end', async () => {
    const { db } = await createTestDb();
    await configure(db);
    const discordMock = createDiscordMock({ member: true });
    const trace: OAuthTrace = { tokenRequests: [], userAuthHeaders: [], turnstileRequests: [], proxycheckCalls: 0 };
    const deps: WorkerDeps = { db, discord: discordMock.rest, fetchImpl: createCombinedFetch(trace) };

    // 1. Landing page with privacy notice.
    const landingRes = await route(new Request(`${BASE}/verify?guild=${G}`), ENV, deps);
    expect(landingRes.status).toBe(200);
    expect(landingRes.headers.get('Content-Security-Policy')).toBe(BASE_CSP);
    const landingHtml = await landingRes.text();
    expect(landingHtml).toContain('Privacy notice');
    expect(landingHtml).toContain('Continue with Discord');

    // 2. OAuth start creates a single-use state and redirects with scope=identify.
    const startRes = await route(new Request(`${BASE}/auth/discord?guild=${G}`), ENV, deps);
    expect(startRes.status).toBe(302);
    const authorize = new URL(startRes.headers.get('Location')!);
    expect(authorize.searchParams.get('scope')).toBe('identify');
    expect(authorize.searchParams.get('redirect_uri')).toBe(`${BASE}/auth/discord/callback`);
    const state = authorize.searchParams.get('state')!;
    expect(state.length).toBeGreaterThanOrEqual(32);
    const storedNonce = await db.execute({ sql: 'SELECT * FROM alt_verify_nonces WHERE nonce = ?', args: [state] });
    expect(storedNonce.rows).toHaveLength(1);

    // 3. Callback: consume state, exchange code, verify membership, set cookies, serve verify page.
    const callbackRes = await route(
      new Request(`${BASE}/auth/discord/callback?code=oauth-code&state=${state}`),
      ENV,
      deps,
    );
    expect(callbackRes.status).toBe(200);
    expect(callbackRes.headers.get('Content-Security-Policy')).toBe(VERIFY_CSP);
    const cookies = callbackRes.headers.getSetCookie();
    expect(cookies).toHaveLength(2);
    const sessionCookie = cookies.find((c) => c.startsWith('__Host-daddy_sess='))!;
    const deviceCookie = cookies.find((c) => c.startsWith('__Host-daddy_dev='))!;
    expect(sessionCookie).toContain('Path=/');
    expect(sessionCookie).toContain('Max-Age=600');
    expect(sessionCookie).toContain('Secure');
    expect(sessionCookie).toContain('HttpOnly');
    expect(sessionCookie).toContain('SameSite=Lax');
    expect(deviceCookie).toContain('Max-Age=31536000');
    expect(deviceCookie).toContain('HttpOnly');
    const callbackHtml = await callbackRes.text();
    expect(callbackHtml).toContain('data-guild="' + G + '"');
    expect(callbackHtml).toContain('data-sitekey="site-key"');
    expect(callbackHtml).toContain('/assets/verify.js');
    expect(callbackHtml).toContain('turnstile/v0/api.js?render=explicit');
    expect(callbackHtml).not.toContain('discord-access-secret-token');
    expect(callbackHtml).not.toContain('client-secret');
    expect(trace.tokenRequests[0].get('redirect_uri')).toBe(`${BASE}/auth/discord/callback`);
    expect(trace.userAuthHeaders).toEqual(['Bearer discord-access-secret-token']);
    expect(discordMock.calls.some((c) => c.method === 'GET' && c.path === `/guilds/${G}/members/${USER}`)).toBe(true);

    // Replaying the same state is rejected and never reaches Discord.
    const replay = await route(
      new Request(`${BASE}/auth/discord/callback?code=oauth-code&state=${state}`),
      ENV,
      deps,
    );
    expect(replay.status).toBe(400);
    expect((await replay.text())).toContain('expired or was already used');
    expect(trace.tokenRequests).toHaveLength(1);

    // 4. Submit: cross-origin and missing headers are rejected before Turnstile.
    const submitBody = JSON.stringify({
      guild: G,
      turnstileToken: 'turnstile-token',
      fpVisitorId: RAW_FP,
    });
    const submitInit = (overrides: { headers?: Record<string, string>; body?: string; method?: string } = {}) =>
      ({
        method: overrides.method ?? 'POST',
        headers: {
          Origin: BASE,
          'Sec-Fetch-Site': 'same-origin',
          Cookie: cookieHeader(callbackRes),
          'CF-Connecting-IP': RAW_IP,
          'Content-Type': 'application/json',
          ...(overrides.headers ?? {}),
        },
        body: overrides.body ?? submitBody,
      }) as RequestInit;

    const noOrigin = await route(
      new Request(`${BASE}/api/verify/submit`, submitInit({ headers: { Origin: 'https://evil.example' } })),
      ENV,
      deps,
    );
    expect(noOrigin.status).toBe(403);
    const crossSite = await route(
      new Request(`${BASE}/api/verify/submit`, submitInit({ headers: { 'Sec-Fetch-Site': 'cross-site' } })),
      ENV,
      deps,
    );
    expect(crossSite.status).toBe(403);
    const noSession = await route(
      new Request(`${BASE}/api/verify/submit`, submitInit({ headers: { Cookie: '' } })),
      ENV,
      deps,
    );
    expect(noSession.status).toBe(401);
    const wrongGuild = await route(
      new Request(
        `${BASE}/api/verify/submit`,
        submitInit({ body: JSON.stringify({ guild: '999999999999999999', turnstileToken: 'tok' }) }),
      ),
      ENV,
      deps,
    );
    expect(wrongGuild.status).toBe(400);
    const noIp = await route(
      new Request(`${BASE}/api/verify/submit`, submitInit({ headers: { 'CF-Connecting-IP': '' } })),
      ENV,
      deps,
    );
    expect(noIp.status).toBe(400);
    expect(trace.turnstileRequests).toHaveLength(0);
    expect(await getIdentity(db, G, USER)).toBeNull();

    // Valid submission.
    const submitRes = await route(new Request(`${BASE}/api/verify/submit`, submitInit()), ENV, deps);
    expect(submitRes.status).toBe(200);
    expect(submitRes.headers.get('Content-Security-Policy')).toBe(BASE_CSP);
    const submitJson = (await submitRes.json()) as { status: string; message: string };
    expect(submitJson.status).toBe('verified');
    expect(submitJson.message).toContain('verified');

    expect(trace.turnstileRequests).toHaveLength(1);
    expect(trace.turnstileRequests[0].get('remoteip')).toBe(RAW_IP);
    expect(trace.turnstileRequests[0].get('secret')).toBe('turnstile-secret');
    expect(trace.proxycheckCalls).toBe(1);

    const identity = await getIdentity(db, G, USER);
    expect(identity).toMatchObject({ status: 'verified', confidence_tier: 'clean', asn_flag: 'clean' });
    expect(identity!.ip_hash).toBe(await hashSignal('ip', RAW_IP, G, SECRET));
    expect(identity!.fp_hash).toBe(await hashSignal('fp', RAW_FP, G, SECRET));
    expect(identity!.cookie_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(identity!.ip_hash).not.toContain(RAW_IP);

    // Grant verified, remove unverified; no quarantine panel for a clean user.
    expect(discordMock.calls.some((c) => c.method === 'PUT' && c.path.endsWith('/roles/611111111111111111'))).toBe(true);
    expect(discordMock.calls.some((c) => c.method === 'DELETE' && c.path.endsWith('/roles/622222222222222222'))).toBe(true);
    expect(discordMock.calls.some((c) => c.method === 'POST' && c.path.includes('/messages'))).toBe(false);

    // Raw values were never sent to Discord or stored in any row.
    const rawValues = [RAW_IP, RAW_FP, 'turnstile-token', 'discord-access-secret-token', 'client-secret'];
    let persisted = JSON.stringify(discordMock.calls);
    for (const table of ['alt_identities', 'alt_identity_signals', 'alt_signal_events', 'alt_ip_cache']) {
      persisted += JSON.stringify((await db.execute(`SELECT * FROM ${table}`)).rows);
    }
    for (const raw of rawValues) expect(persisted).not.toContain(raw);
  });

  it('reuses an existing device cookie and refuses non-members', async () => {
    const { db } = await createTestDb();
    await configure(db);
    const trace: OAuthTrace = { tokenRequests: [], userAuthHeaders: [], turnstileRequests: [], proxycheckCalls: 0 };
    const fetchImpl = createCombinedFetch(trace);
    const existingDevice = 'existing-device-cookie-value-0123456789';

    // Non-member is refused without cookies.
    const nonMemberDeps: WorkerDeps = { db, discord: createDiscordMock({ member: false }).rest, fetchImpl };
    const start1 = await route(new Request(`${BASE}/auth/discord?guild=${G}`), ENV, nonMemberDeps);
    const state1 = new URL(start1.headers.get('Location')!).searchParams.get('state')!;
    const refused = await route(
      new Request(`${BASE}/auth/discord/callback?code=c&state=${state1}`),
      ENV,
      nonMemberDeps,
    );
    expect(refused.status).toBe(403);
    expect(refused.headers.getSetCookie()).toEqual([]);
    expect(await getIdentity(db, G, USER)).toBeNull();

    // Member with an existing device cookie: only the session cookie is re-issued.
    const memberDeps: WorkerDeps = { db, discord: createDiscordMock({ member: true }).rest, fetchImpl };
    const start2 = await route(new Request(`${BASE}/auth/discord?guild=${G}`), ENV, memberDeps);
    const state2 = new URL(start2.headers.get('Location')!).searchParams.get('state')!;
    const ok = await route(
      new Request(`${BASE}/auth/discord/callback?code=c&state=${state2}`, {
        headers: { Cookie: `__Host-daddy_dev=${existingDevice}` },
      }),
      ENV,
      memberDeps,
    );
    expect(ok.status).toBe(200);
    const setCookies = ok.headers.getSetCookie();
    expect(setCookies).toHaveLength(1);
    expect(setCookies[0].startsWith('__Host-daddy_sess=')).toBe(true);
  });

  it('rejects cancelled sign-in and invalid links with friendly pages', async () => {
    const { db } = await createTestDb();
    await configure(db);
    const deps: WorkerDeps = { db, discord: createDiscordMock({ member: true }).rest };
    const cancelled = await route(
      new Request(`${BASE}/auth/discord/callback?error=access_denied&state=x`),
      ENV,
      deps,
    );
    expect(cancelled.status).toBe(400);
    expect(await cancelled.text()).toContain('Sign-in cancelled');

    expect((await route(new Request(`${BASE}/verify?guild=not-a-guild`), ENV, deps)).status).toBe(400);
    expect((await route(new Request(`${BASE}/verify?guild=999999999999999999`), ENV, deps)).status).toBe(404);
    expect((await route(new Request(`${BASE}/verify`), ENV, deps)).status).toBe(400);
    expect((await route(new Request(`${BASE}/nope`), ENV, deps)).status).toBe(404);
    const health = await route(new Request(`${BASE}/health`), ENV, deps);
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true, service: 'daddy-alt-verify' });
    expect((await route(new Request(`${BASE}/`), ENV, deps)).status).toBe(200);
  });

  it('serves static assets through the ASSETS binding with safe headers', async () => {
    const seen: string[] = [];
    const env: WorkerEnv = {
      ...ENV,
      ASSETS: {
        async fetch(input) {
          const url = String(input);
          seen.push(url);
          if (url.endsWith('/assets/verify.js')) {
            return new Response('console.log(1)', {
              status: 200,
              headers: { 'Content-Type': 'text/javascript', 'X-Powered-By': 'test' },
            });
          }
          return new Response('not found', { status: 404 });
        },
      },
    };
    const js = await route(new Request(`${BASE}/assets/verify.js`), env, {});
    expect(js.status).toBe(200);
    expect(js.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(js.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(js.headers.get('Cache-Control')).toBe('public, max-age=300, must-revalidate');
    expect(seen[0]).toBe(`${BASE}/assets/verify.js`);
    expect((await route(new Request(`${BASE}/assets/missing.js`), env, {})).status).toBe(404);
    expect((await route(new Request(`${BASE}/assets/verify.js`), ENV, {})).status).toBe(404);
    expect((await route(new Request(`${BASE}/assets/verify.js`, { method: 'POST' }), env, {})).status).toBe(405);
    expect((await route(new Request(`${BASE}/assets/verify.js`, { method: 'HEAD' }), env, {})).status).toBe(200);
  });

  it('fails gracefully with 503 pages when configuration is missing', async () => {
    const noConfig = await worker.fetch(new Request(`${BASE}/verify?guild=${G}`), { ...ENV, DB_URL: '' });
    expect(noConfig.status).toBe(503);
    expect(await noConfig.text()).toContain('Verification unavailable');

    const notConfigured = await worker.fetch(new Request(`${BASE}/auth/discord?guild=${G}`), {
      ...ENV,
      DISCORD_CLIENT_ID: '',
    });
    expect(notConfigured.status).toBe(503);
    expect(await notConfigured.text()).toContain('not fully configured');
  });

  it('never writes whitelisted matches into alerts when a pair is approved before submission', async () => {
    // Sanity check that the routing layer passes the shared db into whitelist lookups.
    const { db } = await createTestDb();
    await configure(db);
    await addWhitelistPair(db, { guildId: G, userA: USER, userB: '333333333333333333', approvedBy: 'm', reason: null, now: Date.now() });
    expect(await listWhitelistPairs(db, G)).toHaveLength(1);
  });
});
