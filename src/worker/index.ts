import { createClient } from '@libsql/client/web';
import {
  cleanupExpired,
  consumeNonce,
  createNonce,
  getGuildConfig,
} from '../core/db/index.js';
import { randomToken, signToken, verifyToken } from '../core/crypto.js';
import { DiscordApiError, DiscordRest } from '../core/discord-api.js';
import type { DbClient } from '../core/types.js';
import type { WorkerEnv } from './env.js';
import {
  escapeHtml,
  htmlResponse,
  isSnowflake,
  jsonResponse,
  parseCookies,
  redirectResponse,
  safeJsonBody,
  serializeCookie,
  VERIFY_CSP,
} from './http.js';
import { buildAuthorizeUrl, exchangeCodeForUser, snowflakeToTimestamp } from './oauth.js';
import { landingPage, messagePage, verifyPage } from './pages.js';
import { submitVerification } from './verify-service.js';

interface SessionPayload {
  g: string;
  u: string;
  un: string;
  c: number;
  d: boolean;
  exp: number;
}

/** Injectable dependencies so the routing layer can be exercised in tests. */
export interface WorkerDeps {
  db?: DbClient;
  discord?: DiscordRest;
  fetchImpl?: typeof fetch;
}

const SESSION_COOKIE = '__Host-daddy_sess';
const DEVICE_COOKIE = '__Host-daddy_dev';
const SESSION_PURPOSE = 'verify-session';
const SESSION_TTL_MS = 600_000;
const DEVICE_TTL_SECONDS = 31_536_000;
const NONCE_TTL_MS = 600_000;

class ConfigError extends Error {}

function getDb(env: WorkerEnv, deps: WorkerDeps): DbClient {
  if (deps.db) return deps.db;
  if (!env.DB_URL) throw new ConfigError('db');
  return createClient({
    url: env.DB_URL,
    authToken: env.DB_AUTH_TOKEN || undefined,
  }) as unknown as DbClient;
}

function getSecret(env: WorkerEnv): string {
  const secret = env.ALT_HMAC_SECRET ?? '';
  if (secret.length < 32) throw new ConfigError('secret');
  return secret;
}

function getBaseUrl(env: WorkerEnv): string {
  if (!env.VERIFY_BASE_URL) throw new ConfigError('base');
  let url: URL;
  try {
    url = new URL(env.VERIFY_BASE_URL);
  } catch {
    throw new ConfigError('base');
  }
  if (url.protocol !== 'https:' && url.hostname !== 'localhost' && url.hostname !== '127.0.0.1') {
    throw new ConfigError('base');
  }
  return url.toString().replace(/\/+$/, '');
}

function getDiscord(env: WorkerEnv, deps: WorkerDeps): DiscordRest {
  if (deps.discord) return deps.discord;
  if (!env.DISCORD_BOT_TOKEN) throw new ConfigError('discord');
  return new DiscordRest(env.DISCORD_BOT_TOKEN);
}

function errorPage(heading: string, message: string, status = 400): Response {
  return htmlResponse(messagePage(heading, message), status);
}

async function handleVerifyLanding(
  _request: Request,
  env: WorkerEnv,
  url: URL,
  deps: WorkerDeps,
): Promise<Response> {
  const guildId = url.searchParams.get('guild');
  if (!isSnowflake(guildId)) return errorPage('Invalid verification link', 'This verification link is not valid.');
  let config;
  try {
    const db = getDb(env, deps);
    config = await getGuildConfig(db, guildId);
  } catch {
    return errorPage('Verification unavailable', 'The verification service is temporarily unavailable. Try again shortly.', 503);
  }
  if (!config) {
    return errorPage(
      'Verification unavailable',
      'This server has not configured verification yet. Ask a server administrator to run /alt setup.',
      404,
    );
  }
  return htmlResponse(landingPage(guildId));
}

async function handleOAuthStart(env: WorkerEnv, url: URL, deps: WorkerDeps): Promise<Response> {
  const guildId = url.searchParams.get('guild');
  if (!isSnowflake(guildId)) return errorPage('Invalid verification link', 'This verification link is not valid.');
  if (!env.DISCORD_CLIENT_ID || !env.DISCORD_CLIENT_SECRET) throw new ConfigError('oauth');
  const db = getDb(env, deps);
  const config = await getGuildConfig(db, guildId);
  if (!config) {
    return errorPage('Verification unavailable', 'This server has not configured verification yet.', 404);
  }
  const state = randomToken(32);
  await createNonce(db, state, guildId, Date.now() + NONCE_TTL_MS);
  const authorizeUrl = buildAuthorizeUrl({
    clientId: env.DISCORD_CLIENT_ID,
    redirectUri: `${getBaseUrl(env)}/auth/discord/callback`,
    state,
  });
  return redirectResponse(authorizeUrl);
}

async function handleOAuthCallback(
  request: Request,
  env: WorkerEnv,
  url: URL,
  deps: WorkerDeps,
): Promise<Response> {
  if (url.searchParams.get('error')) {
    return errorPage(
      'Sign-in cancelled',
      'Discord sign-in was cancelled. Return to Discord and click the Verify button when you are ready.',
      400,
    );
  }
  const state = url.searchParams.get('state');
  const code = url.searchParams.get('code');
  if (!state || !code) return errorPage('Sign-in failed', 'The sign-in response was incomplete. Please start again from Discord.');

  const secret = getSecret(env);
  const baseUrl = getBaseUrl(env);
  const db = getDb(env, deps);
  const now = Date.now();
  const nonce = await consumeNonce(db, state, now);
  if (!nonce) {
    return errorPage(
      'Sign-in link expired',
      'This sign-in link expired or was already used. Return to Discord and click Verify again.',
      400,
    );
  }
  if (!env.DISCORD_CLIENT_ID || !env.DISCORD_CLIENT_SECRET) throw new ConfigError('oauth');

  let user;
  try {
    user = await exchangeCodeForUser({
      code,
      clientId: env.DISCORD_CLIENT_ID,
      clientSecret: env.DISCORD_CLIENT_SECRET,
      redirectUri: `${baseUrl}/auth/discord/callback`,
      fetchImpl: deps.fetchImpl,
    });
  } catch {
    return errorPage(
      'Sign-in failed',
      'Discord sign-in could not be completed. Return to Discord and click Verify to try again.',
      502,
    );
  }

  const discord = getDiscord(env, deps);
  let member;
  try {
    member = await discord.getGuildMember(nonce.guildId, user.id);
  } catch (error) {
    if (error instanceof DiscordApiError) {
      console.warn(
        `[verify] Discord membership check failed: status=${error.status} code=${error.discordCode ?? 'none'} detail=${error.message.slice(0, 180)}`,
      );
    } else {
      console.warn('[verify] Discord membership check failed: unexpected error');
    }
    return errorPage('Verification unavailable', 'We could not confirm your server membership right now. Try again shortly.', 502);
  }
  if (!member) {
    return errorPage(
      'Join the server first',
      'You are not currently a member of this server. Join the server, then click the Verify button again.',
      403,
    );
  }
  if (!env.TURNSTILE_SITE_KEY) throw new ConfigError('turnstile');

  const session: SessionPayload = {
    g: nonce.guildId,
    u: user.id,
    un: user.username,
    c: user.accountCreatedAt,
    d: user.defaultAvatar,
    exp: now + SESSION_TTL_MS,
  };
  const sessionToken = await signToken(secret, SESSION_PURPOSE, session, now);

  const cookies = parseCookies(request.headers.get('Cookie'));
  const existingDevice = cookies[DEVICE_COOKIE];
  const deviceValid =
    typeof existingDevice === 'string' && existingDevice.length >= 20 && existingDevice.length <= 512;
  const setCookies = [
    serializeCookie(SESSION_COOKIE, sessionToken, SESSION_TTL_MS / 1000, { httpOnly: true, sameSite: 'Lax' }),
  ];
  if (!deviceValid) {
    setCookies.push(
      serializeCookie(DEVICE_COOKIE, randomToken(32), DEVICE_TTL_SECONDS, {
        httpOnly: true,
        sameSite: 'Lax',
      }),
    );
  }

  return htmlResponse(
    verifyPage({ guildId: nonce.guildId, username: user.username, siteKey: env.TURNSTILE_SITE_KEY }),
    200,
    { csp: VERIFY_CSP, extraHeaders: { 'Set-Cookie': setCookies } },
  );
}

function sameOrigin(request: Request, env: WorkerEnv): boolean {
  const fetchSite = request.headers.get('Sec-Fetch-Site');
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
  const origin = request.headers.get('Origin');
  if (!origin) return true;
  try {
    return new URL(origin).origin === new URL(getBaseUrl(env)).origin;
  } catch {
    return false;
  }
}

async function readSession(
  request: Request,
  secret: string,
  now: number,
): Promise<SessionPayload | null> {
  const cookies = parseCookies(request.headers.get('Cookie'));
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const payload = await verifyToken<SessionPayload>(secret, SESSION_PURPOSE, token, now);
  if (!payload) return null;
  if (
    !isSnowflake(payload.g) ||
    !isSnowflake(payload.u) ||
    typeof payload.un !== 'string' ||
    typeof payload.exp !== 'number'
  ) {
    return null;
  }
  return payload;
}

async function handleSubmit(request: Request, env: WorkerEnv, deps: WorkerDeps): Promise<Response> {
  if (request.method !== 'POST') {
    return jsonResponse({ status: 'error', message: 'Method not allowed.' }, 405, { extraHeaders: { Allow: 'POST' } });
  }
  const secret = getSecret(env);
  getBaseUrl(env);
  if (!sameOrigin(request, env)) {
    return jsonResponse({ status: 'error', message: 'Invalid request origin.' }, 403);
  }
  const now = Date.now();
  const session = await readSession(request, secret, now);
  if (!session) {
    return jsonResponse(
      { status: 'error', message: 'Your verification session expired. Return to Discord and click Verify again.' },
      401,
    );
  }

  const body = (await safeJsonBody(request)) as Record<string, unknown> | null;
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return jsonResponse({ status: 'error', message: 'Invalid verification request.' }, 400);
  }
  if (typeof body.guild !== 'string' || body.guild !== session.g) {
    return jsonResponse({ status: 'error', message: 'This verification session belongs to a different server.' }, 400);
  }
  if (typeof body.turnstileToken !== 'string' || body.turnstileToken.length === 0 || body.turnstileToken.length > 4096) {
    return jsonResponse({ status: 'turnstile_failed', message: 'Complete the verification check and try again.' }, 400);
  }
  const fpVisitorId =
    typeof body.fpVisitorId === 'string' && body.fpVisitorId.length <= 512 && body.fpVisitorId.length > 0
      ? body.fpVisitorId
      : null;
  const phoneToken =
    typeof body.phoneVerificationToken === 'string' && body.phoneVerificationToken.length <= 512
      ? body.phoneVerificationToken
      : null;

  const rawIp = request.headers.get('CF-Connecting-IP');
  if (!rawIp) {
    return jsonResponse(
      { status: 'error', message: 'The verification service could not read your network header. Try again shortly.' },
      400,
    );
  }

  const cookies = parseCookies(request.headers.get('Cookie'));
  const rawCookie =
    typeof cookies[DEVICE_COOKIE] === 'string' && cookies[DEVICE_COOKIE].length > 0
      ? cookies[DEVICE_COOKIE]
      : null;

  const db = getDb(env, deps);
  const discord = getDiscord(env, deps);
  try {
    const result = await submitVerification({
      db,
      discord,
      secret,
      now,
      guildId: session.g,
      userId: session.u,
      username: session.un,
      accountCreatedAt: session.c || snowflakeToTimestamp(session.u),
      defaultAvatar: session.d === true,
      rawIp,
      rawCookie,
      fpVisitorId,
      turnstileToken: body.turnstileToken,
      phoneVerificationToken: phoneToken,
      turnstileSecret: env.TURNSTILE_SECRET_KEY ?? '',
      proxycheckApiKey: env.PROXYCHECK_API_KEY,
      enablePhoneOtp: env.ENABLE_PHONE_OTP === 'true',
      fetchImpl: deps.fetchImpl,
    });
    return jsonResponse({ status: result.status, message: result.message }, result.httpStatus);
  } catch {
    return jsonResponse(
      { status: 'error', message: 'Verification is temporarily unavailable. Please try again in a minute.' },
      500,
    );
  }
}

async function handleAsset(request: Request, env: WorkerEnv, url: URL): Promise<Response> {
  if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method Not Allowed', { status: 405 });
  if (!env.ASSETS) return new Response('Not Found', { status: 404 });
  const assetUrl = new URL(url.pathname, url.origin).toString();
  const asset = await env.ASSETS.fetch(assetUrl, { method: request.method });
  const headers = new Headers(asset.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Cache-Control', 'public, max-age=300, must-revalidate');
  return new Response(request.method === 'HEAD' ? null : asset.body, { status: asset.status, headers });
}

export async function route(request: Request, env: WorkerEnv, deps: WorkerDeps = {}): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === 'GET' && url.pathname === '/verify') return handleVerifyLanding(request, env, url, deps);
  if (request.method === 'GET' && url.pathname === '/auth/discord') return handleOAuthStart(env, url, deps);
  if (request.method === 'GET' && url.pathname === '/auth/discord/callback') {
    return handleOAuthCallback(request, env, url, deps);
  }
  if (url.pathname === '/api/verify/submit') return handleSubmit(request, env, deps);
  if (url.pathname === '/health') return jsonResponse({ ok: true, service: 'daddy-alt-verify' });
  if (url.pathname.startsWith('/assets/')) return handleAsset(request, env, url);
  if (url.pathname === '/') {
    return htmlResponse(messagePage('Verification portal', 'Open the Verify link from your Discord server to begin.'), 200);
  }
  return htmlResponse(messagePage('Page not found', 'The page you requested does not exist.'), 404);
}

function failureResponse(error: unknown): Response {
  if (error instanceof ConfigError) {
    return htmlResponse(
      messagePage(
        'Verification is not available',
        'The verification service is not fully configured yet. A server administrator needs to finish the deployment steps.',
      ),
      503,
    );
  }
  return htmlResponse(
    messagePage('Something went wrong', 'The verification service is temporarily unavailable. Please try again shortly.'),
    500,
  );
}

function scheduled(
  _event: { scheduledTime: number },
  env: WorkerEnv,
  ctx: { waitUntil(p: Promise<unknown>): void },
): void {
  const task = (async () => {
    // Keep a free-tier bot web service from spinning down between Discord events.
    if (env.BOT_HEALTH_URL) {
      try {
        await fetch(env.BOT_HEALTH_URL, { method: 'GET', signal: AbortSignal.timeout(10_000) });
      } catch {
        // A sleeping or restarting bot is retried on the next tick.
      }
    }
    if (!env.DB_URL) return;
    try {
      const db = getDb(env, {});
      await cleanupExpired(db, Date.now());
    } catch {
      // Never log raw request or database details from cron.
    }
  })();
  ctx.waitUntil(task);
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    try {
      return await route(request, env);
    } catch (error) {
      return failureResponse(error);
    }
  },
  scheduled,
};

export { escapeHtml };
