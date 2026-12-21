import { DiscordRest } from '../../src/core/discord-api.js';

export interface DiscordCall {
  method: string;
  path: string;
  body: Record<string, unknown> | null;
  reason: string | null;
}

export function createDiscordMock(options: { failRoleStatus?: number; member?: boolean } = {}): {
  calls: DiscordCall[];
  rest: DiscordRest;
  fetchImpl: typeof fetch;
} {
  const calls: DiscordCall[] = [];
  let messageCounter = 0;

  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? 'GET').toUpperCase();
    const path = url.pathname.replace(/^\/api\/v10/, '');
    const headers = new Headers(init?.headers);
    const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    calls.push({
      method,
      path,
      body,
      reason: headers.get('X-Audit-Log-Reason') ? decodeURIComponent(headers.get('X-Audit-Log-Reason')!) : null,
    });

    if (method === 'GET' && /^\/guilds\/[^/]+\/members\/[^/]+$/.test(path)) {
      if (options.member) {
        const userId = path.split('/').pop();
        return new Response(JSON.stringify({ user: { id: userId }, roles: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ code: 10007, message: 'Unknown Member' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (method === 'POST' && /^\/channels\/[^/]+\/messages$/.test(path)) {
      const channelId = path.split('/')[2];
      messageCounter++;
      return new Response(JSON.stringify({ id: `9000000000000000${messageCounter}`, channel_id: channelId }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (/\/members\/[^/]+\/roles\//.test(path) && options.failRoleStatus) {
      return new Response(JSON.stringify({ code: 50013, message: 'Missing Permissions' }), {
        status: options.failRoleStatus,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(null, { status: 204 });
  }) as typeof fetch;

  return {
    calls,
    rest: new DiscordRest('test-token', 'https://discord.test/api/v10', fetchImpl),
    fetchImpl,
  };
}

export interface ExternalFetchOptions {
  turnstileSuccess?: boolean;
  proxycheck?: 'vpn' | 'clean' | 'error' | 'status_fail';
  onProxycheck?: () => void;
  turnstileCalls?: { count: number };
}

/** Fake for Turnstile siteverify and proxycheck.io. Records only call counts. */
export function createExternalFetch(options: ExternalFetchOptions = {}): typeof fetch {
  const stats = options.turnstileCalls ?? { count: 0 };
  return (async (input: RequestInfo | URL): Promise<Response> => {
    const url = new URL(String(input));
    if (url.hostname === 'challenges.cloudflare.com') {
      stats.count++;
      return new Response(JSON.stringify({ success: options.turnstileSuccess !== false }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url.hostname === 'proxycheck.io') {
      options.onProxycheck?.();
      if (options.proxycheck === 'error') throw new Error('network down');
      if (options.proxycheck === 'status_fail') {
        return new Response(JSON.stringify({ status: 'denied' }), { status: 200 });
      }
      const ip = decodeURIComponent(url.pathname.split('/').pop() ?? '');
      const proxy = options.proxycheck === 'vpn' ? 'yes' : 'no';
      const entry = proxy === 'yes' ? { proxy: 'yes', type: 'VPN' } : { proxy: 'no' };
      return new Response(JSON.stringify({ status: 'ok', [ip]: entry }), { status: 200 });
    }
    throw new Error(`Unexpected external fetch in test: ${url.hostname}`);
  }) as typeof fetch;
}
