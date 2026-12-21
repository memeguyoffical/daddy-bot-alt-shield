export interface DiscordOAuthUser {
  id: string;
  username: string;
  avatar: string | null;
  defaultAvatar: boolean;
  accountCreatedAt: number;
}

export function snowflakeToTimestamp(userId: string): number {
  return Number((BigInt(userId) >> 22n) + 1420070400000n);
}

export function buildAuthorizeUrl(input: {
  clientId: string;
  redirectUri: string;
  state: string;
}): string {
  const url = new URL('https://discord.com/oauth2/authorize');
  url.searchParams.set('client_id', input.clientId);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('redirect_uri', input.redirectUri);
  url.searchParams.set('scope', 'identify');
  url.searchParams.set('state', input.state);
  return url.toString();
}

export class OAuthError extends Error {}

/**
 * Exchanges the code and fetches the Discord profile. The access token lives
 * only in this function's local variables and is never returned or stored.
 */
export async function exchangeCodeForUser(input: {
  code: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  fetchImpl?: typeof fetch;
}): Promise<DiscordOAuthUser> {
  const fetchImpl = input.fetchImpl ?? fetch;
  const form = new URLSearchParams();
  form.set('client_id', input.clientId);
  form.set('client_secret', input.clientSecret);
  form.set('grant_type', 'authorization_code');
  form.set('code', input.code);
  form.set('redirect_uri', input.redirectUri);
  form.set('scope', 'identify');

  const tokenResponse = await fetchImpl('https://discord.com/api/v10/oauth2/token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': 'DiscordBot (https://github.com/memeguyoffical/daddy-bot-alt-shield, 1.0)',
    },
    body: form.toString(),
  });
  if (!tokenResponse.ok) throw new OAuthError('token_exchange_failed');
  const tokenData = (await tokenResponse.json()) as { access_token?: unknown };
  const accessToken = typeof tokenData.access_token === 'string' ? tokenData.access_token : null;
  if (!accessToken) throw new OAuthError('missing_access_token');

  const userResponse = await fetchImpl('https://discord.com/api/v10/users/@me', {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'User-Agent': 'DiscordBot (https://github.com/memeguyoffical/daddy-bot-alt-shield, 1.0)',
    },
  });
  if (!userResponse.ok) throw new OAuthError('user_fetch_failed');
  const user = (await userResponse.json()) as Record<string, unknown>;
  const id = typeof user.id === 'string' ? user.id : '';
  const username = typeof user.username === 'string' ? user.username : '';
  if (!/^\d{17,20}$/.test(id) || !username) throw new OAuthError('invalid_user');
  return {
    id,
    username,
    avatar: typeof user.avatar === 'string' ? user.avatar : null,
    defaultAvatar: typeof user.avatar !== 'string' || user.avatar.length === 0,
    accountCreatedAt: snowflakeToTimestamp(id),
  };
}
