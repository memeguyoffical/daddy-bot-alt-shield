export interface BotEnv {
  DISCORD_BOT_TOKEN: string;
  DISCORD_CLIENT_ID: string;
  DB_URL: string;
  DB_AUTH_TOKEN?: string;
  ALT_HMAC_SECRET: string;
  VERIFY_BASE_URL: string;
  DISCORD_GUILD_ID?: string;
}

export function loadBotEnv(source: NodeJS.ProcessEnv = process.env): BotEnv {
  const missing: string[] = [];
  const required = [
    'DISCORD_BOT_TOKEN',
    'DISCORD_CLIENT_ID',
    'DB_URL',
    'ALT_HMAC_SECRET',
    'VERIFY_BASE_URL',
  ] as const;
  for (const key of required) if (!source[key]?.trim()) missing.push(key);
  if (missing.length > 0) {
    throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
  }
  const secret = source.ALT_HMAC_SECRET!.trim();
  if (secret.length < 32) {
    throw new Error('ALT_HMAC_SECRET must be at least 32 characters. Use `openssl rand -hex 32`.');
  }
  let base: URL;
  try {
    base = new URL(source.VERIFY_BASE_URL!.trim());
  } catch {
    throw new Error('VERIFY_BASE_URL must be a valid absolute URL.');
  }
  if (base.protocol !== 'https:' && base.hostname !== 'localhost' && base.hostname !== '127.0.0.1') {
    throw new Error('VERIFY_BASE_URL must use https.');
  }
  return {
    DISCORD_BOT_TOKEN: source.DISCORD_BOT_TOKEN!.trim(),
    DISCORD_CLIENT_ID: source.DISCORD_CLIENT_ID!.trim(),
    DB_URL: source.DB_URL!.trim(),
    DB_AUTH_TOKEN: source.DB_AUTH_TOKEN?.trim() || undefined,
    ALT_HMAC_SECRET: secret,
    VERIFY_BASE_URL: source.VERIFY_BASE_URL!.trim().replace(/\/+$/, ''),
    DISCORD_GUILD_ID: source.DISCORD_GUILD_ID?.trim() || undefined,
  };
}
