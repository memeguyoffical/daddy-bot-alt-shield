export interface FetcherBinding {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface WorkerEnv {
  DB_URL?: string;
  DB_AUTH_TOKEN?: string;
  DISCORD_BOT_TOKEN?: string;
  DISCORD_CLIENT_ID?: string;
  DISCORD_CLIENT_SECRET?: string;
  VERIFY_BASE_URL?: string;
  ALT_HMAC_SECRET?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  PROXYCHECK_API_KEY?: string;
  ENABLE_PHONE_OTP?: string;
  /** Optional public /health URL of the bot process. Cron pings it to keep a free web service awake. */
  BOT_HEALTH_URL?: string;
  ASSETS?: FetcherBinding;
}
