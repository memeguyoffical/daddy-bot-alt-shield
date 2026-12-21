import { createServer, type Server } from 'node:http';
import { createClient } from '@libsql/client';
import { Client, GatewayIntentBits, Partials } from 'discord.js';
import { DiscordRest } from '../core/discord-api.js';
import type { DbClient } from '../core/types.js';
import { bootstrapAllGuilds } from './auto-setup.js';
import type { BotContext } from './context.js';
import { loadBotEnv } from './env.js';
import { registerBotEvents } from './events.js';
import { replyEphemeral } from './helpers.js';
import { registerInteractionHandler } from './interactions.js';
import { InviteTracker } from './invites.js';
import { startScheduler } from './scheduler.js';

/**
 * Cloud hosts such as Render expect a web process to listen on $PORT and may
 * sleep services that receive no inbound HTTP traffic. When PORT is set, serve
 * a tiny unauthenticated health endpoint so the bot can stay awake on a free
 * web-service plan. Local and container runs without PORT skip this entirely.
 */
function startHealthServer(isOnline: () => boolean): Server | null {
  const raw = process.env.PORT?.trim();
  if (!raw) return null;
  const port = Number(raw);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
  const server = createServer((req, res) => {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'daddy-alt-bot', online: isOnline() }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false }));
  });
  server.on('error', () => {
    console.error('[alt] Bot health server could not start.');
  });
  server.listen(port, '0.0.0.0', () => {
    console.log(`[alt] Health server listening on port ${port}.`);
  });
  return server;
}

async function main(): Promise<void> {
  const env = loadBotEnv(process.env);
  const client = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMembers,
      GatewayIntentBits.GuildModeration,
      GatewayIntentBits.DirectMessages,
    ],
    partials: [Partials.Channel],
  });
  const db = createClient({
    url: env.DB_URL,
    authToken: env.DB_AUTH_TOKEN || undefined,
  }) as unknown as DbClient;
  const rest = new DiscordRest(env.DISCORD_BOT_TOKEN);
  const invites = new InviteTracker(client);
  const ctx: BotContext = { client, db, rest, env, invites };

  registerBotEvents(ctx);
  registerInteractionHandler(ctx);
  const healthServer = startHealthServer(() => client.isReady());

  let stopScheduler: (() => void) | null = null;
  client.once('clientReady', () => {
    void (async () => {
      try {
        await invites.primeAll();
      } catch {
        // Invite attribution falls back to null when invites cannot be cached.
      }
      stopScheduler = startScheduler(ctx);
      // Registers slash commands and creates missing roles, channels and the Verify card.
      await bootstrapAllGuilds(ctx);
      // Only non-sensitive status is printed. Never print tokens, config values or member data.
      console.log(`[alt] Bot online as ${client.user?.tag ?? 'unknown'} (${client.guilds.cache.size} guild(s)).`);
    })().catch(() => {
      console.error('[alt] Bot started, but startup tasks failed to finish.');
    });
  });

  const shutdown = (): void => {
    stopScheduler?.();
    healthServer?.close();
    void client.destroy();
    process.exit(0);
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);

  try {
    await client.login(env.DISCORD_BOT_TOKEN);
  } catch (error) {
    // discord.js error strings do not normally include the token, but keep output minimal anyway.
    console.error('[alt] Discord login failed. Check DISCORD_BOT_TOKEN and the Server Members intent.');
    if (error instanceof Error && /intent|disallowed/i.test(error.message)) {
      console.error('[alt] Enable "Server Members Intent" in the Discord Developer Portal → Bot settings.');
    }
    process.exitCode = 1;
  }
}

void main();

export { replyEphemeral };
