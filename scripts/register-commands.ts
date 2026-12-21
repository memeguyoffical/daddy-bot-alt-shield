import { existsSync } from 'node:fs';
import { DiscordApiError, DiscordRest } from '../src/core/discord-api.js';
import { registerGuildCommands, registerGlobalCommands } from '../src/bot/commands-register.js';

function loadDotEnv(): void {
  if (existsSync('.env')) process.loadEnvFile('.env');
}

async function main(): Promise<void> {
  loadDotEnv();
  const token = process.env.DISCORD_BOT_TOKEN?.trim();
  const clientId = process.env.DISCORD_CLIENT_ID?.trim();
  const guildId = process.env.DISCORD_GUILD_ID?.trim();
  if (!token || !clientId) throw new Error('DISCORD_BOT_TOKEN and DISCORD_CLIENT_ID are required.');
  const rest = new DiscordRest(token);
  try {
    if (guildId) await registerGuildCommands(rest, clientId, guildId);
    else await registerGlobalCommands(rest, clientId);
  } catch (error) {
    if (error instanceof DiscordApiError) {
      console.error(
        `Discord rejected command registration (HTTP ${error.status}). Check the bot token, client ID and guild ID.`,
      );
      process.exitCode = 1;
      return;
    }
    throw error;
  }
  console.log(
    guildId
      ? `Registered 2 commands in guild ${guildId} (instant). The running bot also registers commands automatically when it starts or joins a guild.`
      : 'Registered 2 commands globally (may take up to an hour to appear). The running bot registers guild commands automatically when it starts or joins a guild.',
  );
}

main().catch((error) => {
  console.error('Command registration failed:', error instanceof Error ? error.message : 'unknown error');
  process.exitCode = 1;
});
