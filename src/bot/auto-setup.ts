import type { Guild } from 'discord.js';
import { registerGuildCommands } from './commands-register.js';
import type { BotContext } from './context.js';
import { autoProvisionGuild } from './provisioning.js';

/**
 * Runs on startup for every guild and whenever the bot joins a guild:
 * registers guild slash commands, then creates missing roles, channels,
 * channel locks, and the Verify card. Failures are logged without secrets.
 */
export async function bootstrapGuild(ctx: BotContext, guild: Guild): Promise<void> {
  // Optional allow-list: when set, only this guild is auto-configured and gets commands.
  if (ctx.env.DISCORD_GUILD_ID && guild.id !== ctx.env.DISCORD_GUILD_ID) return;
  let commandsRegistered = false;
  try {
    await registerGuildCommands(ctx.rest, ctx.env.DISCORD_CLIENT_ID, guild.id);
    commandsRegistered = true;
  } catch {
    console.warn(
      `[alt] Could not register slash commands in "${guild.name}". Check DISCORD_CLIENT_ID and bot permissions.`,
    );
  }

  const result = await autoProvisionGuild(ctx, guild);
  if (!result) return;

  if (result.createdRoles.length > 0 || result.createdChannels.length > 0) {
    console.log(
      `[alt] Auto-setup in "${guild.name}": created ${result.createdRoles.length} role(s) and ${result.createdChannels.length} channel(s), applied ${result.lockedOverwrites} channel lock(s).`,
    );
  } else if (result.lockedOverwrites > 0) {
    console.log(
      `[alt] Auto-setup in "${guild.name}": applied ${result.lockedOverwrites} channel lock(s) for Quarantine/Muted.`,
    );
  }
  if (result.repairedChannels.length > 0) {
    console.log(
      `[alt] Auto-setup in "${guild.name}": restored permissions on managed channel(s) ${result.repairedChannels
        .map((name) => `#${name}`)
        .join(', ')}.`,
    );
  }
  for (const warning of result.warnings) {
    console.warn(`[alt] Auto-setup in "${guild.name}": ${warning}`);
  }
  if (commandsRegistered && (result.createdRoles.length > 0 || result.createdChannels.length > 0)) {
    console.log(`[alt] Slash commands are ready in "${guild.name}".`);
  }
}

/** Bootstraps every guild currently cached, one at a time. Never throws. */
export async function bootstrapAllGuilds(ctx: BotContext): Promise<void> {
  for (const guild of ctx.client.guilds.cache.values()) {
    try {
      await bootstrapGuild(ctx, guild);
    } catch {
      // bootstrapGuild already handles expected failures; keep going for other guilds.
    }
  }
}
