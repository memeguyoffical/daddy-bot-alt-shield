import type { DiscordRest } from '../core/discord-api.js';
import { commandJson } from './commands.js';

/** Registers the /alt and Check Alts commands in one guild instantly. */
export async function registerGuildCommands(
  rest: DiscordRest,
  clientId: string,
  guildId: string,
): Promise<void> {
  await rest.request('PUT', `/applications/${clientId}/guilds/${guildId}/commands`, commandJson());
}

/** Registers the commands globally. Discord may take up to an hour to show them. */
export async function registerGlobalCommands(rest: DiscordRest, clientId: string): Promise<void> {
  await rest.request('PUT', `/applications/${clientId}/commands`, commandJson());
}
