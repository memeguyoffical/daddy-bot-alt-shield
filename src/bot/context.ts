import type { Client, Invite } from 'discord.js';
import type { DbClient } from '../core/types.js';
import type { DiscordRest } from '../core/discord-api.js';
import type { BotEnv } from './env.js';

export interface InviteTrackerLike {
  resolve(guildId: string): Promise<string | null>;
  onInviteCreate?(invite: Invite): Promise<void>;
  onInviteDelete?(invite: Invite): void;
}

export interface BotContext {
  client: Client;
  db: DbClient;
  rest: DiscordRest;
  env: BotEnv;
  invites: InviteTrackerLike;
}
