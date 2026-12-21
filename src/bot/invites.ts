import type { Client, Guild, Invite } from 'discord.js';

/**
 * Lightweight invite-use tracker. It compares invite `uses` counts with the
 * last snapshot to attribute the most likely invite code to a new member.
 * It never stores anything in the database; pending identities capture the code.
 */
export class InviteTracker {
  private readonly cache = new Map<string, Map<string, number>>();

  constructor(private readonly client: Client) {}

  private snapshot(guild: Guild): Promise<Map<string, number>> {
    return guild.invites
      .fetch()
      .then((invites) => {
        const counts = new Map<string, number>();
        for (const invite of invites.values()) {
          if (invite.code) counts.set(invite.code, invite.uses ?? 0);
        }
        this.cache.set(guild.id, counts);
        return counts;
      })
      .catch(() => {
        const existing = this.cache.get(guild.id) ?? new Map<string, number>();
        this.cache.set(guild.id, existing);
        return existing;
      });
  }

  async primeAll(): Promise<void> {
    for (const guild of this.client.guilds.cache.values()) await this.snapshot(guild);
  }

  async onInviteCreate(invite: Invite): Promise<void> {
    const guildId = invite.guild?.id;
    const code = invite.code;
    if (!guildId || !code) return;
    const current = this.cache.get(guildId) ?? new Map<string, number>();
    current.set(code, invite.uses ?? 0);
    this.cache.set(guildId, current);
  }

  onInviteDelete(invite: Invite): void {
    const guildId = invite.guild?.id;
    const code = invite.code;
    if (!guildId || !code) return;
    this.cache.get(guildId)?.delete(code);
  }

  async resolve(guildId: string): Promise<string | null> {
    const guild = this.client.guilds.cache.get(guildId);
    if (!guild) return null;
    const previous = this.cache.get(guildId) ?? new Map<string, number>();
    let invites;
    try {
      invites = await guild.invites.fetch();
    } catch {
      return null;
    }
    const fresh = new Map<string, number>();
    for (const invite of invites.values()) {
      if (invite.code) fresh.set(invite.code, invite.uses ?? 0);
    }
    this.cache.set(guildId, fresh);
    let best: { code: string; delta: number } | null = null;
    for (const [code, uses] of fresh) {
      const delta = uses - (previous.get(code) ?? uses);
      if (delta > 0 && (!best || delta > best.delta)) best = { code, delta };
    }
    return best?.code ?? null;
  }
}
