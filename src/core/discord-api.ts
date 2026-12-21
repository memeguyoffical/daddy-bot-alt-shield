export interface DiscordComponentPayload {
  content?: string;
  flags?: number;
  components?: unknown[];
  allowed_mentions?: { parse: string[]; users?: string[] };
}

export class DiscordApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly discordCode: number | null,
    message: string,
  ) {
    super(message);
    this.name = 'DiscordApiError';
  }
}

export class DiscordRest {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly fetchImpl: typeof fetch;

  constructor(token: string, baseUrl = 'https://discord.com/api/v10', fetchImpl?: typeof fetch) {
    this.token = token;
    this.baseUrl = baseUrl.replace(/\/$/, '');
    // Cloudflare Workers throws "Illegal invocation" if native fetch is called as an object method.
    this.fetchImpl = fetchImpl ?? fetch.bind(globalThis);
  }

  private async wait(ms: number): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, ms));
  }

  async request<T = unknown>(
    method: string,
    path: string,
    body?: unknown,
    auditLogReason?: string,
  ): Promise<T> {
    const headers: Record<string, string> = {
      Authorization: `Bot ${this.token}`,
      'Content-Type': 'application/json',
      // Discord rejects some default proxy/runtime user agents with an opaque error.
      'User-Agent': 'DiscordBot (https://github.com/memeguyoffical/daddy-bot-alt-shield, 1.0)',
    };
    if (auditLogReason) headers['X-Audit-Log-Reason'] = encodeURIComponent(auditLogReason.slice(0, 400));

    let attempt = 0;
    for (;;) {
      let response: Response;
      try {
        response = await this.fetchImpl(`${this.baseUrl}${path}`, {
          method,
          headers,
          body: body === undefined ? undefined : JSON.stringify(body),
        });
      } catch (error) {
        const reason = error instanceof Error ? `${error.name}: ${error.message}` : 'unknown';
        throw new DiscordApiError(
          0,
          null,
          `Discord request failed before a response was received (${reason.slice(0, 140)}).`,
        );
      }
      if (response.status === 429 && attempt < 4) {
        attempt++;
        let retryAfterMs = 500;
        try {
          const parsed = (await response.json()) as { retry_after?: number };
          if (typeof parsed.retry_after === 'number') retryAfterMs = Math.ceil(parsed.retry_after * 1000) + 50;
        } catch {
          // use default delay
        }
        await this.wait(Math.min(retryAfterMs, 15_000));
        continue;
      }
      if (response.status === 204) return undefined as T;
      const text = await response.text();
      let parsed: Record<string, unknown> | null = null;
      try {
        parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
      } catch {
        parsed = null;
      }
      if (response.ok) return (parsed ?? {}) as T;
      const code = typeof parsed?.code === 'number' ? parsed.code : null;
      const message =
        typeof parsed?.message === 'string'
          ? parsed.message.slice(0, 200)
          : `Discord returned HTTP ${response.status}`;
      throw new DiscordApiError(response.status, code, message);
    }
  }

  async getGuildMember(guildId: string, userId: string): Promise<Record<string, unknown> | null> {
    try {
      return await this.request<Record<string, unknown>>(
        'GET',
        `/guilds/${guildId}/members/${userId}`,
      );
    } catch (error) {
      if (error instanceof DiscordApiError && error.status === 404) return null;
      throw error;
    }
  }

  async addRole(guildId: string, userId: string, roleId: string, reason?: string): Promise<void> {
    await this.request('PUT', `/guilds/${guildId}/members/${userId}/roles/${roleId}`, undefined, reason);
  }

  async removeRole(guildId: string, userId: string, roleId: string, reason?: string): Promise<void> {
    await this.request('DELETE', `/guilds/${guildId}/members/${userId}/roles/${roleId}`, undefined, reason);
  }

  async timeoutMember(
    guildId: string,
    userId: string,
    untilMs: number | null,
    reason?: string,
  ): Promise<void> {
    await this.request(
      'PATCH',
      `/guilds/${guildId}/members/${userId}`,
      { communication_disabled_until: untilMs === null ? null : new Date(untilMs).toISOString() },
      reason,
    );
  }

  async setServerMute(guildId: string, userId: string, mute: boolean, reason?: string): Promise<void> {
    await this.request(
      'PATCH',
      `/guilds/${guildId}/members/${userId}`,
      { mute },
      reason,
    );
  }

  async kickMember(guildId: string, userId: string, reason?: string): Promise<void> {
    await this.request('DELETE', `/guilds/${guildId}/members/${userId}`, undefined, reason);
  }

  async banMember(
    guildId: string,
    userId: string,
    deleteMessageSeconds: 0 | 86400 | 604800,
    reason?: string,
  ): Promise<void> {
    await this.request(
      'PUT',
      `/guilds/${guildId}/bans/${userId}`,
      { delete_message_seconds: deleteMessageSeconds },
      reason,
    );
  }

  async createMessage(
    channelId: string,
    payload: DiscordComponentPayload,
  ): Promise<{ id: string; channel_id: string }> {
    return this.request<{ id: string; channel_id: string }>(
      'POST',
      `/channels/${channelId}/messages`,
      { allowed_mentions: { parse: [] }, ...payload },
    );
  }

  async editMessage(
    channelId: string,
    messageId: string,
    payload: DiscordComponentPayload,
  ): Promise<void> {
    await this.request('PATCH', `/channels/${channelId}/messages/${messageId}`, {
      allowed_mentions: { parse: [] },
      ...payload,
    });
  }

  async deleteMessage(channelId: string, messageId: string): Promise<void> {
    try {
      await this.request('DELETE', `/channels/${channelId}/messages/${messageId}`);
    } catch (error) {
      if (error instanceof DiscordApiError && error.status === 404) return;
      throw error;
    }
  }
}
