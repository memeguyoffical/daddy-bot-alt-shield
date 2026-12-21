/**
 * Optional future phone OTP hook. SMS is disabled by default and the core bot
 * never requires a phone provider. Implement this interface to add a paid or
 * self-hosted E.164 OTP provider without changing verification or scoring.
 */
export interface PhoneOtpAdapter {
  verify(input: {
    guildId: string;
    userId: string;
    token: string;
    now: number;
  }): Promise<{ e164: string } | null>;
}

export async function verifyPhoneOtp(
  adapter: PhoneOtpAdapter | undefined,
  input: { guildId: string; userId: string; token: string; now: number },
): Promise<{ e164: string } | null> {
  if (!adapter || !input.token) return null;
  try {
    const result = await adapter.verify(input);
    if (!result || !/^\+[1-9]\d{7,14}$/.test(result.e164)) return null;
    return { e164: result.e164 };
  } catch {
    return null;
  }
}
