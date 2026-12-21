import type { DbClient } from '../types.js';

export function asString(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return typeof value === 'string' ? value : String(value);
}

export function asNumber(value: unknown, fallback = 0): number {
  if (typeof value === 'number') return value;
  if (typeof value === 'bigint') return Number(value);
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  return fallback;
}

export function asNullableNumber(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  return asNumber(value);
}

export function asBool(value: unknown): boolean {
  return asNumber(value) === 1;
}

export function placeholders(count: number): string {
  return Array.from({ length: count }, () => '?').join(', ');
}

export async function executeAll(
  db: DbClient,
  statements: Array<{ sql: string; args?: Array<string | number | null> }>,
): Promise<void> {
  if (statements.length === 0) return;
  if (statements.length === 1) {
    await db.execute(statements[0]);
    return;
  }
  await db.batch(statements, 'write');
}

export async function getRow(
  db: DbClient,
  sql: string,
  args: Array<string | number | null> = [],
): Promise<Record<string, unknown> | null> {
  const result = await db.execute({ sql, args });
  return result.rows[0] ?? null;
}
