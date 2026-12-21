import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createClient, type Client } from '@libsql/client';
import type { DbClient } from '../../src/core/types.js';

export function splitSql(sql: string): string[] {
  return sql
    .split('\n')
    .filter((line) => !line.trim().startsWith('--'))
    .join('\n')
    .split(';')
    .map((statement) => statement.trim())
    .filter(Boolean);
}

export function migrationStatements(): string[] {
  const path = fileURLToPath(new URL('../../migrations/0001_alt_verification.sql', import.meta.url));
  return splitSql(readFileSync(path, 'utf8'));
}

export async function createTestDb(): Promise<{ db: DbClient; client: Client }> {
  const client = createClient({ url: 'file::memory:' });
  for (const statement of migrationStatements()) await client.execute(statement);
  return { db: client as unknown as DbClient, client };
}
