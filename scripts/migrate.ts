import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createClient } from '@libsql/client';

function loadDotEnv(): void {
  if (existsSync('.env')) process.loadEnvFile('.env');
}

function splitSql(sql: string): string[] {
  return sql
    .split('\n')
    .filter((line) => !line.trim().startsWith('--'))
    .join('\n')
    .split(';')
    .map((statement) => statement.trim())
    .filter(Boolean);
}

async function main(): Promise<void> {
  loadDotEnv();
  const url = process.env.DB_URL?.trim();
  if (!url) throw new Error('DB_URL is required (e.g. libsql://your-db.turso.io).');
  const client = createClient({ url, authToken: process.env.DB_AUTH_TOKEN?.trim() || undefined });
  const dir = 'migrations';
  const files = readdirSync(dir)
    .filter((file) => file.endsWith('.sql'))
    .sort();
  let executed = 0;
  for (const file of files) {
    const statements = splitSql(readFileSync(join(dir, file), 'utf8'));
    for (const statement of statements) {
      await client.execute(statement);
      executed++;
    }
    console.log(`Applied ${file} (${statements.length} statements, idempotent).`);
  }
  console.log(`Migration complete: ${executed} statements checked.`);
}

main().catch((error) => {
  console.error('Migration failed:', error instanceof Error ? error.message : 'unknown error');
  process.exitCode = 1;
});
