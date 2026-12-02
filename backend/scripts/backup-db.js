import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const dbPath = path.resolve(__dirname, '../data/hostuner.sqlite');
const uploadsPath = path.resolve(__dirname, '../uploads');
const backupBaseDir = path.resolve(__dirname, '../data/backups');

function runBackup() {
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const snapshotDir = path.join(backupBaseDir, `snapshot-${timestamp}`);

  fs.mkdirSync(snapshotDir, { recursive: true });
  const backupDbPath = path.join(snapshotDir, 'hostuner.sqlite');

  // 1. Buka DB, cek integrity, lalu VACUUM INTO
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`PRAGMA integrity_check`);
    const safePath = backupDbPath.replace(/'/g, "''");
    db.exec(`VACUUM INTO '${safePath}'`);
  } finally {
    db.close();
  }

  // 2. Verifikasi integrity file backup
  const backupDb = new DatabaseSync(backupDbPath);
  const integrity = backupDb.prepare("PRAGMA integrity_check").get();
  backupDb.close();

  if (integrity.integrity_check !== 'ok') {
    fs.rmSync(snapshotDir, { recursive: true, force: true });
    throw new Error('❌ Backup integrity check failed! Snapshot dibatalkan.');
  }

  // 3. Salin folder uploads (jika ada)
  let uploadsCount = 0;
  if (fs.existsSync(uploadsPath)) {
    const destUploads = path.join(snapshotDir, 'uploads');
    fs.cpSync(uploadsPath, destUploads, { recursive: true });
    uploadsCount = fs.readdirSync(destUploads).length;
  }

  // 4. Buat manifest.json
  const dbStats = fs.statSync(backupDbPath);
  const manifest = {
    timestamp: new Date().toISOString(),
    dbSizeBytes: dbStats.size,
    uploadsFileCount: uploadsCount,
    integrity: 'ok'
  };
  fs.writeFileSync(path.join(snapshotDir, 'manifest.json'), JSON.stringify(manifest, null, 2));

  console.log(`✅ Backup berhasil dibuat di: ${snapshotDir}`);
}

runBackup();