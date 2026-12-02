import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const dbPath = path.resolve(__dirname, '../data/hostuner.sqlite');
const uploadsPath = path.resolve(__dirname, '../uploads');
const backupBaseDir = path.resolve(__dirname, '../data/backups');

const args = process.argv.slice(2);
let snapshotName = args[0];

// Jika tidak ada argumen ATAU memakai flag --latest, ambil snapshot terbaru
if (!snapshotName || snapshotName === '--latest') {
  if (!fs.existsSync(backupBaseDir)) {
    throw new Error('❌ Folder backups belum tersedia.');
  }
  const dirs = fs.readdirSync(backupBaseDir).filter(f => f.startsWith('snapshot-')).sort().reverse();
  if (dirs.length === 0) {
    throw new Error('❌ Tidak ada snapshot ditemukan di folder backups.');
  }
  snapshotName = dirs[0];
  console.log(`🔄 Mode --latest: Menggunakan snapshot "${snapshotName}"`);
}

const snapshotDir = path.join(backupBaseDir, snapshotName);
if (!fs.existsSync(snapshotDir)) {
  throw new Error(`❌ Folder snapshot tidak ditemukan: ${snapshotDir}`);
}

const backupDbPath = path.join(snapshotDir, 'hostuner.sqlite');
if (!fs.existsSync(backupDbPath)) {
  throw new Error(`❌ File database backup tidak ada di dalam snapshot.`);
}

// 1. Validasi integrity backup SEBELUM menimpa database aktif
let backupDb;
try {
  backupDb = new DatabaseSync(backupDbPath);
  const integrity = backupDb.prepare("PRAGMA integrity_check").get();
  backupDb.close();
  backupDb = null;

  if (integrity.integrity_check !== 'ok') {
    throw new Error(`❌ File backup KORUP! Integrity check gagal (nilai: ${integrity.integrity_check}). Proses dibatalkan demi keamanan.`);
  }
} catch (err) {
  // Pastikan DB ditutup jika masih terbuka
  if (backupDb) {
    try { backupDb.close(); } catch (_) {}
  }
  // Tangkap error jika file bukan database SQLite
  if (err.code === 'ERR_SQLITE_ERROR' || err.message.includes('not a database') || err.message.includes('database disk image is malformed')) {
      console.error(`❌ File backup KORUP / BUKAN database SQLite yang valid! Error: ${err.message}. Proses dibatalkan demi keamanan.`);
      process.exit(1);
  }
  throw err;
}

// 2. Hapus file WAL/SHM sisa koneksi sebelumnya
const walPath = dbPath + '-wal';
const shmPath = dbPath + '-shm';
if (fs.existsSync(walPath)) fs.unlinkSync(walPath);
if (fs.existsSync(shmPath)) fs.unlinkSync(shmPath);

// 3. Timpa database aktif dengan backup
fs.copyFileSync(backupDbPath, dbPath);

// 4. Restore folder uploads
const snapshotUploads = path.join(snapshotDir, 'uploads');
if (fs.existsSync(snapshotUploads)) {
  if (fs.existsSync(uploadsPath)) {
    fs.rmSync(uploadsPath, { recursive: true, force: true });
  }
  fs.cpSync(snapshotUploads, uploadsPath, { recursive: true });
}

console.log(`✅ Restore BERHASIL dari snapshot: ${snapshotName}`);