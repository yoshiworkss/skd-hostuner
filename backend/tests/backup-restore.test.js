import { test } from 'node:test';
import assert from 'node:assert';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const backendDir = path.resolve(__dirname, '..');
const dbPath = path.resolve(backendDir, 'data/hostuner.sqlite');
const uploadsPath = path.resolve(backendDir, 'uploads');
const backupsDir = path.resolve(backendDir, 'data/backups');

test('Skenario Sukses: Backup, Rusak Data, lalu Restore 100%', () => {
  // 1. Siapkan file dummy di uploads & tabel dummy di DB
  fs.mkdirSync(uploadsPath, { recursive: true });
  fs.writeFileSync(path.join(uploadsPath, 'bukti-transfer.jpg'), 'dummy-image-content');

  const db = new DatabaseSync(dbPath);
  db.exec("CREATE TABLE IF NOT EXISTS _test_backup_data (id INTEGER PRIMARY KEY, payload TEXT)");
  db.exec("INSERT INTO _test_backup_data (payload) VALUES ('data-asli-sebelum-backup')");
  db.close();

  // 2. Jalankan backup
  execSync('npm run db:backup', { cwd: backendDir, stdio: 'inherit' });

  // 3. Cari snapshot terbaru yang baru saja dibuat
  const dirs = fs.readdirSync(backupsDir).filter(f => f.startsWith('snapshot-')).sort().reverse();
  const latestSnapshot = dirs[0];
  assert.ok(latestSnapshot, 'Folder snapshot harus terbuat');

  // 4. RUSAK data SQLite dan hapus uploads
  const dbRusak = new DatabaseSync(dbPath);
  dbRusak.exec("DROP TABLE IF EXISTS _test_backup_data");
  dbRusak.close();
  fs.rmSync(uploadsPath, { recursive: true, force: true });

  // 5. Jalankan restore
  execSync(`npm run db:restore -- ${latestSnapshot}`, { cwd: backendDir, stdio: 'inherit' });

  // 6. Verifikasi uploads pulih
  const filePulih = fs.existsSync(path.join(uploadsPath, 'bukti-transfer.jpg'));
  assert.strictEqual(filePulih, true, 'File uploads harus kembali ada');

  // 7. Verifikasi DB pulih
  const restoredDb = new DatabaseSync(dbPath);
  const integrity = restoredDb.prepare("PRAGMA integrity_check").get();
  const row = restoredDb.prepare("SELECT payload FROM _test_backup_data LIMIT 1").get();
  restoredDb.exec("DROP TABLE IF EXISTS _test_backup_data"); // Bersihkan
  restoredDb.close();

  assert.strictEqual(integrity.integrity_check, 'ok', 'Database harus utuh');
  assert.strictEqual(row.payload, 'data-asli-sebelum-backup', 'Data SQLite harus pulih 100%');
});

test('Skenario Gagal: Restore ditolak jika snapshot tidak ada', () => {
  assert.throws(() => {
    execSync('npm run db:restore -- snapshot-fiktif-tidak-ada', { cwd: backendDir, stdio: 'pipe' });
  }, /tidak ditemukan|Error/i, 'Harus menolak snapshot fiktif dengan aman');
});

test('Skenario Gagal: Restore ditolak jika file backup KORUP', () => {
  // Buat snapshot palsu dengan file DB korup (isi random bytes, bukan SQLite asli)
  const fakeSnapshot = path.join(backupsDir, 'snapshot-korup-test');
  fs.mkdirSync(fakeSnapshot, { recursive: true });
  fs.writeFileSync(path.join(fakeSnapshot, 'hostuner.sqlite'), 'ini-bukan-file-sqlite-asli');
  fs.writeFileSync(path.join(fakeSnapshot, 'manifest.json'), '{}');

  // Simpan jumlah baris tabel users sebelum mencoba restore (untuk verifikasi DB aktif tidak rusak)
  const dbBefore = new DatabaseSync(dbPath);
  const countBefore = dbBefore.prepare("SELECT COUNT(*) as c FROM users").get().c;
  dbBefore.close();

  assert.throws(() => {
    execSync('npm run db:restore -- snapshot-korup-test', { cwd: backendDir, stdio: 'pipe' });
  }, /KORUP|integrity/i, 'Harus menolak file backup korup');

  // Verifikasi database aktif TIDAK TERSentuh (fail-safe)
  const dbAfter = new DatabaseSync(dbPath);
  const countAfter = dbAfter.prepare("SELECT COUNT(*) as c FROM users").get().c;
  dbAfter.close();
  assert.strictEqual(countBefore, countAfter, 'Database aktif tidak boleh berubah saat restore korup ditolak');

  // Cleanup
  fs.rmSync(fakeSnapshot, { recursive: true, force: true });
});