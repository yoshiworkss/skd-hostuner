import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createApp } from '../src/app.js'
import { closeDb } from '../src/config/db.js'
import { runSeed } from '../src/db/seed.js'
import { MAX_FILE_SIZE_BYTES, UPLOAD_DIR, validateMagicBytes } from '../src/middleware/uploadGuard.js'

const VALID_JPEG_BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01])
const VALID_PNG_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d])
const VALID_PDF_BYTES = new TextEncoder().encode('%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n')
const FAKE_PHP_TEXT = '<' + '?php echo "bukan berkas gambar"; ?' + '>'
const FAKE_HTML_TEXT = '<!DOCTYPE html><html><body><h1>Bukan gambar</h1></body></html>'

function listUploadFiles() {
  if (!fs.existsSync(UPLOAD_DIR)) return []
  return fs.readdirSync(UPLOAD_DIR).sort()
}

async function runFileUploadSecurityTests() {
  process.env.DISABLE_RATE_LIMIT = 'true'
  runSeed({ reset: true })

  const app = createApp()
  const server = app.listen(0)
  const { port } = server.address()
  const BASE = `http://127.0.0.1:${port}/api`

  const createdFiles = new Set()
  const baselineFiles = new Set(listUploadFiles())

  async function login(email, password, roleHint) {
    const res = await fetch(`${BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(roleHint ? { email, password, roleHint } : { email, password }),
    })
    assert.equal(res.status, 200, `Login ${email} gagal dengan status ${res.status}`)
    const setCookie = res.headers.get('set-cookie') || ''
    const cookie = setCookie.split(';')[0]
    assert.ok(cookie, `Cookie login untuk ${email} tidak ditemukan`)
    return cookie
  }

  async function uploadTicketAttachment(cookie, { bytes, filename, mimeType, subject = 'Konfirmasi Pembayaran QRIS' }) {
    const formData = new FormData()
    formData.append('department', 'Konfirmasi Pembayaran')
    formData.append('subject', subject)
    formData.append('message', 'Lampiran bukti pembayaran untuk pengujian File Upload Security.')
    formData.append('invoiceNumber', 'INV-2026-0892')
    const blob = new Blob([bytes], { type: mimeType })
    formData.append('attachment', blob, filename)

    const res = await fetch(`${BASE}/tickets`, {
      method: 'POST',
      headers: { Cookie: cookie },
      body: formData,
    })
    const json = await res.json().catch(() => null)
    return { status: res.status, json }
  }

  try {
    console.log('====================================================================')
    console.log('  HOSTUNER-25 FILE UPLOAD SECURITY VERIFICATION')
    console.log('====================================================================')

    const budiCookie = await login('budi@sman1solo.sch.id', 'Hostuner25!')
    const sitiCookie = await login('siti@bisniskami.co.id', 'Hostuner25!')
    const adminCookie = await login('admin@hostuner.com', 'Hostuner25!', 'admin')

    // ------------------------------------------------------------------
    // SKENARIO SUKSES
    // ------------------------------------------------------------------

    // 1. Upload JPEG asli (<= 2 MB) -> 201
    const filesBeforeJpg = new Set(listUploadFiles())
    const jpgRes = await uploadTicketAttachment(budiCookie, {
      bytes: VALID_JPEG_BYTES,
      filename: 'bukti-transfer.jpg',
      mimeType: 'image/jpeg',
      subject: 'Upload Valid JPEG',
    })
    assert.equal(jpgRes.status, 201, `Upload JPEG valid harus 201, dapat ${jpgRes.status}`)
    assert.equal(jpgRes.json.success, true)
    assert.equal(jpgRes.json.data.hasAttachment, true)
    const jpgTicketId = jpgRes.json.data.numericId
    const newJpgFiles = listUploadFiles().filter((f) => !filesBeforeJpg.has(f))
    assert.equal(newJpgFiles.length, 1, 'Harus ada tepat 1 file JPEG baru di uploads/')
    const jpgSavedPath = path.join(UPLOAD_DIR, newJpgFiles[0])
    assert.equal(validateMagicBytes(jpgSavedPath), true, 'validateMagicBytes harus true untuk JPEG asli')
    createdFiles.add(newJpgFiles[0])
    console.log(`[PASS] Skenario Sukses 1: Upload JPEG asli <= 2 MB -> HTTP 201 (${newJpgFiles[0]})`)

    // 2. Upload PNG asli (<= 2 MB) -> 201
    const filesBeforePng = new Set(listUploadFiles())
    const pngRes = await uploadTicketAttachment(budiCookie, {
      bytes: VALID_PNG_BYTES,
      filename: 'bukti-qris.png',
      mimeType: 'image/png',
      subject: 'Upload Valid PNG',
    })
    assert.equal(pngRes.status, 201, `Upload PNG valid harus 201, dapat ${pngRes.status}`)
    assert.equal(pngRes.json.data.hasAttachment, true)
    const newPngFiles = listUploadFiles().filter((f) => !filesBeforePng.has(f))
    assert.equal(newPngFiles.length, 1, 'Harus ada tepat 1 file PNG baru di uploads/')
    const pngSavedPath = path.join(UPLOAD_DIR, newPngFiles[0])
    assert.equal(validateMagicBytes(pngSavedPath), true, 'validateMagicBytes harus true untuk PNG asli')
    createdFiles.add(newPngFiles[0])
    console.log(`[PASS] Skenario Sukses 2: Upload PNG asli <= 2 MB -> HTTP 201 (${newPngFiles[0]})`)

    // 3. Upload PDF asli (<= 2 MB) -> 201
    const filesBeforePdf = new Set(listUploadFiles())
    const pdfRes = await uploadTicketAttachment(budiCookie, {
      bytes: VALID_PDF_BYTES,
      filename: 'invoice-proof.pdf',
      mimeType: 'application/pdf',
      subject: 'Upload Valid PDF',
    })
    assert.equal(pdfRes.status, 201, `Upload PDF valid harus 201, dapat ${pdfRes.status}`)
    assert.equal(pdfRes.json.data.hasAttachment, true)
    const newPdfFiles = listUploadFiles().filter((f) => !filesBeforePdf.has(f))
    assert.equal(newPdfFiles.length, 1, 'Harus ada tepat 1 file PDF baru di uploads/')
    const pdfSavedPath = path.join(UPLOAD_DIR, newPdfFiles[0])
    assert.equal(validateMagicBytes(pdfSavedPath), true, 'validateMagicBytes harus true untuk PDF asli')
    createdFiles.add(newPdfFiles[0])
    console.log(`[PASS] Skenario Sukses 3: Upload PDF asli <= 2 MB -> HTTP 201 (${newPdfFiles[0]})`)

    // 4. Akses lampiran oleh Pemilik (Budi) -> 200
    const ownerRes = await fetch(`${BASE}/tickets/${jpgTicketId}/attachment`, {
      headers: { Cookie: budiCookie },
    })
    assert.equal(ownerRes.status, 200, `Akses pemilik harus 200, dapat ${ownerRes.status}`)
    assert.equal(ownerRes.headers.get('content-type'), 'image/jpeg')
    const ownerBuf = Buffer.from(await ownerRes.arrayBuffer())
    assert.equal(ownerBuf[0], 0xff)
    assert.equal(ownerBuf[1], 0xd8)
    assert.equal(ownerBuf[2], 0xff)
    console.log('[PASS] Skenario Sukses 4: Akses lampiran oleh pemilik tiket (Budi) -> HTTP 200 (image/jpeg)')

    // 5. Akses lampiran oleh Admin -> 200
    const adminRes = await fetch(`${BASE}/tickets/${jpgTicketId}/attachment`, {
      headers: { Cookie: adminCookie },
    })
    assert.equal(adminRes.status, 200, `Akses admin harus 200, dapat ${adminRes.status}`)
    assert.equal(adminRes.headers.get('content-type'), 'image/jpeg')
    console.log('[PASS] Skenario Sukses 5: Akses lampiran oleh Admin -> HTTP 200 (image/jpeg)')

    // ------------------------------------------------------------------
    // SKENARIO GAGAL
    // ------------------------------------------------------------------

    // 6. Upload file ekstensi .php -> 422
    const filesBeforePhp = listUploadFiles()
    const phpRes = await uploadTicketAttachment(budiCookie, {
      bytes: new TextEncoder().encode(FAKE_PHP_TEXT),
      filename: 'script.php',
      mimeType: 'application/x-httpd-php',
      subject: 'Tes Upload PHP',
    })
    assert.equal(phpRes.status, 422, `Upload .php harus 422, dapat ${phpRes.status}`)
    assert.equal(phpRes.json.success, false)
    assert.deepEqual(listUploadFiles(), filesBeforePhp, 'File .php tidak boleh tersimpan di uploads/')
    console.log(`[PASS] Skenario Gagal 1: Upload .php ditolak -> HTTP 422 ("${phpRes.json.message}")`)

    // 7. Upload file ekstensi .exe -> 422
    const filesBeforeExe = listUploadFiles()
    const exeRes = await uploadTicketAttachment(budiCookie, {
      bytes: new Uint8Array([0x4d, 0x5a, 0x90, 0x00]),
      filename: 'installer.exe',
      mimeType: 'application/x-msdownload',
      subject: 'Tes Upload EXE',
    })
    assert.equal(exeRes.status, 422, `Upload .exe harus 422, dapat ${exeRes.status}`)
    assert.equal(exeRes.json.success, false)
    assert.deepEqual(listUploadFiles(), filesBeforeExe, 'File .exe tidak boleh tersimpan di uploads/')
    console.log(`[PASS] Skenario Gagal 2: Upload .exe ditolak -> HTTP 422 ("${exeRes.json.message}")`)

    // 8. Upload ekstensi .jpg dengan MIME type tidak sah -> 422
    const filesBeforeBadMime = listUploadFiles()
    const badMimeRes = await uploadTicketAttachment(budiCookie, {
      bytes: VALID_JPEG_BYTES,
      filename: 'spoof-mime.jpg',
      mimeType: 'text/plain',
      subject: 'Tes MIME Tidak Sah',
    })
    assert.equal(badMimeRes.status, 422, `Upload MIME text/plain harus 422, dapat ${badMimeRes.status}`)
    assert.equal(badMimeRes.json.success, false)
    assert.deepEqual(listUploadFiles(), filesBeforeBadMime, 'File dengan MIME tidak sah tidak boleh tersimpan di uploads/')
    console.log('[PASS] Skenario Gagal 3: Upload .jpg dengan MIME text/plain ditolak -> HTTP 422')

    // 9. File palsu fake.jpg berisi teks PHP (spoof ekstensi & MIME) -> 422 & terhapus dari uploads/
    const filesBeforeFakePhp = listUploadFiles()
    const fakePhpJpgRes = await uploadTicketAttachment(budiCookie, {
      bytes: new TextEncoder().encode(FAKE_PHP_TEXT),
      filename: 'fake.jpg',
      mimeType: 'image/jpeg',
      subject: 'Tes Spoof PHP as JPG',
    })
    assert.equal(fakePhpJpgRes.status, 422, `Upload fake.jpg (isi PHP) harus 422, dapat ${fakePhpJpgRes.status}`)
    assert.equal(fakePhpJpgRes.json.success, false)
    assert.deepEqual(
      listUploadFiles(),
      filesBeforeFakePhp,
      'File palsu fake.jpg berisi PHP wajib dihapus dari uploads/ via fs.unlinkSync'
    )
    console.log('[PASS] Skenario Gagal 4: fake.jpg berisi teks PHP -> HTTP 422 & terhapus dari uploads/')

    // 10. File palsu fake.jpg berisi teks HTML (spoof ekstensi & MIME) -> 422 & terhapus dari uploads/
    const filesBeforeFakeHtml = listUploadFiles()
    const fakeHtmlJpgRes = await uploadTicketAttachment(budiCookie, {
      bytes: new TextEncoder().encode(FAKE_HTML_TEXT),
      filename: 'fake.jpg',
      mimeType: 'image/jpeg',
      subject: 'Tes Spoof HTML as JPG',
    })
    assert.equal(fakeHtmlJpgRes.status, 422, `Upload fake.jpg (isi HTML) harus 422, dapat ${fakeHtmlJpgRes.status}`)
    assert.equal(fakeHtmlJpgRes.json.success, false)
    assert.deepEqual(
      listUploadFiles(),
      filesBeforeFakeHtml,
      'File palsu fake.jpg berisi HTML wajib dihapus dari uploads/ via fs.unlinkSync'
    )
    console.log('[PASS] Skenario Gagal 5: fake.jpg berisi teks HTML -> HTTP 422 & terhapus dari uploads/')

    // 11. Upload file > 2 MB (meski header JPEG asli) -> 422
    const filesBeforeOversize = listUploadFiles()
    const oversizedBytes = new Uint8Array(MAX_FILE_SIZE_BYTES + 1024)
    oversizedBytes.set(VALID_JPEG_BYTES, 0)
    const oversizeRes = await uploadTicketAttachment(budiCookie, {
      bytes: oversizedBytes,
      filename: 'terlalu-besar.jpg',
      mimeType: 'image/jpeg',
      subject: 'Tes File > 2 MB',
    })
    assert.equal(oversizeRes.status, 422, `Upload > 2 MB harus 422, dapat ${oversizeRes.status}`)
    assert.equal(oversizeRes.json.success, false)
    assert.deepEqual(listUploadFiles(), filesBeforeOversize, 'File > 2 MB tidak boleh tertinggal di uploads/')
    console.log(`[PASS] Skenario Gagal 6: Upload file > 2 MB ditolak -> HTTP 422 ("${oversizeRes.json.message}")`)

    // 12. Akses lampiran oleh user lain (Siti) -> 403
    const otherUserRes = await fetch(`${BASE}/tickets/${jpgTicketId}/attachment`, {
      headers: { Cookie: sitiCookie },
    })
    assert.equal(otherUserRes.status, 403, `Akses user lain harus 403, dapat ${otherUserRes.status}`)
    console.log('[PASS] Skenario Gagal 7: Akses lampiran oleh user lain (Siti) ditolak -> HTTP 403')

    // 13. Akses lampiran oleh Guest (tanpa autentikasi) -> 401
    const guestRes = await fetch(`${BASE}/tickets/${jpgTicketId}/attachment`)
    assert.equal(guestRes.status, 401, `Akses guest harus 401, dapat ${guestRes.status}`)
    console.log('[PASS] Skenario Gagal 8: Akses lampiran oleh Guest (tanpa login) ditolak -> HTTP 401')

    console.log('=== SEMUA SKENARIO FILE UPLOAD SECURITY BERHASIL ===')
  } finally {
    for (const filename of listUploadFiles()) {
      if (createdFiles.has(filename) || (!baselineFiles.has(filename) && filename.startsWith('proof-'))) {
        const fullPath = path.join(UPLOAD_DIR, filename)
        if (fs.existsSync(fullPath)) {
          fs.unlinkSync(fullPath)
        }
      }
    }
    server.close()
    runSeed({ reset: true })
    closeDb()
  }
}

runFileUploadSecurityTests().catch((err) => {
  console.error('[FAIL]', err)
  process.exit(1)
})

