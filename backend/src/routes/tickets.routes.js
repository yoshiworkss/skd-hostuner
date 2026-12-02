import fs from 'node:fs'
import path from 'node:path'
import { Router } from 'express'
import { getDb } from '../config/db.js'
import { requireAuth } from '../middleware/auth.js'
import { optionalTicketUpload, UPLOAD_DIR } from '../middleware/uploadGuard.js'
import { mapTicketRow } from '../utils/dto.js'
import { appendActivityLog, getIsoDateTime, sendError, sendSuccess } from '../utils/response.js'

const router = Router()

/**
 * GET /api/tickets/me
 * Protected by `requireAuth` (aligned with `/tickets` and `/tickets/open` login gate).
 */
router.get('/me', requireAuth, (req, res) => {
  const db = getDb()
  const rows =
    req.user.role === 'admin'
      ? db.prepare(`SELECT * FROM tickets ORDER BY id DESC`).all()
      : db
          .prepare(`SELECT * FROM tickets WHERE user_id = ? OR LOWER(user_email) = LOWER(?) ORDER BY id DESC`)
          .all(Number(req.user.id), req.user.email)

  return sendSuccess(res, 200, 'Daftar tiket dukungan berhasil dimuat.', rows.map(mapTicketRow))
})

/**
 * POST /api/tickets
 * Protected by `requireAuth` (aligned with `/tickets/open` login gate).
 * Supports both `application/json` and `multipart/form-data`.
 */
router.post('/', requireAuth, optionalTicketUpload, (req, res) => {
  const { department, subject, message, invoiceNumber } = req.body || {}
  const cleanSubject = String(subject || '').trim()
  const cleanMessage = String(message || '').trim()
  const cleanDept =
    department === 'Konfirmasi Pembayaran' || department === 'Support'
      ? department
      : 'Konfirmasi Pembayaran'

  const errors = {}
  if (cleanSubject.length < 3) {
    errors.subject = 'Subjek tiket wajib diisi minimal 3 karakter.'
  }
  if (cleanMessage.length < 5) {
    errors.message = 'Isi pesan tiket wajib diisi minimal 5 karakter.'
  }
  if (Object.keys(errors).length > 0) {
    if (req.file?.path && fs.existsSync(req.file.path)) {
      fs.unlinkSync(req.file.path)
    }
    return sendError(res, 422, 'Validasi form tiket gagal.', errors)
  }

  const db = getDb()
  const ticketUid = `t-${Date.now()}`
  const ticketNumber = `#${Math.floor(100000 + Math.random() * 899999)}`
  const createdAt = getIsoDateTime()
  const attachmentPath = req.file ? req.file.filename : null
  const cleanInvoice = invoiceNumber ? String(invoiceNumber).trim().replace(/^#/, '') : null

  const info = db
    .prepare(
      `INSERT INTO tickets (
        ticket_uid, ticket_number, user_id, user_email, department,
        subject, message, invoice_number, attachment_path, status, created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)`
    )
    .run(
      ticketUid,
      ticketNumber,
      Number(req.user.id),
      req.user.email,
      cleanDept,
      cleanSubject,
      cleanMessage,
      cleanInvoice,
      attachmentPath,
      createdAt
    )

  const createdRow = db.prepare(`SELECT * FROM tickets WHERE id = ?`).get(Number(info.lastInsertRowid))
  appendActivityLog(
    'payment',
    'TICKET',
    `Tiket ${ticketNumber} (${cleanDept}) dikirim oleh ${req.user.email}`,
    db
  )

  return sendSuccess(res, 201, `Tiket bantuan ${ticketNumber} berhasil dikirim.`, mapTicketRow(createdRow))
})

/**
 * GET /api/tickets/:id/attachment
 * Authenticated attachment preview/download (RF-17, NF-02.5, NF-02.8):
 * - Rejects unauthenticated guests with HTTP 401
 * - Enforces ownership: only ticket owner or Admin may access (HTTP 403 for other customers)
 * - Streams file securely from non-public `backend/uploads/`
 */
router.get('/:id/attachment', requireAuth, (req, res) => {
  const rawParam = String(req.params.id || '').trim()
  const db = getDb()

  const ticketRow = /^\d+$/.test(rawParam)
    ? db.prepare(`SELECT * FROM tickets WHERE id = ?`).get(Number(rawParam))
    : db.prepare(`SELECT * FROM tickets WHERE ticket_uid = ? OR ticket_number = ?`).get(rawParam, rawParam)

  if (!ticketRow) {
    return sendError(res, 404, 'Tiket tidak ditemukan.')
  }

  const isOwner =
    Number(ticketRow.user_id) === Number(req.user.id) ||
    String(ticketRow.user_email || '').toLowerCase() === String(req.user.email || '').toLowerCase()

  if (req.user.role !== 'admin' && !isOwner) {
    return sendError(
      res,
      403,
      'Akses ditolak. Lampiran bukti pembayaran hanya dapat dilihat oleh pemilik tiket dan Administrator.'
    )
  }

  if (!ticketRow.attachment_path) {
    return sendError(res, 404, 'Tiket ini tidak memiliki lampiran berkas.')
  }

  const safeName = path.basename(ticketRow.attachment_path)
  const fullPath = path.join(UPLOAD_DIR, safeName)
  if (!fs.existsSync(fullPath)) {
    return sendError(res, 404, 'Berkas lampiran tidak ditemukan di server.')
  }

  const ext = path.extname(safeName).toLowerCase()
  const contentTypeMap = {
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.pdf': 'application/pdf',
  }
  res.setHeader('Content-Type', contentTypeMap[ext] || 'application/octet-stream')
  res.setHeader('Content-Disposition', `inline; filename="${safeName}"`)
  return res.sendFile(fullPath, { dotfiles: 'allow' })
})

export default router
