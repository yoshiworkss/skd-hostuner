import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import multer from 'multer'
import { BACKEND_ROOT } from '../config/env.js'
import { sendError } from '../utils/response.js'

export const UPLOAD_DIR = path.join(BACKEND_ROOT, 'uploads')
export const MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024 // 2 MB

export const ALLOWED_EXTENSIONS = new Set(['.jpg', '.jpeg', '.png', '.pdf'])
export const ALLOWED_MIME_TYPES = new Set(['image/jpeg', 'image/png', 'application/pdf'])

const EXTENSION_MIME_MAP = {
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.pdf': 'application/pdf',
}

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true })
}

/**
 * Validates binary magic bytes header of an uploaded file on disk:
 * - JPEG: FF D8 FF
 * - PNG:  89 50 4E 47
 * - PDF:  25 50 44 46
 */
export function validateMagicBytes(filePath) {
  if (!filePath || !fs.existsSync(filePath)) {
    return false
  }

  const header = Buffer.alloc(4)
  let fd
  try {
    fd = fs.openSync(filePath, 'r')
    const bytesRead = fs.readSync(fd, header, 0, 4, 0)

    const isJpeg =
      bytesRead >= 3 &&
      header[0] === 0xff &&
      header[1] === 0xd8 &&
      header[2] === 0xff

    const isPng =
      bytesRead >= 4 &&
      header[0] === 0x89 &&
      header[1] === 0x50 &&
      header[2] === 0x4e &&
      header[3] === 0x47

    const isPdf =
      bytesRead >= 4 &&
      header[0] === 0x25 &&
      header[1] === 0x50 &&
      header[2] === 0x44 &&
      header[3] === 0x46

    if (!isJpeg && !isPng && !isPdf) {
      return false
    }

    const ext = path.extname(filePath).toLowerCase()
    if (ext === '.jpg' || ext === '.jpeg') return isJpeg
    if (ext === '.png') return isPng
    if (ext === '.pdf') return isPdf
    return true
  } catch {
    return false
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd)
    }
  }
}

export const ticketUpload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => {
      if (!fs.existsSync(UPLOAD_DIR)) {
        fs.mkdirSync(UPLOAD_DIR, { recursive: true })
      }
      cb(null, UPLOAD_DIR)
    },
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname || '').toLowerCase()
      const randomHex = crypto.randomBytes(6).toString('hex')
      cb(null, `proof-${Date.now()}-${randomHex}${ext}`)
    },
  }),
  limits: { fileSize: MAX_FILE_SIZE_BYTES },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase()
    const mime = String(file.mimetype || '').toLowerCase()

    if (!ALLOWED_EXTENSIONS.has(ext)) {
      return cb(new Error('Format ekstensi lampiran harus berupa JPG, JPEG, PNG, atau PDF (maksimal 2 MB).'))
    }

    if (!ALLOWED_MIME_TYPES.has(mime) || EXTENSION_MIME_MAP[ext] !== mime) {
      return cb(new Error('Tipe MIME lampiran tidak diizinkan. Gunakan image/jpeg, image/png, atau application/pdf.'))
    }

    return cb(null, true)
  },
})

/**
 * Express middleware guarding optional multipart/form-data file upload on ticket submission:
 * 1. Enforces extension whitelist, MIME type whitelist, and 2 MB size limit via multer
 * 2. Validates binary magic bytes header after disk write; deletes file with fs.unlinkSync and returns 422 on mismatch
 */
export function optionalTicketUpload(req, res, next) {
  const contentType = req.headers['content-type'] || ''
  if (!contentType.includes('multipart/form-data')) {
    return next()
  }

  return ticketUpload.single('attachment')(req, res, (err) => {
    if (err) {
      if (req.file?.path && fs.existsSync(req.file.path)) {
        fs.unlinkSync(req.file.path)
      }
      const message =
        err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE'
          ? 'Ukuran berkas lampiran melebihi batas maksimal 2 MB.'
          : err.message
      return sendError(res, 422, message, { attachment: message })
    }

    if (req.file && !validateMagicBytes(req.file.path)) {
      if (fs.existsSync(req.file.path)) {
        fs.unlinkSync(req.file.path)
      }
      req.file = undefined
      const msg =
        'Konten berkas tidak valid (magic bytes tidak cocok dengan format JPG, PNG, atau PDF). Berkas ditolak dan dihapus.'
      return sendError(res, 422, msg, { attachment: msg })
    }

    return next()
  })
}

