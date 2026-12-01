import { appendFileSync, mkdirSync } from 'node:fs'
import path from 'node:path'
import { BACKEND_ROOT } from '../config/env.js'
import { appendActivityLog } from '../utils/response.js'

const defaultLogPath = path.join(BACKEND_ROOT, 'logs', 'security.log')

export function logSecurityEvent(event, logPath = defaultLogPath) {
  const { badge, method, statusCode, message } = event

  try {
    appendActivityLog('user', badge, `${method} ${event.path} (${statusCode}): ${message}`)
  } catch {
    console.error('[SECURITY-LOG] Gagal menyimpan catatan ke activity_logs.')
  }

  try {
    mkdirSync(path.dirname(logPath), { recursive: true })
    appendFileSync(logPath, `${JSON.stringify(event)}\n`, { encoding: 'utf8', mode: 0o600 })
  } catch {
    console.error('[SECURITY-LOG] Gagal menyimpan catatan ke security.log.')
  }
}
