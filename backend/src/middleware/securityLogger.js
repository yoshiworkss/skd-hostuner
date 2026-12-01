import { logSecurityEvent } from '../services/loggerService.js'

const messagesByBadge = {
  LOGIN_FAILED: 'Login gagal.',
  UNAUTHORIZED: 'Autentikasi diperlukan atau sesi tidak valid.',
  FORBIDDEN: 'Akses ditolak.',
  RATE_LIMIT: 'Permintaan diblokir oleh pembatas laju.',
  SYSTEM_ERROR: 'Server mengembalikan kesalahan internal.',
}

function getBadge(statusCode, isLogin) {
  if (statusCode === 401) return isLogin ? 'LOGIN_FAILED' : 'UNAUTHORIZED'
  if (statusCode === 403) return 'FORBIDDEN'
  if (statusCode === 429) return 'RATE_LIMIT'
  if (statusCode >= 500) return 'SYSTEM_ERROR'
  return null
}

export function createSecurityLogger(logPath) {
  return (req, res, next) => {
    // Capture the path before Express mounts a router, omitting query parameters.
    const requestPath = req.path
    const isLogin = req.method === 'POST' && /^\/api\/auth\/login\/?$/i.test(requestPath)

    res.once('finish', () => {
      const { statusCode } = res
      const badge = getBadge(statusCode, isLogin)
      if (!badge) return

      const email = req.user?.email ?? (isLogin ? req.body?.email : null)
      const userEmail = typeof email === 'string' ? email.trim().toLowerCase() : null

      logSecurityEvent({
        timestamp: new Date().toISOString(),
        ip: req.ip || req.socket.remoteAddress || null,
        method: req.method,
        path: requestPath,
        statusCode,
        userEmail: userEmail && userEmail.length <= 254 ? userEmail : null,
        message: res.locals.securityLogMessage ?? messagesByBadge[badge],
        badge,
      }, logPath)
    })

    return next()
  }
}
