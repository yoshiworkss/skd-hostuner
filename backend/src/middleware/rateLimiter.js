import rateLimit from 'express-rate-limit'
import { sendError } from '../utils/response.js'

function createAuthRateLimiter({ windowMs, limit, message, skipSuccessfulRequests = false }) {
    return rateLimit({
        windowMs,
        limit,
        standardHeaders: true, // Mengirim header RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset
        legacyHeaders: false,
        skipSuccessfulRequests,
        skip: () => process.env.DISABLE_RATE_LIMIT === 'true',
        handler: (req, res, _next, options) => {
            const retryAfterHeader = res.getHeader('Retry-After')
            const retrySec = retryAfterHeader ? Number(retryAfterHeader) : Math.ceil(options.windowMs / 1000)

            console.warn(`[RATE-LIMIT] IP ${req.ip} diblokir pada ${req.method} ${req.originalUrl}`)

            return sendError(
                res,
                429,
                `${message} Silakan coba lagi dalam ${retrySec} detik.`
            )
        },
    })
}

// 1. Login: Maks 5 percobaan GAGAL per 5 menit (login yang sukses tidak mengurangi kuota)
export const loginLimiter = createAuthRateLimiter({
    windowMs: 5 * 60 * 1000,
    limit: () => Number(process.env.RATE_LIMIT_LOGIN_MAX || 5),
    skipSuccessfulRequests: true,
    message: 'Terlalu banyak percobaan login gagal.',
})

// 2. Register: Maks 5 pendaftaran per 10 menit per IP (cegah spam akun bot)
export const registerLimiter = createAuthRateLimiter({
    windowMs: 10 * 60 * 1000,
    limit: 5,
    message: 'Terlalu banyak percobaan pendaftaran akun.',
})

// 3. Resend Verification Email: Maks 3 kali per 10 menit per IP (cegah spam SMTP)
export const resendVerificationLimiter = createAuthRateLimiter({
    windowMs: 10 * 60 * 1000,
    limit: 3,
    message: 'Terlalu sering meminta kirim ulang email verifikasi.',
})