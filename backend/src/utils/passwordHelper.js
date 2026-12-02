import bcrypt from 'bcryptjs'

const MIN_PASSWORD_LENGTH = 8
const DEFAULT_SALT_ROUNDS = 10

function resolveSaltRounds() {
  const raw = process.env.BCRYPT_SALT_ROUNDS ?? process.env.SALT_ROUNDS
  const parsed = Number.parseInt(raw, 10)
  if (Number.isInteger(parsed) && parsed >= 4 && parsed <= 15) {
    return parsed
  }
  return DEFAULT_SALT_ROUNDS
}

/**
 * Validates password strength:
 * - Minimum 8 characters
 * - Must contain at least one letter (A-Z / a-z) and one digit (0-9)
 *
 * @param {string} password
 * @returns {{ valid: boolean, message: string }}
 */
export function validatePasswordStrength(password) {
  const value = typeof password === 'string' ? password : String(password ?? '')

  if (value.length < MIN_PASSWORD_LENGTH) {
    return {
      valid: false,
      message: `Password wajib minimal ${MIN_PASSWORD_LENGTH} karakter serta mengandung huruf dan angka.`,
    }
  }

  const hasLetter = /[a-zA-Z]/.test(value)
  const hasDigit = /\d/.test(value)

  if (!hasLetter || !hasDigit) {
    return {
      valid: false,
      message: 'Password wajib mengandung kombinasi huruf dan angka.',
    }
  }

  return {
    valid: true,
    message: '',
  }
}

/**
 * Hashes a plaintext password using bcryptjs with configured SALT_ROUNDS (default 10).
 *
 * @param {string} plainPassword
 * @returns {string}
 */
export function hashPassword(plainPassword) {
  return bcrypt.hashSync(String(plainPassword), resolveSaltRounds())
}

/**
 * Verifies a plaintext password against a stored bcrypt hash.
 *
 * @param {string} plainPassword
 * @param {string} hashedPassword
 * @returns {boolean}
 */
export function verifyPassword(plainPassword, hashedPassword) {
  if (!plainPassword || !hashedPassword) {
    return false
  }
  return bcrypt.compareSync(String(plainPassword), String(hashedPassword))
}
