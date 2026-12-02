import assert from 'node:assert/strict'
import { createApp } from '../src/app.js'
import { closeDb, getDb } from '../src/config/db.js'
import { runSeed } from '../src/db/seed.js'
import { hashPassword, validatePasswordStrength, verifyPassword } from '../src/utils/passwordHelper.js'

async function runPasswordSecurityTests() {
  console.log('====================================================================')
  console.log('  HOSTUNER-25 PASSWORD SECURITY VERIFICATION (SKD TOPIK 2)')
  console.log('====================================================================')

  // Isolasi pengujian validasi password dari rate-limiter (uji rate-limit ada di tests/rate-limit.test.js)
  process.env.DISABLE_RATE_LIMIT = 'true'

  runSeed({ reset: true })
  const app = createApp()
  const server = app.listen(0)
  const { port } = server.address()
  const BASE = `http://127.0.0.1:${port}/api`

  async function request(path, { method = 'GET', body, cookie } = {}) {
    const headers = {}
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json'
    }
    if (cookie) {
      headers['Cookie'] = cookie
    }

    const res = await fetch(`${BASE}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })

    const setCookieHeader = res.headers.get('set-cookie') || ''
    const cookiePair = setCookieHeader ? setCookieHeader.split(';')[0] : null
    const json = await res.json().catch(() => null)
    return { status: res.status, cookie: cookiePair, json }
  }

  try {
    // 1. Unit Test passwordHelper.js
    for (const weak of ['', '123456', 'abcdefg', 'abcdefgh', '12345678']) {
      const check = validatePasswordStrength(weak)
      assert.equal(check.valid, false, `Password lemah "${weak}" seharusnya ditolak`)
      assert.ok(check.message.length > 0)
    }
    for (const strong of ['Hostuner25!', 'NewPassword2026!', 'Novendra2026']) {
      const check = validatePasswordStrength(strong)
      assert.equal(check.valid, true, `Password kuat "${strong}" seharusnya diterima`)
    }

    const sampleHash = hashPassword('Novendra2026!')
    assert.match(sampleHash, /^\$2[aby]\$\d{2}\$/, 'Hash harus menggunakan format bcrypt ($2a$/$2b$)')
    assert.notEqual(sampleHash, 'Novendra2026!')
    assert.equal(verifyPassword('Novendra2026!', sampleHash), true)
    assert.equal(verifyPassword('SalahPassword1!', sampleHash), false)
    assert.equal(verifyPassword('', sampleHash), false)
    console.log('[PASS] Unit test passwordHelper.js (validatePasswordStrength, hashPassword, verifyPassword)')

    // 2. Skenario Gagal: Register dengan password lemah -> ditolak 422
    for (const weakPw of ['123456', 'abcdefg', 'abcdefgh', '12345678']) {
      const regWeak = await request('/auth/register', {
        method: 'POST',
        body: {
          name: 'Novendra Tester',
          email: `weak.${weakPw || 'empty'}@student.uns.ac.id`,
          password: weakPw,
          phone: '081234567890',
        },
      })
      assert.equal(regWeak.status, 422, `Register dengan password "${weakPw}" harusnya 422, dapat ${regWeak.status}`)
      assert.equal(regWeak.json.success, false)
      assert.ok(regWeak.json.errors?.password, 'Error field password wajib ada')
    }
    console.log('[PASS] Skenario Gagal 1: Register dengan password lemah ("123456", "abcdefg", tanpa angka/huruf) ditolak 422')

    // 3. Skenario Sukses: Register dengan password kuat -> tersimpan hash $2a$/$2b$ di SQLite & login berhasil
    const userEmail = 'novendra.tester@student.uns.ac.id'
    const strongPw = 'Novendra2026!'
    const regOk = await request('/auth/register', {
      method: 'POST',
      body: {
        name: 'Novendra',
        email: userEmail,
        password: strongPw,
        phone: '081234567890',
      },
    })
    assert.equal(regOk.status, 201, `Register password kuat harusnya 201, dapat ${regOk.status}`)
    assert.equal('password' in regOk.json.data, false, 'Response API tidak boleh mengembalikan field password')

    const db = getDb()
    const storedUser = db.prepare(`SELECT * FROM users WHERE LOWER(email) = LOWER(?)`).get(userEmail)
    assert.ok(storedUser, 'User baru harus tersimpan di SQLite')
    assert.notEqual(storedUser.password, strongPw, 'Password di SQLite tidak boleh plaintext')
    assert.match(storedUser.password, /^\$2[aby]\$\d{2}\$/, 'Password di SQLite harus format hash bcrypt $2a$/$2b$')
    assert.ok(storedUser.verification_token)

    // Verifikasi email agar akun aktif untuk login
    const verifyRes = await request('/auth/verify-email', {
      method: 'POST',
      body: { token: storedUser.verification_token },
    })
    assert.equal(verifyRes.status, 200)

    // Login dengan password benar -> 200
    const loginOk = await request('/auth/login', {
      method: 'POST',
      body: { email: userEmail, password: strongPw },
    })
    assert.equal(loginOk.status, 200, `Login password benar harusnya 200, dapat ${loginOk.status}`)
    assert.ok(loginOk.cookie, 'Login berhasil harus mengeluarkan cookie sesi')
    console.log('[PASS] Skenario Sukses 1: Register password kuat tersimpan hash $2a$/$2b$ di SQLite & login berhasil (200)')

    // 4. Skenario Gagal: Login dengan password salah -> ditolak 401
    const loginWrong = await request('/auth/login', {
      method: 'POST',
      body: { email: userEmail, password: 'PasswordSalah99!' },
    })
    assert.equal(loginWrong.status, 401, `Login dengan password salah harusnya 401, dapat ${loginWrong.status}`)
    assert.equal(loginWrong.json.success, false)
    console.log('[PASS] Skenario Gagal 2: Login dengan password salah ditolak 401')

    // 5. Skenario Gagal & Sukses PUT /api/auth/me (ubah password)
    const changeWeak = await request('/auth/me', {
      method: 'PUT',
      cookie: loginOk.cookie,
      body: {
        currentPassword: strongPw,
        newPassword: 'abcdefg',
      },
    })
    assert.equal(changeWeak.status, 422)
    assert.ok(changeWeak.json.errors?.newPassword)

    const updatedPw = 'NovendraBaru2027!'
    const changeOk = await request('/auth/me', {
      method: 'PUT',
      cookie: loginOk.cookie,
      body: {
        currentPassword: strongPw,
        newPassword: updatedPw,
      },
    })
    assert.equal(changeOk.status, 200)

    const updatedUserRow = db.prepare(`SELECT password FROM users WHERE id = ?`).get(storedUser.id)
    assert.match(updatedUserRow.password, /^\$2[aby]\$\d{2}\$/)
    assert.notEqual(updatedUserRow.password, storedUser.password)
    assert.notEqual(updatedUserRow.password, updatedPw)

    const loginOldPw = await request('/auth/login', {
      method: 'POST',
      body: { email: userEmail, password: strongPw },
    })
    assert.equal(loginOldPw.status, 401)

    const loginNewPw = await request('/auth/login', {
      method: 'POST',
      body: { email: userEmail, password: updatedPw },
    })
    assert.equal(loginNewPw.status, 200)
    console.log('[PASS] Skenario Sukses & Gagal PUT /api/auth/me: Tolak password lemah (422), ubah password kuat (200), verifikasi hash & login baru')

    // 6. Skenario Sukses & Gagal Admin CRUD User (/api/admin/users)
    const adminLogin = await request('/auth/login', {
      method: 'POST',
      body: { email: 'admin@hostuner.com', password: 'Hostuner25!' },
    })
    assert.equal(adminLogin.status, 200)

    const adminCreateWeak = await request('/admin/users', {
      method: 'POST',
      cookie: adminLogin.cookie,
      body: {
        name: 'User Lemah',
        email: 'weak.admin@hostuner.test',
        password: '123456',
        phone: '081234567891',
      },
    })
    assert.equal(adminCreateWeak.status, 422)
    assert.ok(adminCreateWeak.json.errors?.password)

    const adminCreateOk = await request('/admin/users', {
      method: 'POST',
      cookie: adminLogin.cookie,
      body: {
        name: 'User Kuat',
        email: 'kuat.admin@hostuner.test',
        password: 'UserKuat2026!',
        phone: '081234567892',
      },
    })
    assert.equal(adminCreateOk.status, 201)
    const createdUserId = adminCreateOk.json.data.id

    const createdRow = db.prepare(`SELECT password FROM users WHERE id = ?`).get(createdUserId)
    assert.match(createdRow.password, /^\$2[aby]\$\d{2}\$/)

    const adminUpdateWeak = await request(`/admin/users/${createdUserId}`, {
      method: 'PUT',
      cookie: adminLogin.cookie,
      body: { password: 'abcdefg' },
    })
    assert.equal(adminUpdateWeak.status, 422)
    assert.ok(adminUpdateWeak.json.errors?.password)

    const adminUpdateOk = await request(`/admin/users/${createdUserId}`, {
      method: 'PUT',
      cookie: adminLogin.cookie,
      body: { password: 'AdminUpdated2027!' },
    })
    assert.equal(adminUpdateOk.status, 200)

    const loginAdminUpdated = await request('/auth/login', {
      method: 'POST',
      body: { email: 'kuat.admin@hostuner.test', password: 'AdminUpdated2027!' },
    })
    assert.equal(loginAdminUpdated.status, 200)
    console.log('[PASS] Skenario Admin /api/admin/users (POST & PUT): Tolak password lemah (422) & hash password kuat ($2a$/$2b$)')

    console.log('=== SEMUA SKENARIO PASSWORD SECURITY BERHASIL ===')
  } finally {
    server.close()
    closeDb()
  }
}

runPasswordSecurityTests().catch((err) => {
  console.error('[FAIL]', err)
  process.exit(1)
})
