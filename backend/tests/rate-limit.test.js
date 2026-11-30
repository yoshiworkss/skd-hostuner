import assert from 'node:assert/strict'
import { createApp } from '../src/app.js'
import { closeDb } from '../src/config/db.js'
import { runSeed } from '../src/db/seed.js'

async function runRateLimitTests() {
  process.env.DISABLE_RATE_LIMIT = 'false'
  delete process.env.RATE_LIMIT_LOGIN_MAX
  runSeed({ reset: true })

  const app = createApp()
  const server = app.listen(0)
  const { port } = server.address()
  const BASE = `http://127.0.0.1:${port}/api`

  try {
    console.log('====================================================================')
    console.log('  HOSTUNER-25 RATE LIMITING VERIFICATION (SKD TOPIK 2)')
    console.log('====================================================================')

    // Skenario 1 (Sukses): Login dengan kredensial BENAR berulang kali tidak mengurangi kuota brute-force
    for (let i = 1; i <= 6; i++) {
      const okRes = await fetch(`${BASE}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'budi@sman1solo.sch.id', password: 'Hostuner25!' }),
      })
      assert.equal(okRes.status, 200, `Login sah #${i} harusnya 200, dapat ${okRes.status}`)
    }
    console.log('[PASS] Skenario 1: 6x login sah tetap 200 OK (skipSuccessfulRequests aktif)')

    // Skenario 2 (Gagal dalam batas wajar): Percobaan 1 s/d 5 salah password -> tetap diteruskan (401)
    for (let i = 1; i <= 5; i++) {
      const res = await fetch(`${BASE}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'budi@sman1solo.sch.id', password: 'salahpassword' }),
      })
      const limitHeader = res.headers.get('ratelimit-limit')
      const remaining = res.headers.get('ratelimit-remaining')
      assert.equal(res.status, 401, `Percobaan gagal #${i} harusnya 401, dapat ${res.status}`)
      assert.equal(limitHeader, '5', `Header RateLimit-Limit harus 5, dapat ${limitHeader}`)
      console.log(`[PASS] Percobaan gagal #${i} -> HTTP ${res.status} (RateLimit-Limit: ${limitHeader}, RateLimit-Remaining: ${remaining})`)
    }

    // Skenario 3 (Blokir brute-force): Percobaan gagal ke-6 -> HARUS diblokir (429 Too Many Requests)
    const blocked = await fetch(`${BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'budi@sman1solo.sch.id', password: 'salahpassword' }),
    })
    const blockedJson = await blocked.json()
    assert.equal(blocked.status, 429, `Percobaan #6 harusnya 429, dapat ${blocked.status}`)
    assert.equal(blockedJson.success, false)
    assert.ok(blocked.headers.get('retry-after'), 'Header Retry-After wajib ada')
    console.log(`[PASS] Skenario 3: Percobaan #6 diblokir -> HTTP ${blocked.status} | Retry-After: ${blocked.headers.get('retry-after')}s | Message: "${blockedJson.message}"`)

    // Skenario 4 (Isolasi endpoint): Terblokir di /auth/login tidak ikut memblokir /auth/register
    for (let i = 1; i <= 5; i++) {
      const regRes = await fetch(`${BASE}/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
      assert.equal(regRes.status, 422, `Register invalid #${i} harusnya 422, dapat ${regRes.status}`)
    }
    const regBlocked = await fetch(`${BASE}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    })
    assert.equal(regBlocked.status, 429, `Register ke-6 harusnya 429, dapat ${regBlocked.status}`)
    console.log(`[PASS] Skenario 4: Isolasi /register terpisah (5x -> 422, ke-6 -> 429)`)

    console.log('=== SEMUA SKENARIO RATE LIMITING BERHASIL ===')
  } finally {
    server.close()
    closeDb()
  }
}

runRateLimitTests().catch((err) => {
  console.error('[FAIL]', err)
  process.exit(1)
})
