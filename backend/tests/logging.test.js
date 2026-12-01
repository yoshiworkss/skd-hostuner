import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

process.env.NODE_ENV = 'test'
process.env.DATABASE_URL = ':memory:'
process.env.TURNSTILE_DEV_BYPASS = 'true'
process.env.DISABLE_RATE_LIMIT = 'false'
process.env.RATE_LIMIT_LOGIN_MAX = '1'

const { createApp } = await import('../src/app.js')
const { closeDb, getDb } = await import('../src/config/db.js')
const { runSeed } = await import('../src/db/seed.js')

test('Pencatatan keamanan Hostuner-25', async (t) => {
  const tempDir = mkdtempSync(path.join(tmpdir(), 'hostuner-logging-'))
  const logPath = path.join(tempDir, 'logs', 'security.log')
  t.after(() => rmSync(tempDir, { recursive: true }))

  t.after(closeDb)
  runSeed()
  const db = getDb()
  const lastSeedLogId = db.prepare('SELECT MAX(id) AS id FROM activity_logs').get().id
  const server = createApp({ securityLogPath: logPath }).listen(0, '127.0.0.1')
  t.after(() => new Promise((resolve, reject) => {
    server.close((err) => err ? reject(err) : resolve())
  }))
  await once(server, 'listening')

  const baseUrl = `http://127.0.0.1:${server.address().port}/api`
  const customerEmail = 'budi@sman1solo.sch.id'
  const wrongPassword = 'contoh-password-salah'
  const querySecret = 'contoh-data-query-rahasia'
  const internalError = 'contoh-detail-internal-rahasia'

  async function request(endpoint, { body, cookie } = {}) {
    const headers = {}
    if (body) headers['Content-Type'] = 'application/json'
    if (cookie) headers.Cookie = cookie
    const res = await fetch(`${baseUrl}${endpoint}`, {
      method: body ? 'POST' : 'GET',
      headers,
      body: body && JSON.stringify(body),
    })
    return {
      status: res.status,
      cookie: res.headers.get('set-cookie')?.split(';')[0],
      json: await res.json(),
    }
  }

  async function login(email, password = 'Hostuner25!') {
    return request('/auth/login', { body: { email, password } })
  }

  const readLog = () => readFileSync(logPath, 'utf8')
  const readEvents = () => readLog().trim().split('\n').map((line) => JSON.parse(line))
  const readRows = () => db.prepare(
    "SELECT log_type, badge, message FROM activity_logs WHERE id > ? AND badge IN ('LOGIN_FAILED', 'UNAUTHORIZED', 'FORBIDDEN', 'RATE_LIMIT', 'SYSTEM_ERROR') ORDER BY id",
  ).all(lastSeedLogId)

  const customer = await login(customerEmail)
  const admin = await login('admin@hostuner.com')
  assert.equal(customer.status, 200)
  assert.equal(admin.status, 200)
  assert.ok(customer.cookie)
  assert.ok(admin.cookie)

  await t.test('Login gagal dan akses terlarang tercatat di SQLite, file, dan API Admin', async () => {
    assert.equal((await login(customerEmail, wrongPassword)).status, 401)
    assert.equal((await request(`/admin/users?probe=${querySecret}`, { cookie: customer.cookie })).status, 403)
    assert.equal((await request('/health')).status, 200)

    const events = readEvents()
    assert.deepEqual(events.map(({ badge, statusCode, method, path, userEmail }) => ({
      badge, statusCode, method, path, userEmail,
    })), [
      { badge: 'LOGIN_FAILED', statusCode: 401, method: 'POST', path: '/api/auth/login', userEmail: customerEmail },
      { badge: 'FORBIDDEN', statusCode: 403, method: 'GET', path: '/api/admin/users', userEmail: customerEmail },
    ])
    for (const event of events) {
      assert.ok(Number.isFinite(Date.parse(event.timestamp)))
      assert.equal(event.ip, '127.0.0.1')
      assert.ok(event.message)
    }

    const rows = readRows()
    assert.deepEqual(rows.map(({ log_type, badge }) => [log_type, badge]), [
      ['user', 'LOGIN_FAILED'],
      ['user', 'FORBIDDEN'],
    ])

    const adminLogs = await request('/admin/logs?type=user', { cookie: admin.cookie })
    assert.equal(adminLogs.status, 200)
    for (const row of rows) {
      assert.ok(adminLogs.json.data.some((log) =>
        log.logType === 'user' && log.badge === row.badge && log.message === row.message))
    }
    assert.equal(readEvents().length, 2)
  })

  await t.test('Customer dan tamu ditolak saat membaca log Admin', async () => {
    for (const [cookie, status] of [[customer.cookie, 403], [undefined, 401]]) {
      const result = await request('/admin/logs', { cookie })
      assert.equal(result.status, status)
      assert.equal(result.json.data, null)
    }
    assert.deepEqual(readEvents().slice(-2).map((event) => event.badge), ['FORBIDDEN', 'UNAUTHORIZED'])
  })

  await t.test('Rate limit dan error global dicatat tepat sekali tanpa menyimpan data rahasia', async () => {
    assert.equal((await login(customerEmail, wrongPassword)).status, 429)

    const prepare = db.prepare.bind(db)
    const mockPrepare = t.mock.method(db, 'prepare', (sql) => {
      if (sql.startsWith('SELECT * FROM activity_logs WHERE')) throw new Error(internalError)
      return prepare(sql)
    })
    try {
      assert.equal((await request('/admin/logs', { cookie: admin.cookie })).status, 500)
    } finally {
      mockPrepare.mock.restore()
    }

    const expectedBadges = ['LOGIN_FAILED', 'FORBIDDEN', 'FORBIDDEN', 'UNAUTHORIZED', 'RATE_LIMIT', 'SYSTEM_ERROR']
    const events = readEvents()
    assert.deepEqual(events.map((event) => event.badge), expectedBadges)
    assert.deepEqual(readRows().map((row) => row.badge), expectedBadges)
    assert.deepEqual(events.slice(-2).map((event) => event.statusCode), [429, 500])
    assert.match(events.at(-1).message, /Penangan error aplikasi/)
    for (const secret of [wrongPassword, querySecret, internalError, customer.cookie, admin.cookie]) {
      assert.ok(!readLog().includes(secret))
      assert.ok(readRows().every((row) => !row.message.includes(secret)))
    }
  })
})
