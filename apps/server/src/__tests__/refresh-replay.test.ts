import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'path'
import os from 'os'
import fs from 'fs'
import type { Router } from 'express'

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'obsidian-teams-refresh-replay-test-'))
process.env.DB_PATH = path.join(tempRoot, 'test.sqlite')
process.env.BLOB_DIR = path.join(tempRoot, 'blobs')
process.env.JWT_SECRET = process.env.JWT_SECRET || 'test-secret-0123456789abcdef0123456789abcdef'

const { initDb, getDb } = await import('../db/schema.js')
const { authRouter } = await import('../routes/auth.js')
const { issueRefreshToken } = await import('../security/refresh-tokens.js')

initDb()
const db = getDb()
function createMockResponse() {
  return {
    statusCode: 200,
    body: null as unknown,
    headers: {} as Record<string, string>,
    status(code: number) {
      this.statusCode = code
      return this
    },
    json(payload: unknown) {
      this.body = payload
      return this
    },
    setHeader(name: string, value: string) {
      this.headers[name] = value
    },
  }
}

function routeHandlers(router: Router, pathTemplate: string, method: 'post') {
  const layer = (router as any).stack.find(
    (candidate: any) => candidate.route?.path === pathTemplate && candidate.route?.methods?.[method]
  )
  if (!layer) {
    throw new Error(`Unable to locate route ${method.toUpperCase()} ${pathTemplate}`)
  }
  return layer.route.stack.map((routeLayer: any) => routeLayer.handle) as Array<
    (req: any, res: any, next: (error?: unknown) => void) => unknown
  >
}

async function invokeChain(
  handlers: Array<(req: any, res: any, next: (error?: unknown) => void) => unknown>,
  req: any,
  res: any
): Promise<void> {
  for (const handler of handlers) {
    const nextCalled = await new Promise<boolean>((resolve, reject) => {
      let settled = false
      const next = (error?: unknown) => {
        if (settled) return
        settled = true
        if (error) {
          reject(error)
          return
        }
        resolve(true)
      }

      try {
        Promise.resolve(handler(req, res, next))
          .then(() => {
            if (settled) return
            settled = true
            resolve(false)
          })
          .catch(reject)
      } catch (error) {
        reject(error)
      }
    })
    if (!nextCalled) return
  }
}

const refreshHandlers = routeHandlers(authRouter as unknown as Router, '/refresh', 'post')

function resetDb(): void {
  db.exec(`
    DELETE FROM audit_events;
    DELETE FROM refresh_tokens;
    DELETE FROM members;
    DELETE FROM folders;
  `)
  db.prepare('INSERT INTO folders (id, name, owner_client_id) VALUES (?, ?, ?)').run('folder-1', 'Shared', 'owner-1')
  db.prepare(
    'INSERT INTO members (folder_id, client_id, display_name, role, token_version) VALUES (?, ?, ?, ?, ?)'
  ).run('folder-1', 'member-1', 'Member', 'editor', 1)
}

async function refresh(refreshToken: string, ip: string) {
  const res = createMockResponse()
  await invokeChain(refreshHandlers, { ip, headers: {}, params: {}, body: { refreshToken } }, res)
  return res
}

function auditCount(eventType: string): number {
  return (db.prepare('SELECT COUNT(*) AS c FROM audit_events WHERE event_type = ?').get(eventType) as { c: number }).c
}

test('replaying a rotated refresh token revokes the family and audits only once', async () => {
  resetDb()
  const ip = '10.0.0.1'
  const issued = issueRefreshToken(db, {
    folderId: 'folder-1',
    clientId: 'member-1',
    displayName: 'Member',
    role: 'editor',
    tokenVersion: 1,
  })

  const first = await refresh(issued.refreshToken, ip)
  assert.equal(first.statusCode, 200)
  const rotatedTo = (first.body as { refreshToken: string }).refreshToken

  // A stuck client keeps retrying the old (rotated) token.
  for (let i = 0; i < 5; i += 1) {
    const replay = await refresh(issued.refreshToken, ip)
    assert.equal(replay.statusCode, 401)
  }

  assert.equal(auditCount('token_refresh_replay'), 1)
  // The whole family is dead, including the token issued by the legitimate rotation.
  const successor = await refresh(rotatedTo, ip)
  assert.equal(successor.statusCode, 401)
  assert.equal(auditCount('token_refresh_replay'), 1)
})

test('refresh is rate limited per IP and logs one violation per window', async () => {
  resetDb()
  const ip = '10.0.0.2'
  const statuses: number[] = []
  for (let i = 0; i < 40; i += 1) {
    statuses.push((await refresh('not-a-real-token', ip)).statusCode)
  }
  assert.equal(statuses.filter((s) => s === 401).length, 30)
  assert.equal(statuses.filter((s) => s === 429).length, 10)
  assert.equal(auditCount('rate_limit_violation'), 1)
})
