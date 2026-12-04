import { assert, mockHost, mountWorker, test } from 'orca/testing'
import * as main from './worker'
import type { WxclawSnapshot } from './protocol'

const seededSnap: WxclawSnapshot = {
  installed: true,
  checkedAt: 1764800000000,
  mode: 'multi',
  secretBackend: 'keychain',
  credentialsReady: true,
  webhookReady: true,
  outboxSocketReady: true,
  launchdLoaded: true,
  pollStaleSec: 0.9,
  deadLetterCount: 0,
  lastError: '',
  configPath: '~/.config/wxclaw/config.toml',
  botsPath: '~/.config/wxclaw/bots.json',
  statePath: '~/.local/share/wxclaw/state.db',
  bots: [
    {
      slug: 'front',
      role: 'front',
      display: 'Front',
      orca_target: 'bot:front-desk',
      orca_status: 'present',
      soul_synced: true,
      route: ''
    }
  ],
  doctorChecks: [{ name: 'state_db', status: 'ok', summary: 'SQLite WAL ready' }],
  cliHint: 'wxclaw doctor'
}

test('worker answers snapshot requests, updates status bar, and handles palette commands', async () => {
  const host = mockHost({
    capabilities: ['storage:own'],
    storage: { mockSnapshot: seededSnap as unknown as Record<string, never> }
  })
  const worker = await mountWorker(main, {
    host,
    commands: ['wxclaw.refreshStatus', 'wxclaw.runDoctor']
  })

  const snap = await worker.request('wxclaw.getSnapshot', { runDoctor: true })
  assert.equal(snap.installed, true)
  assert.equal(snap.outboxSocketReady, true)
  assert.equal(worker.posts.length, 1)
  assert.equal(worker.posts[0]?.event, 'wxclaw.snapshot')

  const msg = await worker.command('wxclaw.refreshStatus')
  assert.equal(typeof msg, 'string')
  assert.equal((msg as string).includes('wxclaw online'), true)

  const doc = (await worker.command('wxclaw.runDoctor')) as Record<string, unknown>
  assert.equal(doc.outboxSocketReady, true)
  assert.deepEqual(worker.refusals, [])
  await worker.deactivate()
})
