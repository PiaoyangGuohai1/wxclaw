import { assert, mockHost, mount, test } from 'orca/testing'
import * as panel from './panel'
import type { WxclawSnapshot } from './protocol'

const baseSnap: WxclawSnapshot = {
  installed: true,
  checkedAt: 1764800000000,
  mode: 'single',
  secretBackend: 'keychain',
  credentialsReady: true,
  webhookReady: true,
  outboxSocketReady: true,
  launchdLoaded: true,
  pollStaleSec: 0.5,
  deadLetterCount: 0,
  lastError: '',
  configPath: '~/.config/wxclaw/config.toml',
  botsPath: '~/.config/wxclaw/bots.json',
  statePath: '~/.local/share/wxclaw/state.db',
  bots: [
    {
      slug: 'front',
      role: 'front',
      display: 'MainBot',
      orca_target: 'bot:main-bot',
      orca_status: 'present',
      soul_synced: true,
      route: ''
    }
  ],
  doctorChecks: [],
  cliHint: 'wxclaw doctor'
}

test('renders online bridge state and runs doctor on press', async () => {
  let doctorRequested = false
  const host = mockHost({
    capabilities: ['storage:own'],
    requests: {
      'wxclaw.getSnapshot': (input) => {
        doctorRequested = Boolean(input?.runDoctor)
        return {
          ...baseSnap,
          doctorChecks: doctorRequested
            ? [{ name: 'outbox_socket', status: 'ok', summary: 'outbox.sock ready (0.6ms)' }]
            : []
        }
      }
    }
  })

  const view = await mount(panel, { host })
  assert.equal(view.find({ role: 'status' })?.text, 'Online')
  assert.deepEqual(view.rowsOf({ label: 'Registered Bots' }), ['front'])

  await view.press({ text: 'Run Doctor' })
  assert.equal(doctorRequested, true)
  assert.deepEqual(view.rowsOf({ label: 'Doctor Checks' }), ['outbox_socket'])
  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})
