import { defineCheck } from 'orca/testing'
import type { WxclawSnapshot } from './protocol'

const onlineSample: WxclawSnapshot = {
  installed: true,
  checkedAt: 1764800000000,
  mode: 'multi',
  secretBackend: 'keychain',
  credentialsReady: true,
  webhookReady: true,
  outboxSocketReady: true,
  launchdLoaded: true,
  pollStaleSec: 1.2,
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
    },
    {
      slug: 'assistant',
      role: 'specialist',
      display: 'Assistant',
      orca_target: 'bot:assistant',
      orca_status: 'present',
      soul_synced: true,
      route: 'Research & coding'
    }
  ],
  doctorChecks: [
    { name: 'state_db', status: 'ok', summary: 'SQLite journal_mode=wal' },
    { name: 'outbox_socket', status: 'ok', summary: 'outbox.sock ready (0.8ms)' }
  ],
  cliHint: 'wxclaw doctor'
}

const unconfiguredSample: WxclawSnapshot = {
  ...onlineSample,
  installed: false,
  credentialsReady: false,
  webhookReady: false,
  outboxSocketReady: false,
  launchdLoaded: false,
  bots: [],
  doctorChecks: [],
  cliHint: 'uv tool install git+https://github.com/PiaoyangGuohai1/wxclaw && wxclaw init'
}

export default defineCheck({
  online: {
    capabilities: ['storage:own'],
    storage: { mockSnapshot: onlineSample as unknown as Record<string, never> }
  },
  onboarding: {
    capabilities: ['storage:own'],
    storage: { mockSnapshot: unconfiguredSample as unknown as Record<string, never> }
  }
})
