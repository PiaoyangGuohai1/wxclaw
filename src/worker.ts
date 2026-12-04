import { execFile } from 'node:child_process'
import { accessSync, constants } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { OrcaWorkerApi } from 'orca/worker'
import type { WxclawBotEntry, WxclawDoctorCheck, WxclawSnapshot } from './protocol'

const LAST_SNAPSHOT_KEY = 'lastSnapshot'
const MOCK_SNAPSHOT_KEY = 'mockSnapshot'

function emptySnapshot(cliHint: string): WxclawSnapshot {
  return {
    installed: false,
    checkedAt: Date.now(),
    mode: 'multi',
    secretBackend: 'auto',
    credentialsReady: false,
    webhookReady: false,
    outboxSocketReady: false,
    launchdLoaded: false,
    pollStaleSec: null,
    deadLetterCount: 0,
    lastError: '',
    configPath: '~/.config/wxclaw/config.toml',
    botsPath: '~/.config/wxclaw/bots.json',
    statePath: '~/.local/share/wxclaw/state.db',
    bots: [],
    doctorChecks: [],
    cliHint
  }
}

function isExecutable(filePath: string): boolean {
  try {
    accessSync(filePath, constants.X_OK)
    return true
  } catch {
    return false
  }
}

function resolveWxclawBinary(): string {
  const envBin = (process.env.WXCLAW_BIN || '').trim()
  if (envBin && isExecutable(envBin)) {
    return envBin
  }
  const home = homedir()
  const candidates = [
    join(home, '.local', 'bin', 'wxclaw'),
    '/opt/homebrew/bin/wxclaw',
    '/usr/local/bin/wxclaw'
  ]
  for (const cand of candidates) {
    if (isExecutable(cand)) {
      return cand
    }
  }
  return 'wxclaw'
}

function runJsonCommand(bin: string, args: string[], timeoutMs = 4000): Promise<Record<string, unknown> | null> {
  return new Promise((resolve) => {
    const env = {
      ...process.env,
      PATH: `${join(homedir(), '.local', 'bin')}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${process.env.PATH || ''}`
    }
    execFile(bin, args, { timeout: timeoutMs, maxBuffer: 1024 * 1024, env }, (err, stdout) => {
      const trimmed = (stdout || '').trim()
      if (!trimmed) {
        if (err) {
          resolve(null)
          return
        }
        resolve({})
        return
      }
      try {
        const parsed = JSON.parse(trimmed)
        resolve(parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null)
      } catch {
        resolve(null)
      }
    })
  })
}

async function probeCliSnapshot(runDoctor: boolean): Promise<WxclawSnapshot> {
  const bin = resolveWxclawBinary()
  const statusJson = await runJsonCommand(bin, ['status', '--json'])
  if (!statusJson) {
    return emptySnapshot('uv tool install git+https://github.com/PiaoyangGuohai1/wxclaw && wxclaw init')
  }

  const botsJson = await runJsonCommand(bin, ['bot', 'list', '--json'])
  const doctorJson = runDoctor ? await runJsonCommand(bin, ['doctor', '--json'], 6000) : null

  const rawBots = Array.isArray(botsJson?.bots) ? botsJson.bots : []
  const bots: WxclawBotEntry[] = rawBots
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((item) => ({
      slug: String(item.slug || ''),
      role: String(item.role || 'specialist'),
      display: String(item.display || ''),
      orca_target: String(item.orca_target || ''),
      orca_status: String(item.orca_status || 'unknown'),
      soul_synced: Boolean(item.soul_synced),
      route: String(item.route || '')
    }))

  const rawChecks = Array.isArray(doctorJson?.checks) ? doctorJson.checks : []
  const doctorChecks: WxclawDoctorCheck[] = rawChecks
    .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object'))
    .map((c) => {
      const rawStatus = String(c.status || 'warn')
      const status: 'ok' | 'warn' | 'fail' =
        rawStatus === 'ok' || rawStatus === 'skip' || rawStatus === 'info'
          ? 'ok'
          : rawStatus === 'fail'
            ? 'fail'
            : 'warn'
      return {
        name: String(c.name || ''),
        status,
        summary: String(c.summary || '')
      }
    })

  const credsOk = Boolean(statusJson.credentials_ready)
  const webhookOk = Boolean(statusJson.webhook_ready)
  const sockOk = Boolean(statusJson.outbox_socket_ready)

  let cliHint = 'wxclaw doctor'
  if (!credsOk) {
    cliHint = 'wxclaw login'
  } else if (!webhookOk) {
    cliHint = 'wxclaw set-webhook --from-clipboard'
  } else if (!sockOk) {
    cliHint = 'wxclaw service install'
  }

  return {
    installed: true,
    checkedAt: Date.now(),
    mode: botsJson?.mode === 'single' ? 'single' : 'multi',
    secretBackend: String(statusJson.secret_backend || 'auto'),
    credentialsReady: credsOk,
    webhookReady: webhookOk,
    outboxSocketReady: sockOk,
    launchdLoaded: Boolean(statusJson.launchd_loaded),
    pollStaleSec: typeof statusJson.poll_stale_sec === 'number' ? statusJson.poll_stale_sec : null,
    deadLetterCount: typeof statusJson.dead_letter_count === 'number' ? statusJson.dead_letter_count : 0,
    lastError: String(statusJson.last_error || ''),
    configPath: String(statusJson.config_path || '~/.config/wxclaw/config.toml'),
    botsPath: String(statusJson.bots_path || '~/.config/wxclaw/bots.json'),
    statePath: String(statusJson.state_path || '~/.local/share/wxclaw/state.db'),
    bots,
    doctorChecks,
    cliHint
  }
}

async function syncStatusBar(orca: OrcaWorkerApi, snap: WxclawSnapshot): Promise<void> {
  if (!orca.host.has('statusBar.update')) {
    return
  }
  const ready = snap.installed && snap.credentialsReady && snap.webhookReady && snap.outboxSocketReady
  const text = !snap.installed ? 'wxclaw: install' : ready ? 'wxclaw: online' : 'wxclaw: setup'
  const tone = !snap.installed ? 'neutral' : ready ? 'success' : 'warning'
  const tooltip = !snap.installed
    ? 'wxclaw CLI not found — open WeChat ClawBot panel for install steps'
    : ready
      ? `WeChat ClawBot online (${snap.bots.length} bot(s), DLQ=${snap.deadLetterCount})`
      : `WeChat ClawBot setup incomplete — next: ${snap.cliHint}`

  try {
    await orca.host.call('statusBar.update', {
      id: 'wxclaw-status',
      text,
      icon: 'bot',
      tone,
      tooltip,
      visible: true
    })
  } catch {
    // Ignore statusBar update errors in headless environments
  }
}

async function refreshSnapshot(orca: OrcaWorkerApi, runDoctor: boolean): Promise<WxclawSnapshot> {
  const mocked = await orca.storage.get(MOCK_SNAPSHOT_KEY)
  const snapshot: WxclawSnapshot =
    mocked && typeof mocked === 'object'
      ? (mocked as unknown as WxclawSnapshot)
      : await probeCliSnapshot(runDoctor)

  await orca.storage.set(LAST_SNAPSHOT_KEY, snapshot as unknown as Record<string, never>)
  await syncStatusBar(orca, snapshot)
  orca.panels.post('wxclaw.snapshot', snapshot)
  return snapshot
}

export default function activate(orca: OrcaWorkerApi): void {
  orca.panels.handle('wxclaw.getSnapshot', async (input) => {
    return refreshSnapshot(orca, Boolean(input?.runDoctor))
  })

  orca.commands.register('wxclaw.refreshStatus', async () => {
    const snap = await refreshSnapshot(orca, false)
    if (!snap.installed) {
      return `wxclaw CLI not installed. Run: ${snap.cliHint}`
    }
    return snap.outboxSocketReady
      ? `wxclaw online (${snap.bots.length} registered bot(s), DLQ=${snap.deadLetterCount})`
      : `wxclaw offline — next step: ${snap.cliHint}`
  })

  orca.commands.register('wxclaw.runDoctor', async () => {
    const snap = await refreshSnapshot(orca, true)
    return {
      installed: snap.installed,
      outboxSocketReady: snap.outboxSocketReady,
      checks: snap.doctorChecks,
      nextStep: snap.cliHint
    }
  })
}
