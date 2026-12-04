// Shared typed RPC contract between src/panel.tsx and src/worker.ts.
export type WxclawBotEntry = {
  slug: string
  role: string
  display: string
  orca_target: string
  orca_status: string
  soul_synced: boolean
  route: string
}

export type WxclawDoctorCheck = {
  name: string
  status: 'ok' | 'warn' | 'fail'
  summary: string
}

export type WxclawSnapshot = {
  installed: boolean
  checkedAt: number
  mode: 'single' | 'multi'
  secretBackend: string
  credentialsReady: boolean
  webhookReady: boolean
  outboxSocketReady: boolean
  launchdLoaded: boolean
  pollStaleSec: number | null
  deadLetterCount: number
  lastError: string
  configPath: string
  botsPath: string
  statePath: string
  bots: WxclawBotEntry[]
  doctorChecks: WxclawDoctorCheck[]
  cliHint: string
}

declare module 'orca' {
  interface PluginRequests {
    'wxclaw.getSnapshot': { input?: { runDoctor?: boolean }; output: WxclawSnapshot }
  }
  interface PluginPanelEvents {
    'wxclaw.snapshot': WxclawSnapshot
  }
}
