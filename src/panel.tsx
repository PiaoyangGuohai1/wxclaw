import {
  atom,
  Badge,
  Button,
  Callout,
  Card,
  Code,
  CodeView,
  Collapsible,
  EmptyState,
  Heading,
  KeyValue,
  plugin,
  read,
  RelativeTime,
  Row,
  set,
  Stack,
  Table,
  Text,
  type PanelContext
} from 'orca'
import type { WxclawSnapshot } from './protocol'

const snapshotAtom = atom<WxclawSnapshot | null>(null)
const busyAtom = atom<boolean>(false)
const errorAtom = atom<string>('')

async function requestSnapshot(runDoctor: boolean): Promise<void> {
  set(busyAtom, true)
  set(errorAtom, '')
  try {
    const snap = await plugin.request('wxclaw.getSnapshot', { runDoctor })
    set(snapshotAtom, snap)
  } catch (err) {
    set(errorAtom, err instanceof Error ? err.message : 'Failed to query wxclaw worker')
  } finally {
    set(busyAtom, false)
  }
}

export function setup(ctx: PanelContext): void {
  ctx.subscriptions.push(
    plugin.on('wxclaw.snapshot', (payload) => {
      set(snapshotAtom, payload)
      set(errorAtom, '')
    })
  )
  void requestSnapshot(false)
}

export default function WxclawPanel() {
  const snap = read(snapshotAtom)
  const busy = read(busyAtom)
  const err = read(errorAtom)

  const isOnline = Boolean(
    snap && snap.installed && snap.credentialsReady && snap.webhookReady && snap.outboxSocketReady
  )

  return (
    <Stack gap="md">
      <Row justify="between" align="center">
        <Heading level={2}>WeChat ClawBot</Heading>
        <Badge tone={!snap || !snap.installed ? 'neutral' : isOnline ? 'success' : 'warning'}>
          {!snap ? 'Checking' : !snap.installed ? 'Not Installed' : isOnline ? 'Online' : 'Setup Needed'}
        </Badge>
      </Row>

      <Row gap="xs" wrap>
        <Button icon="refresh" size="sm" disabled={busy} onPress={() => requestSnapshot(false)}>
          Refresh
        </Button>
        <Button
          variant="outline"
          icon="activity"
          size="sm"
          disabled={busy}
          onPress={() => requestSnapshot(true)}
        >
          Run Doctor
        </Button>
      </Row>

      {err ? (
        <Callout tone="danger" title="Worker Error" icon="error">
          <Text size="xs">{err}</Text>
        </Callout>
      ) : null}

      {!snap ? (
        <EmptyState
          icon="bot"
          title="Checking wxclaw daemon..."
          description="Querying local WeChat ClawBot bridge status."
        />
      ) : !snap.installed ? (
        <Card
          title="Quick Install (CLI + Existing Bot)"
          description="Install the local Python 3.12 bridge CLI, then attach your existing Orca bot."
        >
          <Stack gap="sm">
            <CodeView
              language="sh"
              wrap
              code={[
                'uv tool install git+https://github.com/PiaoyangGuohai1/wxclaw',
                'wxclaw init --front-orca-name <your-bot> --sync-soul',
                'wxclaw login',
                'wxclaw set-webhook --from-clipboard',
                'wxclaw service install && wxclaw doctor'
              ].join('\n')}
            />
            <Text size="xs" muted>
              Or paste docs/AI_SETUP_PROMPT.md into your Orca bot to configure Mode 1 (single bot) or Mode 2 (front router + specialists) automatically.
            </Text>
          </Stack>
        </Card>
      ) : (
        <Stack gap="md">
          {!isOnline ? (
            <Callout tone="warning" title="Next Setup Step" icon="info">
              <Stack gap="xs">
                <Text size="xs">
                  Run <Code>{snap.cliHint}</Code> in your terminal, then press Refresh.
                </Text>
              </Stack>
            </Callout>
          ) : null}

          <Card title="Bridge Health">
            <Stack gap="sm">
              <KeyValue
                items={[
                  {
                    label: 'Outbox Socket',
                    value: snap.outboxSocketReady ? 'Ready (0600)' : 'Offline',
                    tone: snap.outboxSocketReady ? 'success' : 'warning'
                  },
                  {
                    label: 'Credentials',
                    value: snap.credentialsReady ? `Ready (${snap.secretBackend})` : `Missing (${snap.secretBackend})`,
                    tone: snap.credentialsReady ? 'success' : 'warning'
                  },
                  {
                    label: 'Orca Webhook',
                    value: snap.webhookReady ? 'Configured' : 'Missing',
                    tone: snap.webhookReady ? 'success' : 'warning'
                  },
                  {
                    label: 'LaunchAgent',
                    value: snap.launchdLoaded ? 'Loaded' : 'Stopped',
                    tone: snap.launchdLoaded ? 'success' : 'neutral'
                  },
                  {
                    label: 'Topology',
                    value: snap.mode === 'single' ? 'Mode 1 (Single Bot)' : 'Mode 2 (Front + Specialists)'
                  },
                  {
                    label: 'Dead-Letter Queue',
                    value: snap.deadLetterCount,
                    tone: snap.deadLetterCount > 0 ? 'danger' : 'neutral'
                  }
                ]}
              />
              {snap.lastError ? (
                <Text size="xs" tone="danger">
                  Last error: {snap.lastError}
                </Text>
              ) : null}
              <Text size="xs" muted>
                Checked <RelativeTime at={snap.checkedAt} format="short" />
              </Text>
            </Stack>
          </Card>

          <Card
            title={`Registered Bots (${snap.bots.length})`}
            description="Managed in ~/.config/wxclaw/bots.json via wxclaw bot add/set-front/sync"
          >
            <Table
              label="Registered Bots"
              emptyText="No bots registered yet. Run wxclaw init or wxclaw bot add."
              maxHeight="sm"
              columns={[
                { key: 'slug', label: 'Slug', width: 'sm' },
                { key: 'role', label: 'Role', width: 'xs' },
                { key: 'target', label: 'Orca Target', width: 'auto' },
                { key: 'status', label: 'Orca', width: 'sm' },
                { key: 'soul', label: 'SOUL', width: 'xs' }
              ]}
              rows={snap.bots.map((b) => ({
                key: b.slug,
                cells: {
                  slug: b.slug,
                  role: b.role,
                  target: b.orca_target,
                  status: b.orca_status,
                  soul: b.soul_synced ? 'synced' : 'manual'
                }
              }))}
            />
          </Card>

          {snap.doctorChecks.length > 0 ? (
            <Card title="Doctor Checks">
              <Table
                label="Doctor Checks"
                maxHeight="sm"
                columns={[
                  { key: 'name', label: 'Check', width: 'sm' },
                  { key: 'status', label: 'State', width: 'xs' },
                  { key: 'summary', label: 'Summary', width: 'auto' }
                ]}
                rows={snap.doctorChecks.map((c) => ({
                  key: c.name,
                  cells: {
                    name: c.name,
                    status: c.status.toUpperCase(),
                    summary: c.summary
                  }
                }))}
              />
            </Card>
          ) : null}

          <Collapsible title="Paths & Hard Gate CLI" defaultOpen={false}>
            <Stack gap="sm">
              <KeyValue
                items={[
                  { label: 'Config', value: snap.configPath, code: true },
                  { label: 'Bots', value: snap.botsPath, code: true },
                  { label: 'SQLite WAL', value: snap.statePath, code: true }
                ]}
              />
              <CodeView
                language="sh"
                wrap
                code={[
                  '# Add a specialist bot and sync SOUL.md markers:',
                  'wxclaw bot add researcher --orca-name research-bot --route "Papers & analysis" --sync-soul',
                  '',
                  '# Standalone PreToolUse hard gate (no extra tools required):',
                  'wxclaw guard-hook'
                ].join('\n')}
              />
            </Stack>
          </Collapsible>
        </Stack>
      )}
    </Stack>
  )
}
