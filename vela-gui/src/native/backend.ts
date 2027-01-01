import { invoke } from '@tauri-apps/api/core'
import type * as Api from '../../../vela-web/frontend-lib/src/modules/api'
import { normalizeUplinkForTarget } from '../../../vela-web/frontend-lib/src/modules/uplinkCapabilities'
import { normalizeUplinkInventory } from '../../../vela-web/frontend-lib/src/modules/uplinkInventoryRpc'
import * as Network from '../../../vela-web/frontend-lib/src/types/network'
import type { VpnStatusResponse } from '../../../tauri-plugin-vpnservice/guest-js/index'
import type { DeviceProxyHostSnapshot, LocalProxyBaseline } from './local_proxy'
import { loadStoredConfigs } from './storage'
import type { ManagementConnectionState, ServiceOptions, ServiceStatus } from './types'

export const parseNetworkConfig = (cfg: Network.NetworkConfig) =>
  invoke<string>('parse_network_config', { cfg: Network.toBackendNetworkConfig(cfg) })

export async function generateNetworkConfig(tomlConfig: string) {
  return Network.normalizeNetworkConfig(await invoke<Network.NetworkConfig>('generate_network_config', { tomlConfig }))
}

export const runNetworkInstance = (cfg: Network.NetworkConfig, save: boolean) =>
  invoke('run_network_instance', { cfg: Network.toBackendNetworkConfig(cfg), save })

export const collectNetworkInfo = (instanceId?: string) =>
  invoke<Api.CollectNetworkInfoResponse>('collect_network_info', instanceId ? { instanceId } : {})

export async function getVpnPortalInfo(instanceId: string) {
  const info = await invoke<Network.VpnPortalInfo | undefined>('get_vpn_portal_info', { instanceId })
  return info ? Network.normalizeVpnPortalInfo(info) : undefined
}

export const addVpnPortalClient = (
  instanceId: string,
  client: { name: string; virtual_ip: string; groups: string[] },
) =>
  invoke('patch_vpn_portal_clients', {
    instanceId,
    action: 'add',
    name: client.name,
    virtualIp: client.virtual_ip,
    groups: client.groups,
  })

export const removeVpnPortalClient = (instanceId: string, name: string) =>
  invoke('patch_vpn_portal_clients', { instanceId, action: 'remove', name })

export const clearVpnPortalClients = (instanceId: string) =>
  invoke('patch_vpn_portal_clients', { instanceId, action: 'clear' })

export const setLoggingLevel = (level: string) => invoke('set_logging_level', { level })

export const setTunFd = (fd: number, instanceId?: string, requestId?: string) =>
  invoke('set_tun_fd', { fd, instanceId, requestId })

export const reconfigureTunFd = (
  fd: number,
  instanceId: string,
  requestId: string,
  instanceIds?: string[],
) =>
  invoke<void>('reconfigure_tun_fd', {
    fd,
    instanceId,
    requestId,
    ...(instanceIds !== undefined ? { instanceIds } : {}),
  })

export const clearTunFd = (instanceId: string, requestId: string) =>
  invoke<void>('clear_tun_fd', { instanceId, requestId })

export function parseUint64Safe(raw: unknown, fallback = 0): number {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw < 0) return fallback
    return Math.min(Math.trunc(raw), Number.MAX_SAFE_INTEGER)
  }
  if (typeof raw === 'bigint') {
    if (raw < 0n) return fallback
    return raw > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(raw)
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!/^\d+$/.test(trimmed)) return fallback
    try {
      const value = BigInt(trimmed)
      return value > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(value)
    } catch {
      return fallback
    }
  }
  return fallback
}

export function decodeProtoBytesJson<T = unknown>(raw: unknown): T {
  if (raw instanceof Uint8Array) {
    return JSON.parse(new TextDecoder().decode(raw)) as T
  }
  if (Array.isArray(raw)) {
    return JSON.parse(new TextDecoder().decode(new Uint8Array(raw))) as T
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed) throw new Error('empty_proto_bytes_json')
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      return JSON.parse(trimmed) as T
    }
    const normalized = trimmed.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
    const binary = atob(padded)
    const bytes = Uint8Array.from(binary, ch => ch.charCodeAt(0))
    return JSON.parse(new TextDecoder().decode(bytes)) as T
  }
  if (raw && typeof raw === 'object') {
    return raw as T
  }
  throw new Error('invalid_proto_bytes_json')
}

export interface DeviceProxySyncStateResponse {
  state_generation: number
  snapshot: DeviceProxyHostSnapshot
}

export interface SaveLocalProxyBaselineResponse {
  ok: boolean
  desired_effective_revision_sha256: string
  applied_effective_revision_sha256: string
  apply_state: string
  last_apply_error?: string | null
}

export interface RealityKeypairResponse {
  private_key: string
  public_key: string
  short_id: string
}

export async function getDeviceProxySyncState(): Promise<DeviceProxySyncStateResponse> {
  const raw = await invoke<Record<string, unknown>>('get_device_proxy_sync_state')
  const snapshotRaw = raw?.snapshot !== undefined ? raw.snapshot : raw?.snapshot_json
  const decoded = decodeProtoBytesJson<DeviceProxyHostSnapshot>(snapshotRaw)
  const stateGeneration = parseUint64Safe(
    raw?.state_generation,
    parseUint64Safe(decoded?.state_generation, 0),
  )
  const snapshot: DeviceProxyHostSnapshot = {
    ...decoded,
    state_generation: parseUint64Safe(decoded?.state_generation, stateGeneration),
    accepted_sync_seq: parseUint64Safe(decoded?.accepted_sync_seq, 0),
    visible_native_endpoints: Array.isArray(decoded?.visible_native_endpoints)
      ? decoded.visible_native_endpoints
      : [],
    local_baseline: decoded?.local_baseline
      ? {
          ...decoded.local_baseline,
          updated_unix_ms: parseUint64Safe(decoded.local_baseline.updated_unix_ms, 0),
        }
      : decoded?.local_baseline ?? null,
  }
  return {
    state_generation: stateGeneration,
    snapshot,
  }
}

export const saveLocalProxyBaseline = (baseline: LocalProxyBaseline) =>
  invoke<SaveLocalProxyBaselineResponse>('save_local_proxy_baseline', { baseline })

export const notifyAndroidVpnProxyApplied = (
  effectiveRevisionSha256: string,
  error?: string | null,
) =>
  invoke<void>('notify_android_vpn_proxy_applied', {
    effectiveRevisionSha256,
    error: error ?? null,
  })

export const purgeMeshNetworkProxyCache = (networkId: string) =>
  invoke<void>('purge_mesh_network_proxy_cache', { networkId })

export const generateRealityKeypair = () =>
  invoke<RealityKeypairResponse>('generate_reality_keypair')

export const getEasytierVersion = () => invoke<string>('easytier_version')

export interface GuiProxyEndpointRuntime {
  id: string
  name: string
  kind: string
  region: string
  alive: boolean
  rtt_ms?: number | null
  tx_bytes: number
  rx_bytes: number
}

export interface GuiProxyGroupRuntime {
  name: string
  kind: string
  active_target: string
  manual_selection?: string | null
  candidates: string[]
}

export interface GuiProxyConnectionSummary {
  id: string
  protocol: string
  src_addr: string
  dst_host: string
  dst_ip: string
  dst_port: number
  matched_rule: string
  outbound_id: string
  outbound_kind: string
  tx_bytes: number
  rx_bytes: number
  started_unix_ms: number
}

export interface GuiProxyRuntimeSnapshot {
  enabled: boolean
  mode: string
  active_revision_sha256: string
  proxy_compat_supported: boolean
  groups: GuiProxyGroupRuntime[]
  endpoints: GuiProxyEndpointRuntime[]
  connections?: GuiProxyConnectionSummary[]
}

export async function queryProxyRuntime(
  instanceId: string,
  includeConnections = false,
): Promise<GuiProxyRuntimeSnapshot | undefined> {
  try {
    const raw = await invoke<GuiProxyRuntimeSnapshot>('query_proxy_runtime', { instanceId, includeConnections })
    if (!raw) return undefined
    // Protobuf uint64 fields serialize via pbjson as decimal strings; normalize to finite JS numbers.
    return {
      ...raw,
      endpoints: (raw.endpoints ?? []).map(ep => ({
        ...ep,
        tx_bytes: parseUint64Safe(ep.tx_bytes),
        rx_bytes: parseUint64Safe(ep.rx_bytes),
      })),
      connections: raw.connections?.map(conn => ({
        ...conn,
        tx_bytes: parseUint64Safe(conn.tx_bytes),
        rx_bytes: parseUint64Safe(conn.rx_bytes),
        started_unix_ms: parseUint64Safe(conn.started_unix_ms),
      })),
    }
  } catch {
    return undefined
  }
}

export const syncLocalProxyPolicy = (
  instanceId: string,
  policyBundleJson: string,
  policyRevisionSha256?: string,
) =>
  invoke<{ accepted: boolean; active_revision_sha256: string; error_msg?: string | null }>('sync_local_proxy_policy', {
    instanceId,
    policyBundleJson,
    policyRevisionSha256,
  })

export interface ParsedLocalSubscriptionRule {
  match_type: string
  value: string
  target: string
}

export interface ParsedLocalSubscriptionResponse {
  detected_format: string
  content_sha256: string
  total_parsed: number
  endpoints: unknown[]
  rules?: ParsedLocalSubscriptionRule[]
}

export const importLocalProxySubscription = (
  input: string,
  includeRegex?: string,
  excludeRegex?: string,
) =>
  invoke<ParsedLocalSubscriptionResponse>('import_local_proxy_subscription', {
    input,
    includeRegex,
    excludeRegex,
  })

export const selectProxyGroupTarget = (
  instanceId: string,
  groupName: string,
  targetId: string,
  modeOverride?: string,
) =>
  invoke('select_proxy_group_target', {
    instanceId,
    groupName,
    targetId,
    modeOverride,
  })

export const triggerProxyProbe = (instanceId: string, groupName?: string) =>
  invoke<GuiProxyEndpointRuntime[]>('trigger_proxy_probe', { instanceId, groupName })

export const listNetworkInstanceIds = () => invoke<Api.ListNetworkInstanceIdResponse>('list_network_instance_ids')

export const deleteNetworkInstance = (instanceId: string) => invoke('remove_network_instance', { instanceId })

export const updateNetworkConfigState = (instanceId: string, disabled: boolean) =>
  invoke('update_network_config_state', { instanceId, disabled })

export const saveNetworkConfig = (cfg: Network.NetworkConfig) =>
  invoke('save_network_config', { cfg: Network.toBackendNetworkConfig(cfg) })

export async function saveRemoteNetworkConfig(cfg: Network.NetworkConfig): Promise<Network.NetworkConfig> {
  return Network.normalizeNetworkConfig(
    await invoke('save_remote_network_config', { cfg: Network.toBackendNetworkConfig(cfg) }),
  )
}

export async function getSavedRemoteConfig(instanceId: string): Promise<Network.NetworkConfig> {
  return Network.normalizeNetworkConfig(await invoke('get_saved_remote_config', { instanceId }))
}

export function isRemotePersistenceUnsupported(error: unknown): boolean {
  return (error instanceof Error ? error.message : error) === 'REMOTE_PERSISTENCE_UNSUPPORTED'
}

export const validateConfig = (cfg: Network.NetworkConfig) =>
  invoke<Api.ValidateConfigResponse>('validate_config', { config: Network.toBackendNetworkConfig(cfg) })

export async function getConfig(instanceId: string) {
  return Network.normalizeNetworkConfig(await invoke<Network.NetworkConfig>('get_config', { instanceId }))
}

export const sendConfigs = (enabledNetworks: string[], supportsUplinkSelection = true, restoreLocalConfigs = true) =>
  invoke('load_configs', {
    configs: restoreLocalConfigs
      ? loadStoredConfigs().map(({ config, source }) => ({
          config: Network.toBackendNetworkConfig(
            normalizeUplinkForTarget(
              config as unknown as Record<string, unknown>,
              supportsUplinkSelection,
            ) as unknown as Network.NetworkConfig,
          ),
          source,
        }))
      : [],
    enabledNetworks,
  })

export const getNetworkMetas = (instanceIds: string[]) =>
  invoke<Api.GetNetworkMetasResponse>('get_network_metas', { instanceIds })

export const initService = (opts?: ServiceOptions) => invoke('init_service', { opts })
export const setServiceStatus = (enable: boolean) => invoke('set_service_status', { enable })
export const getServiceStatus = () => invoke<ServiceStatus>('get_service_status')
export const initRpcConnection = (isNormalMode: boolean, url?: string) =>
  invoke('init_rpc_connection', { isNormalMode, url })
export const isClientRunning = () => invoke<boolean>('is_client_running')
export const initWebClient = (url?: string, publicKey?: string) => invoke('init_web_client', { url, publicKey })
export const isWebClientConnected = () => invoke<boolean>('is_web_client_connected')
export const getWebClientStatus = () => invoke<ManagementConnectionState>('get_web_client_status')
export const getManagementDeviceId = () => invoke<string>('get_management_device_id')
export const stopLocalClient = () => invoke<void>('stop_local_client')
export const setManagedMeshPaused = (paused: boolean) =>
  invoke<void>('set_managed_mesh_paused', { paused }).catch(() => undefined)
export const stopLocalMeshInstances = (keepInstanceId?: string) =>
  invoke<void>('stop_local_mesh_instances', { keepInstanceId: keepInstanceId ?? null })
export const resumeLocalClient = () => invoke<void>('resume_local_client')
export const isLocalClientEnabled = () => invoke<boolean>('is_local_client_enabled')
export const isLocalVpnConnected = () => invoke<boolean>('is_local_vpn_connected')
export const getLocalVpnStatus = () => invoke<VpnStatusResponse | null>('get_local_vpn_status')
export interface AndroidPhysicalNetworkPayload {
  networkHandle: string
  interfaceName: string
  isWifi: boolean
  isCellular: boolean
  isPrimary: boolean
}

export const onNetworkChanged = (
  flushCaches = true,
  physicalMtu?: number,
  dnsServers?: string[],
  physicalNetworks?: AndroidPhysicalNetworkPayload[],
) =>
  invoke<void>('on_network_changed', {
    flushCaches,
    physicalMtu: physicalMtu && physicalMtu >= 1280 ? Math.round(physicalMtu) : null,
    dnsServers: dnsServers && dnsServers.length > 0 ? dnsServers : null,
    ...(physicalNetworks !== undefined ? { physicalNetworks } : {}),
  })

export const setCompatTunMtu = (mtu?: number) =>
  invoke<void>('set_compat_tun_mtu', {
    mtu: mtu && mtu >= 1280 ? Math.round(mtu) : null,
  })

export interface InstalledAppInfo {
  packageName: string
  label: string
  isSystem: boolean
  hasLauncher: boolean
}

export const listInstalledApps = () =>
  invoke<InstalledAppInfo[]>('list_installed_apps').catch(() => [] as InstalledAppInfo[])

export async function getNetworkInterfaces(instanceId?: string) {
  return normalizeUplinkInventory(await invoke('get_network_interfaces', { instanceId }))
}

export interface MobileTunConfig {
  instance_ids: string[]
  addresses: string[]
  routes: string[]
  excluded_routes?: string[]
  legacy_routes?: string[]
  disallowed_applications?: string[]
  http_proxy_bypass_patterns?: string[]
  effective_mtu?: number
  dns?: string
  rejected: { instance_id: string; error: string }[]
}

export const getMobileTunConfig = (instanceIds: string[]) =>
  invoke<MobileTunConfig>('get_mobile_tun_config', { instanceIds })

export interface AndroidManagementSnapshot {
  schema_version: number
  configs: unknown[]
  desired_enabled: string[]
  profile: Record<string, unknown>
  selected_network: string | null
}

export const bootstrapAndroidManagementStorage = (legacy: AndroidManagementSnapshot | null) =>
  invoke<AndroidManagementSnapshot | null>('bootstrap_android_management', { legacy })

export const saveAndroidManagementPreferences = (
  profile: Record<string, unknown>,
  selectedNetwork: string | null,
) => invoke<void>('save_android_management_preferences', { profile, selectedNetwork })

export const saveAndroidManagementConfigs = (configs: unknown[]) =>
  invoke<void>('save_android_management_configs', { configs })
