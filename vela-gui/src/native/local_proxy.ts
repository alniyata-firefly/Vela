import * as NetworkTypes from '../../../vela-web/frontend-lib/src/types/network'
import { importLocalProxySubscription } from './backend'
import { parseAuthorityUrl } from './url_compat'

export const LOCAL_PROXY_STORAGE_KEY = 'vela.local_proxy.v1'
export const LOCAL_PROXY_INSTANCE_ID = '00000000-0000-4000-8000-000000000001'
export const LOCAL_PROXY_NETWORK_NAME = 'vela-local-proxy'

export type LocalRoutingMode = 'smart_rule' | 'global_proxy' | 'mesh_only'
export type LocalDnsMode = 'real_ip' | 'fake_ip'
export type LocalGroupKind = 'select' | 'url_test' | 'fallback' | 'load_balance'

export type RuleAction =
  | 'route'
  | 'reject'
  | 'reject_drop'
  | 'hijack_dns'
  | 'sniff'
  | 'resolve'
  | 'route_options'
  | 'sub_rule'

export interface RuleRouteOptions {
  sniff_override_destination?: boolean | null
  sniff_timeout_ms?: number | null
  domain_strategy?: string | null
  udp_disable_domain_unmapping?: boolean | null
}

export interface RuleMatch {
  network?: string[]
  sniff_protocol?: string[]
  inbound?: string[]
  inbound_user?: string[]
  domain?: string[]
  domain_suffix?: string[]
  domain_keyword?: string[]
  domain_regex?: string[]
  ip_cidr?: string[]
  src_ip_cidr?: string[]
  ip_is_private?: boolean | null
  src_ip_is_private?: boolean | null
  dst_port?: string[]
  src_port?: string[]
  rule_set?: string[]
  process_name?: string[]
  process_path?: string[]
  app_package?: string[]
  uid?: number[]
  dscp?: number[]
  wifi_ssid?: string[]
  network_type?: string[]
  mesh_network?: string[]
  member_group?: string[]
  any?: RuleMatch[]
  all?: RuleMatch[]
  invert?: boolean
  no_resolve?: boolean
}

export type RuleCondition =
  | { type: 'domain'; values: string[] }
  | { type: 'domain_suffix'; values: string[] }
  | { type: 'domain_keyword'; values: string[] }
  | { type: 'domain_regex'; pattern: string }
  | { type: 'ip_cidr'; values: string[] }
  | { type: 'dst_port'; ports: string[] }
  | { type: 'protocol'; values: string[] }
  | { type: 'rule_set'; tags: string[] }
  | { type: 'process_name'; values: string[] }
  | { type: 'app_package'; values: string[] }
  | { type: 'match_all' }

export interface RuleSpec extends RuleMatch {
  id: string
  name: string
  enabled: boolean
  condition?: RuleCondition | null
  action?: RuleAction
  target: string
  sub_rule?: string | null
  route_options?: RuleRouteOptions | null
}

export type RuleSetFormat =
  | 'srs_binary'
  | 'plain_domain'
  | 'plain_ip_cidr'
  | 'plain_classical'
  | 'clash_yaml_domain'
  | 'clash_yaml_ip_cidr'
  | 'clash_yaml_classical'

export interface RuleSetSpec {
  tag: string
  format: RuleSetFormat | string
  url?: string | null
  update_interval_secs: number
  sha256?: string | null
  download_detour?: string | null
  max_bytes?: number | null
  enabled?: boolean
}

export type SubscriptionRuleMode = 'nodes_only' | 'full_profile'

export interface SubscriptionSourceSpec {
  id: string
  name: string
  url: string
  enabled: boolean
  format: string
  rule_mode: SubscriptionRuleMode
  update_interval_secs: number
  download_detour?: string | null
  include_regex?: string | null
  exclude_regex?: string | null
  inject_native_exits_to_groups?: string[]
  last_updated_unix_ms?: number | null
  last_error?: string | null
}

export type ProxyPresetMode = 'bypass_cn' | 'gfw_list' | 'global' | 'mesh_only' | 'custom'

export interface DnsRuleSpec {
  id: string
  domains: string[]
  domain_suffixes: string[]
  domain_keywords: string[]
  domain_regexes?: string[]
  rule_sets: string[]
  query_types: string[]
  invert?: boolean
  action: 'route' | 'reject'
  server?: string | null
  expect_response_cidrs: string[]
  expect_response_rule_sets: string[]
}

export interface DnsConfigSpec {
  enabled: boolean
  mode?: LocalDnsMode
  hijack_port_53: boolean
  reverse_mapping: boolean
  store_fakeip: boolean
  servers: Array<Record<string, unknown>>
  rules: DnsRuleSpec[]
  final_server: string
  default_domain_resolver: string
  fake_ip_filter?: string[]
}

export interface LocalTransportSpec {
  network: string
  tls: boolean
  server_name?: string | null
  alpn?: string[]
  skip_cert_verify?: boolean
  reality_public_key?: string | null
  reality_short_id?: string | null
  fingerprint?: string | null
  ws_path?: string | null
  ws_headers?: Record<string, string>
  grpc_service_name?: string | null
}

export type LocalProtocolSpec =
  | { protocol: 'vless'; uuid: string; flow?: string | null }
  | { protocol: 'trojan'; password: string }
  | { protocol: 'shadowsocks'; method: string; password: string }
  | { protocol: 'vmess'; uuid: string; alter_id?: number; security?: string }
  | { protocol: 'hysteria2'; password: string; obfs?: string | null; obfs_password?: string | null }
  | { protocol: 'tuic'; uuid: string; password: string; congestion_control?: string | null }

export interface LocalExternalOutbound {
  server: string
  port: number
  transport: LocalTransportSpec
  protocol: LocalProtocolSpec
  udp: boolean
}

export interface LocalNativeL3Outbound {
  public_endpoints: string[]
  reality_public_key: string
  reality_short_id: string
  reality_sni?: string
  reality_listen_port?: number
  parallel_lanes?: number
  fingerprint?: string | null
}

export interface LocalProxyEndpoint {
  id: string
  name: string
  kind: 'external' | 'vela_native' | 'direct' | 'reject' | 'mesh'
  region: string
  tags: string[]
  native_peer_ip?: string | null
  native_member_id?: string | null
  source_network_id?: string | null
  source_network_name?: string | null
  native_l3?: LocalNativeL3Outbound | null
  external?: LocalExternalOutbound | null
  weight?: number
  enabled: boolean
}

export type OutboundEndpointSpec = LocalProxyEndpoint

export interface ProxyLocalInboundConfig {
  mixed_enabled: boolean
  mixed_port: number
  allow_lan: boolean
  auth_username: string
  auth_password: string
  system_http_proxy?: boolean
}

export interface ProxyPolicyBundle {
  enabled: boolean
  mode: LocalRoutingMode
  preset_mode?: ProxyPresetMode | null
  default_group: string
  final_target?: string | null
  endpoints: LocalProxyEndpoint[]
  groups: Array<Record<string, unknown>>
  rule_sets: RuleSetSpec[]
  override_rules?: RuleSpec[]
  rules: RuleSpec[]
  sub_rules?: Record<string, RuleSpec[]>
  subscriptions?: SubscriptionSourceSpec[]
  dns: DnsConfigSpec
  disallowed_applications: string[]
  direct_bypass_cidrs: string[]
  sniffer_enabled: boolean
  tun_enabled: boolean
  tun_mtu?: number | null
  bypass_lan: boolean
  local_inbound: ProxyLocalInboundConfig
}

export interface LocalProxyBaseline {
  policy: ProxyPolicyBundle
  selected_group_targets: Record<string, string>
  mode_override?: LocalRoutingMode | null
  source: string
  updated_unix_ms: number
}

export interface MobileProxyHints {
  enabled: boolean
  desired_mtu: number
  system_http_proxy_enabled: boolean
  mixed_enabled: boolean
  mixed_port: number
  allow_lan: boolean
  has_inbound_auth: boolean
  bypass_lan: boolean
  disallowed_applications: string[]
}

export type DeviceProxyApplyState = 'pending' | 'applied' | 'degraded' | 'failed'

export interface DeviceProxyHostSnapshot {
  state_generation: number
  controller_scope?: string | null
  remote_override_enabled: boolean
  has_local_baseline: boolean
  visible_native_endpoints: LocalProxyEndpoint[]
  effective_policy: ProxyPolicyBundle
  local_baseline?: LocalProxyBaseline | null
  remote_policy?: ProxyPolicyBundle | null
  mobile_hints: MobileProxyHints
  accepted_sync_seq: number
  persisted_controller_revision_sha256: string
  desired_effective_revision_sha256: string
  applied_effective_revision_sha256: string
  apply_state: DeviceProxyApplyState
  last_apply_error?: string | null
}

export interface LocalSubscriptionProfile {
  id: string
  name: string
  url: string
  enabled: boolean
  excludeRegex: string
  detectedFormat: string
  lastSyncedUnixMs?: number
  lastError?: string
  endpoints: LocalProxyEndpoint[]
  rules?: LocalProxyRule[]
}

export interface LocalPolicyGroup {
  name: string
  kind: LocalGroupKind
  candidates: string[]
  latencyThresholdMs: number
  regionPriority: string[]
}

export type LocalRuleMatchType =
  | 'domain_suffix'
  | 'domain'
  | 'domain_keyword'
  | 'domain_regex'
  | 'ip_cidr'
  | 'src_ip_cidr'
  | 'dst_port'
  | 'network'
  | 'rule_set'
  | 'process_name'
  | 'app_package'

export interface LocalProxyRule {
  id: string
  name: string
  enabled: boolean
  matchType: LocalRuleMatchType
  value: string
  target: string
  invert?: boolean
  noResolve?: boolean
}

export type LocalDnsUpstreamStrategy = 'race' | 'fallback'

export interface LocalProxyDnsConfig {
  mode: LocalDnsMode
  upstreamStrategy: LocalDnsUpstreamStrategy
  domesticServer: string
  remoteServer: string
  fakeipV4Range: string
  fakeipV6Range: string
  fakeipTtlSecs: number
  hijackPort53: boolean
  snifferEnabled: boolean
  reverseMapping: boolean
}

export interface LocalProxyProbeConfig {
  url: string
  intervalSec: number
  latencyThresholdMs: number
  toleranceMs: number
}

export interface LocalProxyNetworkConfig {
  enableIpv6: boolean
  enableUdp: boolean
  allowInsecure: boolean
  tunEnabled: boolean
  tunMtu: number
  customBypassCidrs: string[]
}

export interface LocalProxyInboundConfig {
  enabled: boolean
  port: number
  allowLan: boolean
  username: string
  password: string
  /** Attach Android 10+ VpnService.Builder.setHttpProxy in pure-proxy mode (zero TUN overhead for browsers). */
  systemHttpProxy: boolean
}

export interface LocalProxyConfig {
  schemaVersion?: number
  enabled: boolean
  mode: LocalRoutingMode
  presetMode?: ProxyPresetMode
  finalTarget?: string
  subscriptions: LocalSubscriptionProfile[]
  manualNodes: LocalProxyEndpoint[]
  groups: LocalPolicyGroup[]
  overrideRules?: LocalProxyRule[]
  rules: LocalProxyRule[]
  presets: {
    cnDirect: boolean
    overseasProxy: boolean
    adReject: boolean
  }
  dns: LocalProxyDnsConfig
  probe: LocalProxyProbeConfig
  network: LocalProxyNetworkConfig
  inbound: LocalProxyInboundConfig
  bypassLan: boolean
  perAppEnabled: boolean
  disallowedApplications: string[]
  selectedTargets: Record<string, string>
}

export function defaultFakeIpFilter(): string[] {
  return [
    '*.lan',
    '*.local',
    '*.home.arpa',
    'time.*',
    'time.*.*',
    'ntp.*',
    'ntp.*.*',
    'stun.*.*',
    'stun.*.*.*',
    'localhost.ptlogin2.qq.com',
    'localhost.sec.qq.com',
    'dns.msftncsi.com',
    'www.msftncsi.com',
    'www.msftconnecttest.com',
  ]
}

export function defaultBuiltinRuleSets(): RuleSetSpec[] {
  const maxBytes = 16 * 1024 * 1024
  return [
    {
      tag: 'geosite-cn',
      format: 'srs_binary',
      url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs',
      update_interval_secs: 86_400,
      sha256: null,
      download_detour: null,
      max_bytes: maxBytes,
      enabled: true,
    },
    {
      tag: 'geoip-cn',
      format: 'srs_binary',
      url: 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs',
      update_interval_secs: 86_400,
      sha256: null,
      download_detour: null,
      max_bytes: maxBytes,
      enabled: true,
    },
    {
      tag: 'geosite-geolocation-!cn',
      format: 'srs_binary',
      url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs',
      update_interval_secs: 86_400,
      sha256: null,
      download_detour: null,
      max_bytes: maxBytes,
      enabled: true,
    },
    {
      tag: 'geosite-private',
      format: 'srs_binary',
      url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs',
      update_interval_secs: 86_400,
      sha256: null,
      download_detour: null,
      max_bytes: maxBytes,
      enabled: true,
    },
    {
      tag: 'ad-reject',
      format: 'srs_binary',
      url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs',
      update_interval_secs: 86_400,
      sha256: null,
      download_detour: null,
      max_bytes: maxBytes,
      enabled: true,
    },
  ]
}

export function formatBytes(bytes?: number | null): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return '—'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let value = bytes
  let idx = 0
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024
    idx++
  }
  return `${idx === 0 ? Math.round(value) : Number(value.toFixed(2))} ${units[idx]}`
}

export function formatDurationSecs(secs?: number | null): string {
  if (secs == null || !Number.isFinite(secs) || secs < 0) return '—'
  if (secs < 60) return `${Number(secs.toFixed(1))} s`
  if (secs < 3600) return `${Number((secs / 60).toFixed(1))} min`
  if (secs < 86400) return `${Number((secs / 3600).toFixed(1))} h`
  return `${Number((secs / 86400).toFixed(1))} d`
}

export function describeRuleCondition(raw: RuleCondition | Record<string, unknown>): string {
  const cond = raw as Record<string, unknown>
  const type = String(cond.type ?? 'match_all')
  if (type === 'match_all') return 'MATCH'
  if (type === 'domain_regex') return `DOMAIN-REGEX: ${String(cond.pattern ?? '')}`
  if (type === 'dst_port') {
    const ports = Array.isArray(cond.ports) ? cond.ports.map(String) : []
    return `DST-PORT: ${ports.join(', ')}`
  }
  if (type === 'rule_set') {
    const tags = Array.isArray(cond.tags) ? cond.tags.map(String) : []
    return `RULE-SET: ${tags.join(', ')}`
  }
  const values = Array.isArray(cond.values) ? cond.values.map(String) : []
  return `${type.toUpperCase().replace(/_/g, '-')}: ${values.join(', ')}`
}

export function describeRuleMatch(match: Partial<RuleMatch>): string {
  const parts: string[] = []
  if (match.network?.length) parts.push(`NETWORK: ${match.network.join(', ')}`)
  if (match.sniff_protocol?.length) parts.push(`SNIFF: ${match.sniff_protocol.join(', ')}`)
  if (match.inbound?.length) parts.push(`INBOUND: ${match.inbound.join(', ')}`)
  if (match.inbound_user?.length) parts.push(`INBOUND-USER: ${match.inbound_user.join(', ')}`)
  if (match.domain?.length) parts.push(`DOMAIN: ${match.domain.join(', ')}`)
  if (match.domain_suffix?.length) parts.push(`DOMAIN-SUFFIX: ${match.domain_suffix.join(', ')}`)
  if (match.domain_keyword?.length) parts.push(`DOMAIN-KEYWORD: ${match.domain_keyword.join(', ')}`)
  if (match.domain_regex?.length) parts.push(`DOMAIN-REGEX: ${match.domain_regex.join(', ')}`)
  if (match.ip_cidr?.length) parts.push(`IP-CIDR: ${match.ip_cidr.join(', ')}`)
  if (match.src_ip_cidr?.length) parts.push(`SRC-IP-CIDR: ${match.src_ip_cidr.join(', ')}`)
  if (typeof match.ip_is_private === 'boolean') {
    parts.push(match.ip_is_private ? 'IP-IS-PRIVATE' : 'IP-NOT-PRIVATE')
  }
  if (typeof match.src_ip_is_private === 'boolean') {
    parts.push(match.src_ip_is_private ? 'SRC-IP-PRIVATE' : 'SRC-IP-NOT-PRIVATE')
  }
  if (match.dst_port?.length) parts.push(`DST-PORT: ${match.dst_port.join(', ')}`)
  if (match.src_port?.length) parts.push(`SRC-PORT: ${match.src_port.join(', ')}`)
  if (match.rule_set?.length) parts.push(`RULE-SET: ${match.rule_set.join(', ')}`)
  if (match.process_name?.length) parts.push(`PROCESS: ${match.process_name.join(', ')}`)
  if (match.process_path?.length) parts.push(`PROCESS-PATH: ${match.process_path.join(', ')}`)
  if (match.app_package?.length) parts.push(`APP: ${match.app_package.join(', ')}`)
  if (match.uid?.length) parts.push(`UID: ${match.uid.join(', ')}`)
  if (match.dscp?.length) parts.push(`DSCP: ${match.dscp.join(', ')}`)
  if (match.wifi_ssid?.length) parts.push(`WIFI-SSID: ${match.wifi_ssid.join(', ')}`)
  if (match.network_type?.length) parts.push(`NET-TYPE: ${match.network_type.join(', ')}`)
  if (match.mesh_network?.length) parts.push(`MESH: ${match.mesh_network.join(', ')}`)
  if (match.member_group?.length) parts.push(`MEMBER-GROUP: ${match.member_group.join(', ')}`)
  if (match.any?.length) {
    parts.push(`ANY(${match.any.map(sub => describeRuleMatch(sub)).join(' | ')})`)
  }
  if (match.all?.length) {
    parts.push(`ALL(${match.all.map(sub => describeRuleMatch(sub)).join(' & ')})`)
  }

  let expr = parts.length > 0 ? parts.join(' AND ') : 'MATCH'
  if (match.invert) expr = `NOT(${expr})`
  if (match.no_resolve) expr = `${expr} [no-resolve]`
  return expr
}

function hasStructuredMatchFields(rule: Partial<RuleSpec>): boolean {
  return Boolean(
    rule.network?.length ||
      rule.sniff_protocol?.length ||
      rule.inbound?.length ||
      rule.inbound_user?.length ||
      rule.domain?.length ||
      rule.domain_suffix?.length ||
      rule.domain_keyword?.length ||
      rule.domain_regex?.length ||
      rule.ip_cidr?.length ||
      rule.src_ip_cidr?.length ||
      typeof rule.ip_is_private === 'boolean' ||
      typeof rule.src_ip_is_private === 'boolean' ||
      rule.dst_port?.length ||
      rule.src_port?.length ||
      rule.rule_set?.length ||
      rule.process_name?.length ||
      rule.process_path?.length ||
      rule.app_package?.length ||
      rule.uid?.length ||
      rule.dscp?.length ||
      rule.wifi_ssid?.length ||
      rule.network_type?.length ||
      rule.mesh_network?.length ||
      rule.member_group?.length ||
      rule.any?.length ||
      rule.all?.length,
  )
}

export function describeRuleSpec(raw: Partial<RuleSpec> | Record<string, unknown> | null | undefined): string {
  if (!raw || typeof raw !== 'object') return 'MATCH'
  const rule = raw as Partial<RuleSpec>
  const hasStructured = hasStructuredMatchFields(rule)
  let expr: string

  if (hasStructured && rule.condition) {
    const legacyExpr = describeRuleCondition(rule.condition)
    const structuredExpr = describeRuleMatch({ ...rule, invert: false, no_resolve: false })
    expr = `${legacyExpr} AND ${structuredExpr}`
    if (rule.invert) expr = `NOT(${expr})`
    if (rule.no_resolve) expr = `${expr} [no-resolve]`
  } else if (hasStructured) {
    expr = describeRuleMatch(rule)
  } else if (rule.condition) {
    expr = describeRuleCondition(rule.condition)
    if (rule.invert) expr = `NOT(${expr})`
    if (rule.no_resolve) expr = `${expr} [no-resolve]`
  } else {
    expr = describeRuleMatch(rule)
  }

  const action = rule.action ?? 'route'
  if (action === 'sub_rule') {
    return `${expr} -> SUB-RULE(${rule.sub_rule || '?'})`
  }
  if (action !== 'route') {
    return `${expr} [${action.toUpperCase().replace(/_/g, '-')}]`
  }
  return expr
}

export function applyLocalProxyPreset(
  config: LocalProxyConfig,
  preset: ProxyPresetMode,
): LocalProxyConfig {
  const defaultGroup = config.groups[0]?.name || 'PROXY'
  switch (preset) {
    case 'bypass_cn':
      return {
        ...config,
        mode: 'smart_rule',
        presetMode: 'bypass_cn',
        finalTarget: defaultGroup,
        presets: {
          ...config.presets,
          cnDirect: true,
          overseasProxy: true,
        },
      }
    case 'gfw_list':
      return {
        ...config,
        mode: 'smart_rule',
        presetMode: 'gfw_list',
        finalTarget: 'DIRECT',
        presets: {
          ...config.presets,
          cnDirect: false,
          overseasProxy: false,
        },
      }
    case 'global':
      return {
        ...config,
        mode: 'global_proxy',
        presetMode: 'global',
        finalTarget: defaultGroup,
      }
    case 'mesh_only':
      return {
        ...config,
        mode: 'mesh_only',
        presetMode: 'mesh_only',
        finalTarget: 'DIRECT',
      }
    case 'custom':
      return {
        ...config,
        presetMode: 'custom',
      }
  }
}

export const DEFAULT_EXCLUDE_REGEX = '免费|试用|过期|剩余|流量|官网|重置'

const LAN_BYPASS_CIDRS = [
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
]

export const CURRENT_LOCAL_PROXY_SCHEMA_VERSION = 3

export function defaultLocalProxyConfig(): LocalProxyConfig {
  return {
    schemaVersion: CURRENT_LOCAL_PROXY_SCHEMA_VERSION,
    enabled: false,
    mode: 'smart_rule',
    presetMode: 'bypass_cn',
    finalTarget: 'PROXY',
    subscriptions: [],
    manualNodes: [],
    groups: [
      {
        name: 'PROXY',
        kind: 'select',
        candidates: ['自动选择'],
        latencyThresholdMs: 200,
        regionPriority: ['HK', 'TW', 'JP'],
      },
      {
        name: '自动选择',
        kind: 'url_test',
        candidates: [],
        latencyThresholdMs: 200,
        regionPriority: ['HK', 'TW', 'JP'],
      },
    ],
    overrideRules: [],
    rules: [],
    presets: {
      cnDirect: true,
      overseasProxy: true,
      adReject: true,
    },
    dns: {
      mode: 'real_ip',
      upstreamStrategy: 'race',
      domesticServer: '223.5.5.5\n119.29.29.29',
      remoteServer: 'https://dns.google/dns-query\nhttps://1.1.1.1/dns-query',
      fakeipV4Range: '198.18.0.0/15',
      fakeipV6Range: 'fc00:f853:ccd:e793::/64',
      fakeipTtlSecs: 5,
      hijackPort53: true,
      snifferEnabled: true,
      reverseMapping: true,
    },
    probe: {
      url: 'https://www.gstatic.com/generate_204',
      intervalSec: 300,
      latencyThresholdMs: 200,
      toleranceMs: 0,
    },
    network: {
      enableIpv6: true,
      enableUdp: true,
      allowInsecure: false,
      tunEnabled: true,
      tunMtu: 9000,
      customBypassCidrs: [],
    },
    inbound: {
      enabled: false,
      port: 7890,
      allowLan: false,
      username: '',
      password: '',
      systemHttpProxy: true,
    },
    bypassLan: true,
    perAppEnabled: true,
    disallowedApplications: [],
    selectedTargets: {},
  }
}

export function normalizeLocalProxyConfig(parsed?: Partial<LocalProxyConfig> | null): LocalProxyConfig {
  const base = defaultLocalProxyConfig()
  if (!parsed || typeof parsed !== 'object') return base
  const prevVersion = Number(parsed.schemaVersion ?? 1)
  const rawMtu = Number(parsed.network?.tunMtu)
  // One-time migration from legacy default MTU 1400 -> 9000 (pure-proxy TUN matches ClashMetaForAndroid;
  // dual-plane Mesh automatically caps to <= 1300 in mobile_vpn.ts).
  const migratedMtu = prevVersion < 2 && rawMtu === 1400 ? 9000 : rawMtu
  const tunMtu = Number.isFinite(migratedMtu) ? Math.max(1280, Math.min(9000, Math.round(migratedMtu))) : base.network.tunMtu
  // One-time v2 -> v3 migration: upgrade legacy default single-server fallback DNS (`223.5.5.5`)
  // to low-latency race mode (`local` + `223.5.5.5` + `119.29.29.29`), leaving custom configs intact.
  const rawDomesticDns = String(parsed.dns?.domesticServer ?? base.dns.domesticServer).trim()
  const isLegacyDefaultFallbackDns =
    prevVersion < 3 && parsed.dns?.upstreamStrategy === 'fallback' && rawDomesticDns === '223.5.5.5'
  const migratedUpstreamStrategy: LocalDnsUpstreamStrategy = isLegacyDefaultFallbackDns
    ? 'race'
    : parsed.dns?.upstreamStrategy === 'fallback'
      ? 'fallback'
      : 'race'
  const migratedDomesticDns = isLegacyDefaultFallbackDns ? base.dns.domesticServer : (parsed.dns?.domesticServer ?? base.dns.domesticServer)
  const rawInboundPort = Number(parsed.inbound?.port)
  const inboundPort = Number.isFinite(rawInboundPort)
    ? Math.max(1024, Math.min(65535, Math.round(rawInboundPort)))
    : base.inbound.port
  return {
    ...base,
    ...parsed,
    schemaVersion: CURRENT_LOCAL_PROXY_SCHEMA_VERSION,
    presets: { ...base.presets, ...(parsed.presets ?? {}) },
    dns: {
      ...base.dns,
      ...(parsed.dns ?? {}),
      domesticServer: migratedDomesticDns,
      upstreamStrategy: migratedUpstreamStrategy,
      fakeipTtlSecs: Math.max(1, Math.min(300, Number(parsed.dns?.fakeipTtlSecs ?? base.dns.fakeipTtlSecs) || 5)),
    },
    probe: {
      ...base.probe,
      ...(parsed.probe ?? {}),
      intervalSec: Math.max(30, Math.min(3600, Number(parsed.probe?.intervalSec ?? base.probe.intervalSec) || 300)),
      latencyThresholdMs: Math.max(50, Math.min(5000, Number(parsed.probe?.latencyThresholdMs ?? base.probe.latencyThresholdMs) || 200)),
      toleranceMs: Math.max(0, Math.min(2000, Number(parsed.probe?.toleranceMs ?? base.probe.toleranceMs) || 0)),
    },
    network: {
      ...base.network,
      ...(parsed.network ?? {}),
      tunEnabled: parsed.network?.tunEnabled ?? base.network.tunEnabled,
      tunMtu,
      customBypassCidrs: Array.isArray(parsed.network?.customBypassCidrs)
        ? parsed.network!.customBypassCidrs.map(s => String(s).trim()).filter(Boolean)
        : [],
    },
    inbound: {
      enabled: Boolean(parsed.inbound?.enabled),
      port: inboundPort,
      allowLan: Boolean(parsed.inbound?.allowLan),
      username: String(parsed.inbound?.username ?? '').trim(),
      password: String(parsed.inbound?.password ?? ''),
      systemHttpProxy: parsed.inbound?.systemHttpProxy ?? true,
    },
    perAppEnabled: parsed.perAppEnabled ?? true,
    subscriptions: Array.isArray(parsed.subscriptions) ? parsed.subscriptions : [],
    manualNodes: Array.isArray(parsed.manualNodes) ? parsed.manualNodes : [],
    groups: Array.isArray(parsed.groups) && parsed.groups.length > 0 ? parsed.groups : base.groups,
    overrideRules: Array.isArray(parsed.overrideRules) ? parsed.overrideRules : [],
    rules: Array.isArray(parsed.rules) ? parsed.rules : [],
    presetMode: parsed.presetMode ?? base.presetMode,
    finalTarget: parsed.finalTarget ?? base.finalTarget,
    disallowedApplications: Array.isArray(parsed.disallowedApplications) ? parsed.disallowedApplications : [],
    selectedTargets: parsed.selectedTargets && typeof parsed.selectedTargets === 'object' ? parsed.selectedTargets : {},
  }
}

export function hasStoredLocalProxyConfig(): boolean {
  try {
    return localStorage.getItem(LOCAL_PROXY_STORAGE_KEY) !== null
  } catch {
    return false
  }
}

export function readStoredLocalProxySchemaVersion(): number {
  try {
    const raw = localStorage.getItem(LOCAL_PROXY_STORAGE_KEY)
    if (!raw) return CURRENT_LOCAL_PROXY_SCHEMA_VERSION
    const parsed = JSON.parse(raw) as Partial<LocalProxyConfig> | null
    const ver = Number(parsed?.schemaVersion ?? 1)
    return Number.isFinite(ver) ? ver : 1
  } catch {
    return CURRENT_LOCAL_PROXY_SCHEMA_VERSION
  }
}

export function loadLocalProxyConfig(): LocalProxyConfig {
  try {
    const raw = localStorage.getItem(LOCAL_PROXY_STORAGE_KEY)
    if (!raw) return defaultLocalProxyConfig()
    return normalizeLocalProxyConfig(JSON.parse(raw) as Partial<LocalProxyConfig>)
  } catch {
    return defaultLocalProxyConfig()
  }
}

export function saveLocalProxyConfig(config: LocalProxyConfig): void {
  try {
    localStorage.setItem(LOCAL_PROXY_STORAGE_KEY, JSON.stringify(config))
  } catch {
    // Ignore quota or storage unavailability errors.
  }
}

let latestHostProxySnapshot: DeviceProxyHostSnapshot | null = null

export function setLatestHostProxySnapshot(snapshot: DeviceProxyHostSnapshot | null): void {
  latestHostProxySnapshot = snapshot
}

export function getLatestHostProxySnapshot(): DeviceProxyHostSnapshot | null {
  return latestHostProxySnapshot
}

function clampTunMtu(raw: number | null | undefined): number {
  const num = Number(raw)
  if (!Number.isFinite(num) || num <= 0) return 9000
  return Math.max(1280, Math.min(9000, Math.round(num)))
}

export function computeMobileProxyHintsLocal(
  policy: ProxyPolicyBundle,
  hasMeshInstance: boolean,
): MobileProxyHints {
  const configuredMtu = clampTunMtu(policy.tun_mtu)
  const desiredMtu = hasMeshInstance ? Math.min(configuredMtu, 1300) : configuredMtu
  const inbound = policy.local_inbound ?? {
    mixed_enabled: false,
    mixed_port: 7890,
    allow_lan: false,
    auth_username: '',
    auth_password: '',
  }
  const hasInboundAuth = Boolean(inbound.auth_username || inbound.auth_password)
  const systemHttpProxyEnabled = Boolean(policy.enabled && inbound.system_http_proxy === true && !hasInboundAuth)
  const mixedEnabled = Boolean(inbound.mixed_enabled || systemHttpProxyEnabled)
  const allowLan = inbound.mixed_enabled ? Boolean(inbound.allow_lan) : false
  const mixedPort = inbound.mixed_port > 0 ? inbound.mixed_port : 7890

  return {
    enabled: Boolean(policy.enabled),
    desired_mtu: desiredMtu,
    system_http_proxy_enabled: systemHttpProxyEnabled,
    mixed_enabled: mixedEnabled,
    mixed_port: mixedPort,
    allow_lan: allowLan,
    has_inbound_auth: hasInboundAuth,
    bypass_lan: policy.bypass_lan ?? true,
    disallowed_applications: Array.isArray(policy.disallowed_applications)
      ? [...policy.disallowed_applications]
      : [],
  }
}

export function getEffectiveMobileProxyHintsFromHost(hasMeshInstance: boolean): {
  hints: MobileProxyHints
  configuredMtu: number
  desiredRevision: string
  fromHost: boolean
} {
  if (latestHostProxySnapshot) {
    const hostHints = latestHostProxySnapshot.mobile_hints
    const configuredMtu = clampTunMtu(
      latestHostProxySnapshot.effective_policy?.tun_mtu ?? hostHints?.desired_mtu ?? 9000,
    )
    const desiredMtu = hasMeshInstance ? Math.min(configuredMtu, 1300) : configuredMtu
    const fallbackHints = computeMobileProxyHintsLocal(
      latestHostProxySnapshot.effective_policy,
      hasMeshInstance,
    )
    const mergedHints: MobileProxyHints = hostHints
      ? {
          ...fallbackHints,
          ...hostHints,
          desired_mtu: desiredMtu,
          disallowed_applications: Array.isArray(hostHints.disallowed_applications)
            ? [...hostHints.disallowed_applications]
            : fallbackHints.disallowed_applications,
        }
      : fallbackHints
    return {
      hints: mergedHints,
      configuredMtu,
      desiredRevision: latestHostProxySnapshot.desired_effective_revision_sha256 || '',
      fromHost: true,
    }
  }

  const fallbackConfig = loadLocalProxyConfig()
  const fallbackBundle = compileLocalProxyBundle(fallbackConfig)
  const configuredMtu = clampTunMtu(fallbackBundle.tun_mtu)
  return {
    hints: computeMobileProxyHintsLocal(fallbackBundle, hasMeshInstance),
    configuredMtu,
    desiredRevision: '',
    fromHost: false,
  }
}

export function buildLocalProxyInstanceConfig(): NetworkTypes.NetworkConfig {
  const base = NetworkTypes.DEFAULT_NETWORK_CONFIG()
  return {
    ...base,
    instance_id: LOCAL_PROXY_INSTANCE_ID,
    network_name: LOCAL_PROXY_NETWORK_NAME,
    network_secret: 'vela-local-proxy-standalone',
    dhcp: false,
    virtual_ipv4: '172.19.0.1',
    network_length: 30,
    networking_method: NetworkTypes.NetworkingMethod.Standalone,
    peer_urls: [],
    listener_urls: [],
    disable_p2p: true,
    disable_udp_hole_punching: true,
    enable_manual_routes: true,
    routes: ['0.0.0.0/0'],
    prefer_ipv6: true,
    no_tun: false,
  }
}

export function collectEnabledEndpoints(config: LocalProxyConfig): LocalProxyEndpoint[] {
  const out: LocalProxyEndpoint[] = []
  const seen = new Set<string>()
  for (const sub of config.subscriptions) {
    if (!sub.enabled) continue
    for (const ep of sub.endpoints) {
      if (!ep.enabled) continue
      const id = ep.id.startsWith('sub:') ? ep.id : `sub:${sub.id}:${ep.id || out.length}`
      if (seen.has(id)) continue
      seen.add(id)
      out.push({ ...ep, id })
    }
  }
  for (const ep of config.manualNodes) {
    if (!ep.enabled) continue
    const id = ep.id.startsWith('manual:') ? ep.id : `manual:${ep.id || out.length}`
    if (seen.has(id)) continue
    seen.add(id)
    out.push({ ...ep, id })
  }
  return out
}

export function protocolBadge(ep?: LocalProxyEndpoint): string {
  const proto = ep?.external?.protocol?.protocol
  switch (proto) {
    case 'vless':
      return 'VLESS'
    case 'trojan':
      return 'Trojan'
    case 'shadowsocks':
      return 'SS'
    case 'vmess':
      return 'VMess'
    case 'hysteria2':
      return 'Hy2'
    case 'tuic':
      return 'TUIC'
    default:
      return ep?.kind === 'vela_native' ? 'Vela' : 'Proxy'
  }
}

export function inferRegion(name: string): string {
  const upper = name.toUpperCase()
  if (name.includes('香港') || upper.includes('HK') || upper.includes('HONG KONG')) return 'HK'
  if (name.includes('台湾') || name.includes('台灣') || upper.includes('TW') || upper.includes('TAIWAN')) return 'TW'
  if (name.includes('日本') || upper.includes('JP') || upper.includes('TOKYO') || upper.includes('OSAKA')) return 'JP'
  if (name.includes('新加坡') || name.includes('狮城') || upper.includes('SG') || upper.includes('SINGAPORE')) return 'SG'
  if (name.includes('美国') || name.includes('美國') || upper.includes('US') || upper.includes('USA')) return 'US'
  if (name.includes('韩国') || upper.includes('KR') || upper.includes('SEOUL')) return 'KR'
  if (name.includes('德国') || upper.includes('DE') || upper.includes('FRANKFURT')) return 'DE'
  if (name.includes('英国') || upper.includes('UK') || upper.includes('LONDON')) return 'GB'
  if (name.includes('法国') || upper.includes('FR') || upper.includes('PARIS')) return 'FR'
  if (name.includes('加拿大') || upper.includes('CANADA')) return 'CA'
  if (name.includes('澳大利亚') || name.includes('澳洲') || upper.includes('AUSTRALIA')) return 'AU'
  return ''
}

function safeDecodeUriComponent(raw: string): string {
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

function parseDnsUpstreamSpec(tag: string, raw: string, detour?: string) {
  const value = raw.trim()
  if (value.startsWith('https://')) {
    try {
      const u = new URL(value)
      return {
        type: 'https',
        tag,
        server: u.hostname.replace(/^\[|\]$/g, ''),
        server_port: u.port ? Number(u.port) : 443,
        path: u.pathname || '/dns-query',
        ...(detour ? { detour } : {}),
        domain_resolver: 'direct-dns',
      }
    } catch {
      // Fallback below
    }
  }
  if (value.startsWith('tls://')) {
    try {
      const u = parseAuthorityUrl(value)
      return {
        type: 'tls',
        tag,
        server: u.hostname.replace(/^\[|\]$/g, ''),
        server_port: u.port ? Number(u.port) : 853,
        ...(detour ? { detour } : {}),
        domain_resolver: 'direct-dns',
      }
    } catch {
      // Fallback below
    }
  }
  if (!value || value === 'local' || value === 'system') {
    return { type: 'local', tag }
  }
  const hostPort = value.replace(/^udp:\/\//i, '')
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(hostPort)
  if (bracketed) {
    const port = bracketed[2] ? Number(bracketed[2]) : 53
    return {
      type: 'udp',
      tag,
      server: bracketed[1],
      server_port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : 53,
      ...(detour ? { detour } : {}),
    }
  }
  const lastColon = hostPort.lastIndexOf(':')
  const hasPort = lastColon > 0 && !hostPort.endsWith(']') && hostPort.indexOf(':') === lastColon
  const server = hasPort ? hostPort.slice(0, lastColon) : hostPort.replace(/^\[|\]$/g, '')
  const server_port = hasPort ? Number(hostPort.slice(lastColon + 1)) || 53 : 53
  return {
    type: 'udp',
    tag,
    server,
    server_port,
    ...(detour ? { detour } : {}),
  }
}

export function parseDnsUpstreamList(raw: string, fallback = '223.5.5.5'): string[] {
  const seen = new Set<string>()
  const list: string[] = []
  for (const part of raw.split(/[\r\n,;]+/)) {
    const trimmed = part.trim()
    if (!trimmed || seen.has(trimmed)) continue
    seen.add(trimmed)
    list.push(trimmed)
  }
  return list.length > 0 ? list : [fallback]
}

export function toggleDnsUpstreamInText(raw: string, value: string): string {
  const seen = new Set<string>()
  const list: string[] = []
  for (const part of raw.split(/[\r\n,;]+/)) {
    const trimmed = part.trim()
    if (!trimmed || seen.has(trimmed)) continue
    seen.add(trimmed)
    list.push(trimmed)
  }
  const idx = list.indexOf(value)
  if (idx >= 0) {
    if (list.length > 1) list.splice(idx, 1)
  } else {
    list.push(value)
  }
  return list.join('\n')
}

function buildDnsUpstreamSpecs(
  tag: string,
  raw: string,
  fallback: string,
  strategy: LocalDnsUpstreamStrategy,
  detour?: string,
  includeLocalInPlaintextDirect = false,
): Array<Record<string, unknown>> {
  const list = parseDnsUpstreamList(raw, fallback)
  const hasExplicitLocal = list.some(e => {
    const low = e.toLowerCase()
    return low === 'local' || low === 'system'
  })
  const hasEncrypted = list.some(e => {
    const low = e.toLowerCase()
    return low.startsWith('https://') || low.startsWith('tls://')
  })
  const effectiveList =
    includeLocalInPlaintextDirect && !detour && !hasExplicitLocal && !hasEncrypted
      ? ['local', ...list]
      : list
  if (effectiveList.length === 1) {
    return [parseDnsUpstreamSpec(tag, effectiveList[0], detour)]
  }
  const memberTags = effectiveList.map((_, idx) => `${tag}-${idx}`)
  return [
    ...effectiveList.map((entry, idx) => parseDnsUpstreamSpec(memberTags[idx], entry, detour)),
    {
      type: 'group',
      tag,
      servers: memberTags,
      strategy,
    },
  ]
}

export interface CompileLocalProxyBundleOptions {
  /** Ensure loopback mixed HTTP/SOCKS5 inbound is listening on Android so VpnService.setHttpProxy can connect. */
  enableAndroidSystemHttpProxy?: boolean
  /** Override TUN capture flag when compiling a policy bundle. */
  tunEnabled?: boolean
}

export function compileLocalProxyBundle(
  config: LocalProxyConfig,
  options?: CompileLocalProxyBundleOptions,
): ProxyPolicyBundle {
  const normalized = normalizeLocalProxyConfig(config)
  const endpoints = collectEnabledEndpoints(normalized).map(ep => {
    if (!ep.external) return ep
    return {
      ...ep,
      external: {
        ...ep.external,
        udp: normalized.network.enableUdp ? ep.external.udp : false,
        transport: {
          ...ep.external.transport,
          skip_cert_verify: normalized.network.allowInsecure ? true : Boolean(ep.external.transport.skip_cert_verify),
        },
      },
    }
  })
  const endpointIds = endpoints.map(ep => ep.id)
  const groupNames = new Set(normalized.groups.map(g => g.name))

  const compiledGroups = normalized.groups.map(group => {
    const explicit = group.candidates.filter(c => groupNames.has(c) || endpointIds.includes(c) || c === 'DIRECT' || c === 'REJECT')
    const mergedCandidates =
      group.kind === 'select'
        ? Array.from(new Set([...explicit, ...endpointIds, 'DIRECT']))
        : explicit.length > 0
          ? explicit
          : endpointIds
    return {
      name: group.name,
      kind: group.kind,
      candidates: mergedCandidates,
      default_target: normalized.selectedTargets[group.name] ?? undefined,
      probe_url: normalized.probe.url.trim() || 'https://www.gstatic.com/generate_204',
      probe_interval_secs: normalized.probe.intervalSec,
      latency_threshold_ms: group.latencyThresholdMs || normalized.probe.latencyThresholdMs || 200,
      tolerance_ms: normalized.probe.toleranceMs,
      region_priority: group.regionPriority,
    }
  })

  const compiledOverrideRules: RuleSpec[] = []
  const compiledRules: RuleSpec[] = []
  const requiredRuleSetTags = new Set<string>()
  const directDnsDomains = new Set<string>()
  const directDnsSuffixes = new Set<string>(['lan', 'local', 'home.arpa', 'cn'])
  const directDnsKeywords = new Set<string>()
  const directDnsRuleSets = new Set<string>(['geosite-cn'])

  const compileLocalRule = (rule: LocalProxyRule): RuleSpec | null => {
    if (!rule.enabled || !rule.value.trim()) return null
    const values = rule.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean)
    if (!values.length) return null
    const target = rule.target || 'PROXY'
    const spec: RuleSpec = {
      id: rule.id,
      name: rule.name || rule.value,
      enabled: true,
      target,
      ...(rule.invert ? { invert: true } : {}),
      ...(rule.noResolve ? { no_resolve: true } : {}),
    }
    switch (rule.matchType) {
      case 'domain':
        spec.domain = values
        break
      case 'domain_keyword':
        spec.domain_keyword = values
        break
      case 'domain_regex':
        spec.domain_regex = [rule.value.trim()]
        break
      case 'ip_cidr':
        spec.ip_cidr = values
        break
      case 'src_ip_cidr':
        spec.src_ip_cidr = values
        break
      case 'dst_port':
        spec.dst_port = values
        break
      case 'network':
        spec.network = values.map(v => v.toLowerCase())
        break
      case 'rule_set':
        spec.rule_set = values
        values.forEach(tag => requiredRuleSetTags.add(tag))
        break
      case 'process_name':
        spec.process_name = values
        break
      case 'app_package':
        spec.app_package = values
        break
      case 'domain_suffix':
      default:
        spec.domain_suffix = values
        break
    }
    // Single source of truth: automatically mirror all DIRECT domain rules into dns.rules
    // so direct traffic never leaks through remote proxy DoH and receives domestic CDN IPs.
    if (target.toUpperCase() === 'DIRECT' && !rule.invert) {
      if (rule.matchType === 'domain') values.forEach(v => directDnsDomains.add(v))
      else if (rule.matchType === 'domain_suffix') values.forEach(v => directDnsSuffixes.add(v))
      else if (rule.matchType === 'domain_keyword') values.forEach(v => directDnsKeywords.add(v))
      else if (rule.matchType === 'rule_set') values.forEach(v => directDnsRuleSets.add(v))
    }
    return spec
  }

  for (const rule of normalized.overrideRules ?? []) {
    const compiled = compileLocalRule(rule)
    if (compiled) compiledOverrideRules.push(compiled)
  }
  for (const rule of normalized.rules) {
    const compiled = compileLocalRule(rule)
    if (compiled) compiledRules.push(compiled)
  }
  for (const sub of normalized.subscriptions) {
    if (!sub.enabled || !Array.isArray(sub.rules)) continue
    for (const rule of sub.rules) {
      const compiled = compileLocalRule(rule)
      if (compiled) compiledRules.push(compiled)
    }
  }

  const defaultGroupName = compiledGroups[0]?.name ?? 'PROXY'
  const effectivePreset = normalized.presetMode ?? 'bypass_cn'

  if (normalized.presets.adReject) {
    requiredRuleSetTags.add('ad-reject')
    compiledRules.push({
      id: 'preset-ad-reject',
      name: '广告拦截',
      enabled: true,
      rule_set: ['ad-reject'],
      action: 'reject',
      target: 'REJECT',
    })
  }
  if (effectivePreset === 'gfw_list') {
    requiredRuleSetTags.add('geosite-geolocation-!cn')
    compiledRules.push({
      id: 'preset-private-ip',
      name: '私网直连',
      enabled: true,
      ip_is_private: true,
      target: 'DIRECT',
    })
    compiledRules.push({
      id: 'preset-proxy-overseas',
      name: '命中列表代理',
      enabled: true,
      rule_set: ['geosite-geolocation-!cn'],
      target: defaultGroupName,
    })
  } else {
    if (normalized.presets.cnDirect) {
      requiredRuleSetTags.add('geosite-private')
      requiredRuleSetTags.add('geosite-cn')
      requiredRuleSetTags.add('geoip-cn')
      directDnsRuleSets.add('geosite-private')
      directDnsRuleSets.add('geosite-cn')
      const cnPresetSuffixes = [
        'cn',
        'qq.com',
        'weixin.qq.com',
        'wechat.com',
        'bilibili.com',
        'bilivideo.com',
        'hdslb.com',
        'taobao.com',
        'tmall.com',
        'alicdn.com',
        'jd.com',
        'baidu.com',
        'bdstatic.com',
        'aliyun.com',
        '163.com',
        '126.net',
        'zhihu.com',
        'douyin.com',
        'bytedance.com',
        'ipip.net',
        'mi.com',
        'xiaomi.com',
        'vivo.com',
        'huawei.com',
      ]
      cnPresetSuffixes.forEach(s => directDnsSuffixes.add(s))
      compiledRules.push(
        {
          id: 'preset-private-direct',
          name: '私网域名直连',
          enabled: true,
          rule_set: ['geosite-private'],
          target: 'DIRECT',
        },
        {
          id: 'preset-cn-geosite-direct',
          name: '国内域名直连',
          enabled: true,
          rule_set: ['geosite-cn'],
          target: 'DIRECT',
        },
        {
          id: 'preset-cn-direct',
          name: '国内直连',
          enabled: true,
          domain_suffix: cnPresetSuffixes,
          target: 'DIRECT',
        },
        {
          id: 'preset-cn-geoip-direct',
          name: '国内 IP 直连',
          enabled: true,
          rule_set: ['geoip-cn'],
          no_resolve: true,
          target: 'DIRECT',
        },
      )
    }
    if (normalized.presets.overseasProxy) {
      compiledRules.push({
        id: 'preset-overseas-proxy',
        name: '海外代理',
        enabled: true,
        condition: { type: 'match_all' },
        target: defaultGroupName,
      })
    }
  }

  const builtinRuleSets = defaultBuiltinRuleSets()
  const compiledRuleSets = builtinRuleSets.filter(rs => requiredRuleSetTags.has(rs.tag))

  const dnsServers = [
    { type: 'magic_dns', tag: 'magic-dns', accept_search_domain: true },
    ...buildDnsUpstreamSpecs(
      'direct-dns',
      normalized.dns.domesticServer,
      '223.5.5.5',
      normalized.dns.upstreamStrategy,
      undefined,
      true,
    ),
    ...buildDnsUpstreamSpecs(
      'remote-dns',
      normalized.dns.remoteServer,
      'https://dns.google/dns-query',
      normalized.dns.upstreamStrategy,
      defaultGroupName,
    ),
    {
      type: 'fake_ip',
      tag: 'fakeip',
      inet4_range: normalized.dns.fakeipV4Range.trim() || '198.18.0.0/15',
      inet6_range: normalized.dns.fakeipV6Range.trim() || 'fc00:f853:ccd:e793::/64',
      ttl_secs: normalized.dns.fakeipTtlSecs,
    },
    { type: 'reject', tag: 'reject' },
  ]

  const dnsRules: DnsRuleSpec[] = [
    {
      id: 'local-direct-cn',
      domains: Array.from(directDnsDomains),
      domain_suffixes: Array.from(directDnsSuffixes),
      domain_keywords: Array.from(directDnsKeywords),
      rule_sets: Array.from(directDnsRuleSets),
      query_types: [],
      action: 'route',
      server: 'direct-dns',
      expect_response_cidrs: [],
      expect_response_rule_sets: [],
    },
  ]
  if (normalized.presets.adReject) {
    dnsRules.push({
      id: 'local-ad-reject',
      domains: [],
      domain_suffixes: [],
      domain_keywords: [],
      rule_sets: ['ad-reject'],
      query_types: [],
      action: 'reject',
      expect_response_cidrs: [],
      expect_response_rule_sets: [],
    })
  }
  if (normalized.dns.mode === 'fake_ip') {
    dnsRules.push({
      id: 'local-fakeip',
      domains: [],
      domain_suffixes: [],
      domain_keywords: [],
      rule_sets: [],
      query_types: ['A', 'AAAA'],
      action: 'route',
      server: 'fakeip',
      expect_response_cidrs: [],
      expect_response_rule_sets: [],
    })
  }

  const bypassCidrs = Array.from(
    new Set([
      ...(normalized.bypassLan ? LAN_BYPASS_CIDRS : []),
      ...normalized.network.customBypassCidrs,
      ...(!normalized.network.enableIpv6 ? ['::/0'] : []),
    ]),
  )

  const hasInboundAuth = Boolean(normalized.inbound.username || normalized.inbound.password)
  const autoLoopbackSystemProxy = Boolean(
    options?.enableAndroidSystemHttpProxy && normalized.inbound.systemHttpProxy && !hasInboundAuth,
  )
  const effectiveFinalTarget =
    normalized.finalTarget?.trim() ||
    (effectivePreset === 'gfw_list' || normalized.mode === 'mesh_only'
      ? 'DIRECT'
      : defaultGroupName)

  return {
    enabled: normalized.enabled,
    mode: normalized.mode,
    preset_mode: effectivePreset,
    default_group: defaultGroupName,
    final_target: effectiveFinalTarget,
    endpoints,
    groups: compiledGroups,
    rule_sets: compiledRuleSets,
    override_rules: compiledOverrideRules,
    rules: compiledRules,
    sub_rules: {},
    subscriptions: [],
    dns: {
      enabled: true,
      mode: normalized.dns.mode,
      hijack_port_53: normalized.dns.hijackPort53,
      reverse_mapping: normalized.dns.reverseMapping,
      store_fakeip: normalized.dns.mode === 'fake_ip',
      servers: dnsServers,
      rules: dnsRules,
      final_server: 'remote-dns',
      default_domain_resolver: 'direct-dns',
      fake_ip_filter: defaultFakeIpFilter(),
    },
    disallowed_applications: normalized.perAppEnabled
      ? normalized.disallowedApplications.map(s => s.trim()).filter(Boolean)
      : [],
    direct_bypass_cidrs: bypassCidrs,
    sniffer_enabled: normalized.dns.snifferEnabled,
    tun_enabled: options?.tunEnabled ?? normalized.network.tunEnabled,
    tun_mtu: normalized.network.tunMtu,
    bypass_lan: normalized.bypassLan,
    local_inbound: {
      mixed_enabled: normalized.inbound.enabled || autoLoopbackSystemProxy,
      mixed_port: normalized.inbound.port,
      allow_lan: normalized.inbound.enabled ? normalized.inbound.allowLan : false,
      auth_username: normalized.inbound.username,
      auth_password: normalized.inbound.password,
      system_http_proxy: normalized.inbound.systemHttpProxy,
    },
  }
}

export function buildLocalProxyBaseline(
  config: LocalProxyConfig,
  options?: CompileLocalProxyBundleOptions,
): LocalProxyBaseline {
  const normalized = normalizeLocalProxyConfig(config)
  return {
    policy: compileLocalProxyBundle(normalized, options),
    selected_group_targets: { ...normalized.selectedTargets },
    mode_override: normalized.mode,
    source: 'gui',
    updated_unix_ms: Date.now(),
  }
}

function decodeBase64Utf8(raw: string): string | null {
  const cleaned = raw.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
  const padded = cleaned + '='.repeat((4 - (cleaned.length % 4)) % 4)
  try {
    const binary = atob(padded)
    const bytes = Uint8Array.from(binary, ch => ch.charCodeAt(0))
    return new TextDecoder().decode(bytes)
  } catch {
    return null
  }
}

export function parseSingleShareUri(rawUri: string): LocalProxyEndpoint | null {
  const trimmed = rawUri.trim()
  if (!trimmed || trimmed.startsWith('#')) return null

  if (/^vmess:\/\//i.test(trimmed)) {
    const decoded = decodeBase64Utf8(trimmed.slice(8))
    if (!decoded) return null
    try {
      const json = JSON.parse(decoded) as Record<string, unknown>
      const server = String(json.add ?? '').trim()
      if (!server) return null
      const port = Number(json.port ?? 443) || 443
      const name = String(json.ps ?? '').trim() || `${server}:${port}`
      return {
        id: `vmess-${server}-${port}-${Math.random().toString(36).slice(2, 7)}`,
        name,
        kind: 'external',
        region: inferRegion(name),
        tags: ['vmess'],
        enabled: true,
        weight: 1,
        external: {
          server,
          port,
          udp: true,
          transport: {
            network: String(json.net ?? 'tcp'),
            tls: String(json.tls ?? '').toLowerCase() === 'tls',
            server_name: String(json.sni || json.host || '') || null,
            ws_path: String(json.path || '') || null,
          },
          protocol: {
            protocol: 'vmess',
            uuid: String(json.id ?? ''),
            alter_id: Number(json.aid ?? 0) || 0,
            security: String(json.scy ?? 'auto'),
          },
        },
      }
    } catch {
      return null
    }
  }

  let url: ReturnType<typeof parseAuthorityUrl>
  try {
    url = parseAuthorityUrl(trimmed)
  } catch {
    return null
  }

  const scheme = url.protocol.replace(/:$/, '').toLowerCase()
  const name = url.hash ? safeDecodeUriComponent(url.hash.slice(1)) : `${url.hostname}:${url.port || 443}`
  const q = url.searchParams
  const idSuffix = Math.random().toString(36).slice(2, 7)

  if (scheme === 'vless') {
    const security = q.get('security') ?? 'none'
    return {
      id: `vless-${url.hostname}-${url.port || 443}-${idSuffix}`,
      name,
      kind: 'external',
      region: inferRegion(name),
      tags: ['vless'],
      enabled: true,
      weight: 1,
      external: {
        server: url.hostname,
        port: Number(url.port) || 443,
        udp: true,
        transport: {
          network: q.get('type') ?? 'tcp',
          tls: security === 'tls' || security === 'reality',
          server_name: q.get('sni'),
          reality_public_key: q.get('pbk'),
          reality_short_id: q.get('sid'),
          fingerprint: q.get('fp'),
          ws_path: q.get('path'),
          grpc_service_name: q.get('serviceName'),
        },
        protocol: {
          protocol: 'vless',
          uuid: safeDecodeUriComponent(url.username),
          flow: q.get('flow') || null,
        },
      },
    }
  }

  if (scheme === 'trojan') {
    return {
      id: `trojan-${url.hostname}-${url.port || 443}-${idSuffix}`,
      name,
      kind: 'external',
      region: inferRegion(name),
      tags: ['trojan'],
      enabled: true,
      weight: 1,
      external: {
        server: url.hostname,
        port: Number(url.port) || 443,
        udp: true,
        transport: {
          network: q.get('type') ?? 'tcp',
          tls: true,
          server_name: q.get('sni'),
          skip_cert_verify: q.get('allowInsecure') === '1' || q.get('allowInsecure') === 'true',
          ws_path: q.get('path'),
        },
        protocol: {
          protocol: 'trojan',
          password: safeDecodeUriComponent(url.username),
        },
      },
    }
  }

  if (scheme === 'ss') {
    let method = ''
    let password = ''
    if (url.password) {
      method = safeDecodeUriComponent(url.username)
      password = safeDecodeUriComponent(url.password)
    } else {
      const decoded = decodeBase64Utf8(safeDecodeUriComponent(url.username))
      if (!decoded || !decoded.includes(':')) return null
      const idx = decoded.indexOf(':')
      method = decoded.slice(0, idx)
      password = decoded.slice(idx + 1)
    }
    return {
      id: `ss-${url.hostname}-${url.port || 8388}-${idSuffix}`,
      name,
      kind: 'external',
      region: inferRegion(name),
      tags: ['shadowsocks'],
      enabled: true,
      weight: 1,
      external: {
        server: url.hostname,
        port: Number(url.port) || 8388,
        udp: true,
        transport: { network: 'tcp', tls: false },
        protocol: { protocol: 'shadowsocks', method, password },
      },
    }
  }

  if (scheme === 'hysteria2' || scheme === 'hy2') {
    return {
      id: `hy2-${url.hostname}-${url.port || 443}-${idSuffix}`,
      name,
      kind: 'external',
      region: inferRegion(name),
      tags: ['hysteria2'],
      enabled: true,
      weight: 1,
      external: {
        server: url.hostname,
        port: Number(url.port) || 443,
        udp: true,
        transport: {
          network: 'quic',
          tls: true,
          server_name: q.get('sni'),
          skip_cert_verify: q.get('insecure') === '1' || q.get('insecure') === 'true',
        },
        protocol: {
          protocol: 'hysteria2',
          password: safeDecodeUriComponent(url.username),
          obfs: q.get('obfs'),
          obfs_password: q.get('obfs-password'),
        },
      },
    }
  }

  if (scheme === 'tuic') {
    return {
      id: `tuic-${url.hostname}-${url.port || 443}-${idSuffix}`,
      name,
      kind: 'external',
      region: inferRegion(name),
      tags: ['tuic'],
      enabled: true,
      weight: 1,
      external: {
        server: url.hostname,
        port: Number(url.port) || 443,
        udp: true,
        transport: {
          network: 'quic',
          tls: true,
          server_name: q.get('sni'),
          skip_cert_verify: q.get('allow_insecure') === '1' || q.get('insecure') === '1',
        },
        protocol: {
          protocol: 'tuic',
          uuid: safeDecodeUriComponent(url.username),
          password: safeDecodeUriComponent(url.password),
          congestion_control: q.get('congestion_control'),
        },
      },
    }
  }

  return null
}

function parseSingboxJsonLocal(raw: string): LocalProxyEndpoint[] {
  const doc = JSON.parse(raw) as { outbounds?: Array<Record<string, unknown>> }
  if (!Array.isArray(doc.outbounds)) return []
  const out: LocalProxyEndpoint[] = []
  for (const item of doc.outbounds) {
    const kind = String(item.type ?? '')
    const server = String(item.server ?? '')
    const port = Number(item.server_port ?? 0)
    if (!server || !port) continue
    const name = String(item.tag ?? `${server}:${port}`)
    const tls = (item.tls ?? {}) as Record<string, unknown>
    const reality = (tls.reality ?? {}) as Record<string, unknown>
    const transportObj = (item.transport ?? {}) as Record<string, unknown>
    const transport: LocalTransportSpec = {
      network: String(transportObj.type ?? (kind === 'hysteria2' || kind === 'tuic' ? 'quic' : 'tcp')),
      tls: Boolean(tls.enabled || kind === 'trojan' || kind === 'hysteria2' || kind === 'tuic'),
      server_name: tls.server_name ? String(tls.server_name) : null,
      skip_cert_verify: Boolean(tls.insecure),
      reality_public_key: reality.public_key ? String(reality.public_key) : null,
      reality_short_id: reality.short_id ? String(reality.short_id) : null,
      ws_path: transportObj.path ? String(transportObj.path) : null,
      grpc_service_name: transportObj.service_name ? String(transportObj.service_name) : null,
    }
    let protocol: LocalProtocolSpec | null = null
    if (kind === 'vless') {
      protocol = { protocol: 'vless', uuid: String(item.uuid ?? ''), flow: item.flow ? String(item.flow) : null }
    } else if (kind === 'trojan') {
      protocol = { protocol: 'trojan', password: String(item.password ?? '') }
    } else if (kind === 'shadowsocks') {
      protocol = { protocol: 'shadowsocks', method: String(item.method ?? 'aes-128-gcm'), password: String(item.password ?? '') }
    } else if (kind === 'vmess') {
      protocol = { protocol: 'vmess', uuid: String(item.uuid ?? ''), alter_id: Number(item.alter_id ?? 0), security: String(item.security ?? 'auto') }
    } else if (kind === 'hysteria2') {
      protocol = { protocol: 'hysteria2', password: String(item.password ?? '') }
    } else if (kind === 'tuic') {
      protocol = { protocol: 'tuic', uuid: String(item.uuid ?? ''), password: String(item.password ?? ''), congestion_control: item.congestion_control ? String(item.congestion_control) : null }
    }
    if (!protocol) continue
    out.push({
      id: `sb-${out.length}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      kind: 'external',
      region: inferRegion(name),
      tags: [kind],
      enabled: true,
      weight: 1,
      external: { server, port, transport, protocol, udp: true },
    })
  }
  return out
}

function parseClashYamlLocal(raw: string): LocalProxyEndpoint[] {
  // Lightweight parser for standard Clash YAML `proxies:` entries (supports inline JSON objects `{name: ...}` and block `- name: ...`).
  const out: LocalProxyEndpoint[] = []
  const lines = raw.split(/\r?\n/)
  let inProxies = false
  let current: Record<string, string> | null = null

  const flush = () => {
    if (!current) return
    const type = (current.type || '').toLowerCase()
    const server = current.server || ''
    const port = Number(current.port || 0)
    const name = current.name || `${server}:${port}`
    if (!server || !port) {
      current = null
      return
    }
    let protocol: LocalProtocolSpec | null = null
    let tls = current.tls === 'true'
    let network = current.network || 'tcp'
    if (type === 'vless') {
      protocol = { protocol: 'vless', uuid: current.uuid || '', flow: current.flow || null }
    } else if (type === 'trojan') {
      tls = true
      protocol = { protocol: 'trojan', password: current.password || '' }
    } else if (type === 'ss' || type === 'shadowsocks') {
      protocol = { protocol: 'shadowsocks', method: current.cipher || 'aes-128-gcm', password: current.password || '' }
    } else if (type === 'vmess') {
      protocol = { protocol: 'vmess', uuid: current.uuid || '', alter_id: Number(current.alterId || 0), security: current.cipher || 'auto' }
    } else if (type === 'hysteria2') {
      tls = true
      network = 'quic'
      protocol = { protocol: 'hysteria2', password: current.password || '' }
    } else if (type === 'tuic') {
      tls = true
      network = 'quic'
      protocol = { protocol: 'tuic', uuid: current.uuid || '', password: current.password || '' }
    }
    if (protocol) {
      out.push({
        id: `clash-${out.length}-${Math.random().toString(36).slice(2, 6)}`,
        name,
        kind: 'external',
        region: inferRegion(name),
        tags: [type],
        enabled: true,
        weight: 1,
        external: {
          server,
          port,
          udp: current.udp !== 'false',
          transport: {
            network,
            tls,
            server_name: current.servername || current.sni || null,
            skip_cert_verify: current['skip-cert-verify'] === 'true',
          },
          protocol,
        },
      })
    }
    current = null
  }

  for (const line of lines) {
    if (/^\s*proxies\s*:\s*$/.test(line)) {
      inProxies = true
      continue
    }
    if (inProxies && /^\S/.test(line) && !/^\s*#/.test(line) && !/^-(?:\s|$)/.test(line)) {
      flush()
      inProxies = false
      continue
    }
    if (!inProxies) continue
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue

    // Inline flow mapping `- { name: ..., type: ... }`
    if (trimmed.startsWith('- {') && trimmed.endsWith('}')) {
      flush()
      const inner = trimmed.slice(3, -1)
      const map: Record<string, string> = {}
      for (const pair of inner.split(',')) {
        const idx = pair.indexOf(':')
        if (idx <= 0) continue
        const k = pair.slice(0, idx).trim()
        const v = pair.slice(idx + 1).trim().replace(/^["']|["']$/g, '')
        map[k] = v
      }
      current = map
      flush()
      continue
    }

    if (trimmed.startsWith('- ')) {
      flush()
      current = {}
      const rest = trimmed.slice(2)
      const idx = rest.indexOf(':')
      if (idx > 0) {
        current[rest.slice(0, idx).trim()] = rest.slice(idx + 1).trim().replace(/^["']|["']$/g, '')
      }
    } else if (current) {
      const idx = trimmed.indexOf(':')
      if (idx > 0) {
        const k = trimmed.slice(0, idx).trim()
        const v = trimmed.slice(idx + 1).trim().replace(/^["']|["']$/g, '')
        if (v) current[k] = v
      }
    }
  }
  flush()
  return out
}

export function parseLocalProxyTextFallback(
  raw: string,
  excludeRegex?: string,
): { detectedFormat: string; totalParsed: number; endpoints: LocalProxyEndpoint[]; rules: LocalProxyRule[] } {
  const trimmed = raw.trim()
  if (!trimmed) throw new Error('输入内容为空')

  let detectedFormat = 'uri'
  let parsed: LocalProxyEndpoint[] = []

  if (trimmed.startsWith('{')) {
    detectedFormat = 'sing-box'
    parsed = parseSingboxJsonLocal(trimmed)
  } else if (/^\s*proxies\s*:/m.test(trimmed)) {
    detectedFormat = 'clash'
    parsed = parseClashYamlLocal(trimmed)
  } else {
    const text = trimmed.includes('://') ? trimmed : (decodeBase64Utf8(trimmed) ?? trimmed)
    detectedFormat = trimmed.includes('://') ? 'uri' : 'base64'
    for (const line of text.split(/\r?\n/)) {
      const ep = parseSingleShareUri(line)
      if (ep) parsed.push(ep)
    }
  }

  const totalParsed = parsed.length
  let endpoints = parsed
  if (excludeRegex?.trim()) {
    try {
      const re = new RegExp(excludeRegex.trim(), 'i')
      endpoints = parsed.filter(ep => !re.test(ep.name))
    } catch {
      // Ignore invalid regex
    }
  }
  return { detectedFormat, totalParsed, endpoints, rules: [] }
}

export async function parseOrFetchLocalSubscription(
  input: string,
  excludeRegex?: string,
): Promise<{ detectedFormat: string; totalParsed: number; endpoints: LocalProxyEndpoint[]; rules: LocalProxyRule[] }> {
  const trimmed = input.trim()
  try {
    const res = await importLocalProxySubscription(trimmed, undefined, excludeRegex?.trim() || undefined)
    if (res && Array.isArray(res.endpoints)) {
      const rules: LocalProxyRule[] = Array.isArray(res.rules)
        ? res.rules
            .filter(r => r && r.value && r.match_type)
            .map((r, idx) => ({
              id: `sub-rule-${idx}`,
              name: `订阅规则 (${r.match_type} -> ${r.target})`,
              enabled: true,
              matchType: r.match_type as LocalRuleMatchType,
              value: r.value,
              target: r.target || 'PROXY',
            }))
        : []
      return {
        detectedFormat: res.detected_format,
        totalParsed: res.total_parsed,
        endpoints: res.endpoints as LocalProxyEndpoint[],
        rules,
      }
    }
  } catch (err) {
    // If input is an HTTP(S) URL, propagate native fetch error; for raw text, fall back to local TS parser.
    if (/^https?:\/\//i.test(trimmed)) {
      throw err
    }
  }
  return parseLocalProxyTextFallback(trimmed, excludeRegex)
}
