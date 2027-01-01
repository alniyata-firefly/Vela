import axios from 'axios'
import './http'

export type VelaRoutingMode = 'smart_rule' | 'global_proxy' | 'mesh_only'
export type VelaPresetMode = 'bypass_cn' | 'gfw_list' | 'global' | 'mesh_only' | 'custom'
export type VelaGroupKind = 'select' | 'url_test' | 'fallback' | 'load_balance'
export type VelaRuleAction =
  | 'route'
  | 'reject'
  | 'reject_drop'
  | 'hijack_dns'
  | 'sniff'
  | 'resolve'
  | 'route_options'
  | 'sub_rule'
export type VelaRuleSetFormat =
  | 'srs_binary'
  | 'plain_domain'
  | 'plain_ip_cidr'
  | 'plain_classical'
  | 'clash_yaml_domain'
  | 'clash_yaml_ip_cidr'
  | 'clash_yaml_classical'
export type VelaSubscriptionRuleMode = 'nodes_only' | 'full_profile'

export interface VelaOutboundEndpointSpec {
  id: string
  name: string
  kind: 'mesh' | 'vela_native' | 'external' | 'direct' | 'reject'
  region: string
  tags: string[]
  native_peer_ip?: string | null
  source_network_name?: string | null
  external?: {
    server: string
    port: number
    protocol: { protocol: string; [key: string]: unknown }
    udp?: boolean
  } | null
  enabled: boolean
}

export interface VelaPolicyGroupSpec {
  name: string
  kind: VelaGroupKind
  candidates: string[]
  default_target?: string | null
  probe_url: string
  probe_interval_secs: number
  latency_threshold_ms: number
  tolerance_ms: number
  region_priority: string[]
}

export interface VelaRuleSpec {
  id: string
  name: string
  enabled: boolean
  condition?: { type: string; [key: string]: unknown } | null
  network?: string[]
  inbound?: string[]
  domain?: string[]
  domain_suffix?: string[]
  domain_keyword?: string[]
  domain_regex?: string[]
  ip_cidr?: string[]
  src_ip_cidr?: string[]
  ip_is_private?: boolean | null
  dst_port?: string[]
  rule_set?: string[]
  process_name?: string[]
  app_package?: string[]
  invert?: boolean
  no_resolve?: boolean
  action?: VelaRuleAction
  target: string
  sub_rule?: string | null
}

export interface VelaRuleSetSpec {
  tag: string
  format: VelaRuleSetFormat
  url?: string | null
  update_interval_secs: number
  download_detour?: string | null
  max_bytes?: number | null
  sha256?: string | null
  enabled?: boolean
}

export interface VelaSubscriptionSourceSpec {
  id: string
  name: string
  url: string
  format: string
  rule_mode: VelaSubscriptionRuleMode
  update_interval_secs: number
  download_detour?: string | null
  include_regex?: string | null
  exclude_regex?: string | null
  inject_native_exits_to_groups?: string[]
  enabled: boolean
  last_updated_unix_ms?: number | null
  last_error?: string | null
}

export interface VelaDnsServerSpec {
  tag: string
  type: 'magic_dns' | 'local' | 'udp' | 'tls' | 'https' | 'fake_ip' | 'reject' | 'predefined' | 'group' | string
  server?: string
  server_port?: number
  path?: string
  detour?: string | null
  domain_resolver?: string | null
  accept_search_domain?: boolean
  servers?: string[]
  strategy?: string
  inet4_range?: string
  inet6_range?: string
  ttl_secs?: number
  [key: string]: unknown
}

export interface VelaDnsRuleSpec {
  id: string
  domains?: string[]
  domain_suffixes?: string[]
  domain_keywords?: string[]
  domain_regexes?: string[]
  rule_sets?: string[]
  query_types?: string[]
  invert?: boolean
  action?: 'route' | 'reject'
  server?: string | null
  expect_response_cidrs?: string[]
  expect_response_rule_sets?: string[]
  [key: string]: unknown
}

export interface VelaProxyPolicyBundle {
  enabled: boolean
  mode: VelaRoutingMode
  preset_mode?: VelaPresetMode | null
  default_group: string
  final_target?: string | null
  bypass_lan?: boolean
  sniffer_enabled: boolean
  tun_enabled?: boolean
  tun_mtu?: number | null
  direct_bypass_cidrs?: string[]
  local_inbound?: {
    mixed_enabled: boolean
    mixed_port: number
    allow_lan: boolean
    auth_username: string
    auth_password: string
  }
  endpoints: VelaOutboundEndpointSpec[]
  groups: VelaPolicyGroupSpec[]
  rule_sets: VelaRuleSetSpec[]
  override_rules: VelaRuleSpec[]
  rules: VelaRuleSpec[]
  sub_rules?: Record<string, VelaRuleSpec[]>
  subscriptions?: VelaSubscriptionSourceSpec[]
  dns: {
    enabled: boolean
    mode: 'real_ip' | 'fake_ip'
    hijack_port_53: boolean
    reverse_mapping: boolean
    store_fakeip: boolean
    final_server: string
    default_domain_resolver: string
    servers: VelaDnsServerSpec[]
    rules: VelaDnsRuleSpec[]
    fake_ip_filter: string[]
  }
}

export interface VelaNodeInfo {
  hostname: string
  os: string
  arch: string
  version: string
  controller_connected: boolean
  native_exit_count: number
  proxy_compat_supported: boolean
  enabled: boolean
  mode: string
  apply_state: string
  last_apply_error?: string | null
}

export interface VelaPolicyResponse {
  policy: VelaProxyPolicyBundle
  effective_policy: VelaProxyPolicyBundle
  selected_group_targets: Record<string, string>
  mode_override?: string | null
  visible_native_endpoints: VelaOutboundEndpointSpec[]
  apply_state: string
  last_apply_error?: string | null
  applied_effective_revision_sha256: string
  desired_effective_revision_sha256: string
}

export interface VelaRuleSetCacheStatus {
  tag: string
  url: string
  format: VelaRuleSetFormat
  sha256: string
  byte_len: number
  domain_count: number
  ip_cidr_count: number
  other_rule_count: number
  updated_unix_ms: number
}

export interface VelaTestRuleRequest {
  policy?: VelaProxyPolicyBundle
  domain?: string | null
  dst_ip?: string | null
  dst_port?: number | null
  src_ip?: string | null
  proto?: 'tcp' | 'udp'
  inbound?: string | null
  process_name?: string | null
}

export interface VelaTestRuleResponse {
  decision: string
  matched_rule: string
  group_chain: string[]
  outbound_id?: string | null
  outbound_name?: string | null
  outbound_kind?: string | null
  sniff_requested: boolean
  resolve_requested: boolean
  used_cached_rulesets: string[]
  missing_rulesets: string[]
}

export interface VelaImportRequest {
  url?: string | null
  content?: string | null
  format?: string | null
  include_regex?: string | null
  exclude_regex?: string | null
  provider_tag?: string | null
  rule_mode?: VelaSubscriptionRuleMode
}

export interface VelaImportResponse {
  detected_format: string
  total_parsed: number
  endpoints: VelaOutboundEndpointSpec[]
  groups: VelaPolicyGroupSpec[]
  rule_sets: VelaRuleSetSpec[]
  rules: VelaRuleSpec[]
  sub_rules: Record<string, VelaRuleSpec[]>
  final_target?: string | null
  fake_ip_filter: string[]
  dns_rules: VelaDnsRuleSpec[]
  warnings: string[]
}

export const BUILTIN_RULE_SETS: VelaRuleSetSpec[] = [
  {
    tag: 'geosite-cn',
    format: 'srs_binary',
    url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs',
    update_interval_secs: 86400,
    enabled: true,
  },
  {
    tag: 'geoip-cn',
    format: 'srs_binary',
    url: 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs',
    update_interval_secs: 86400,
    enabled: true,
  },
  {
    tag: 'geosite-private',
    format: 'srs_binary',
    url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs',
    update_interval_secs: 86400,
    enabled: true,
  },
  {
    tag: 'geosite-geolocation-!cn',
    format: 'srs_binary',
    url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs',
    update_interval_secs: 86400,
    enabled: true,
  },
  {
    tag: 'ad-reject',
    format: 'srs_binary',
    url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs',
    update_interval_secs: 86400,
    enabled: true,
  },
]

export const DEFAULT_FAKE_IP_FILTER = [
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

export function normalizeVelaPolicy(raw: VelaProxyPolicyBundle): VelaProxyPolicyBundle {
  return {
    ...raw,
    endpoints: Array.isArray(raw.endpoints) ? raw.endpoints : [],
    groups: Array.isArray(raw.groups) ? raw.groups : [],
    rule_sets: Array.isArray(raw.rule_sets) ? raw.rule_sets : [],
    override_rules: Array.isArray(raw.override_rules) ? raw.override_rules : [],
    rules: Array.isArray(raw.rules) ? raw.rules : [],
    subscriptions: Array.isArray(raw.subscriptions) ? raw.subscriptions : [],
    direct_bypass_cidrs: Array.isArray(raw.direct_bypass_cidrs) ? raw.direct_bypass_cidrs : [],
    local_inbound: {
      mixed_enabled: raw.local_inbound?.mixed_enabled ?? false,
      mixed_port: raw.local_inbound?.mixed_port ?? 7890,
      allow_lan: raw.local_inbound?.allow_lan ?? false,
      auth_username: raw.local_inbound?.auth_username ?? '',
      auth_password: raw.local_inbound?.auth_password ?? '',
    },
    dns: {
      enabled: raw.dns?.enabled ?? true,
      mode: raw.dns?.mode ?? 'real_ip',
      hijack_port_53: raw.dns?.hijack_port_53 ?? true,
      reverse_mapping: raw.dns?.reverse_mapping ?? true,
      store_fakeip: raw.dns?.store_fakeip ?? true,
      final_server: raw.dns?.final_server ?? 'remote-dns',
      default_domain_resolver: raw.dns?.default_domain_resolver ?? 'direct-dns',
      servers: Array.isArray(raw.dns?.servers) ? raw.dns.servers : [],
      rules: Array.isArray(raw.dns?.rules) ? raw.dns.rules : [],
      fake_ip_filter: Array.isArray(raw.dns?.fake_ip_filter) ? raw.dns.fake_ip_filter : [],
    },
  }
}

export const fetchVelaInfoAPI = () => axios.get<VelaNodeInfo>('/api/v1/local/info')
export const fetchVelaPolicyAPI = () => axios.get<VelaPolicyResponse>('/api/v1/local/policy')
export const saveVelaPolicyAPI = (payload: {
  policy: VelaProxyPolicyBundle
  selected_group_targets?: Record<string, string>
  mode_override?: string | null
}) => axios.put<VelaPolicyResponse>('/api/v1/local/policy', payload)
export const setVelaModeAPI = (payload: { enabled?: boolean; mode?: VelaRoutingMode }) =>
  axios.post<{ ok: boolean; enabled: boolean; mode: string }>('/api/v1/local/mode', payload)
export const importVelaSubscriptionAPI = (payload: VelaImportRequest) =>
  axios.post<VelaImportResponse>('/api/v1/local/import', payload)
export const refreshVelaSourcesAPI = (payload: { tag?: string | null; subscription_id?: string | null }) =>
  axios.post<{
    policy?: VelaProxyPolicyBundle
    refreshed_rulesets: number
    refreshed_subscriptions: number
    warnings?: string[]
  }>('/api/v1/local/refresh', payload)
export const fetchVelaRuleSetCacheAPI = () =>
  axios.get<{ items: VelaRuleSetCacheStatus[] }>('/api/v1/local/ruleset-cache')
export const refreshVelaRuleSetCacheAPI = (spec: VelaRuleSetSpec) =>
  axios.post<VelaRuleSetCacheStatus>('/api/v1/local/ruleset-cache/refresh', { spec })
export const parseVelaRulesAPI = (text: string) =>
  axios.post<{ rules: VelaRuleSpec[]; rule_sets: VelaRuleSetSpec[]; warnings: string[] }>(
    '/api/v1/local/parse-rules',
    { text },
  )
export const testVelaRuleAPI = (payload: VelaTestRuleRequest) =>
  axios.post<VelaTestRuleResponse>('/api/v1/local/test-rule', payload)

export function mergeRuleSets(
  existing: VelaRuleSetSpec[],
  incoming: VelaRuleSetSpec[],
): VelaRuleSetSpec[] {
  const byTag = new Map<string, VelaRuleSetSpec>()
  for (const rs of existing) byTag.set(rs.tag, rs)
  for (const rs of incoming) {
    if (!byTag.has(rs.tag)) byTag.set(rs.tag, rs)
  }
  return Array.from(byTag.values())
}

export function applyPresetToPolicy(
  current: VelaProxyPolicyBundle,
  preset: VelaPresetMode,
): VelaProxyPolicyBundle {
  const group = current.default_group || current.groups[0]?.name || 'PROXY'
  if (preset === 'bypass_cn') {
    return {
      ...current,
      mode: 'smart_rule',
      preset_mode: 'bypass_cn',
      final_target: group,
      rule_sets: mergeRuleSets(current.rule_sets, BUILTIN_RULE_SETS.filter((r) =>
        ['ad-reject', 'geosite-private', 'geosite-cn', 'geoip-cn'].includes(r.tag),
      )),
      rules: [
        { id: 'preset-ad', name: 'Block ads', enabled: true, rule_set: ['ad-reject'], action: 'reject', target: 'REJECT' },
        { id: 'preset-priv-ip', name: 'Direct private IPs', enabled: true, ip_is_private: true, no_resolve: true, target: 'DIRECT' },
        { id: 'preset-priv-dom', name: 'Direct private domains', enabled: true, rule_set: ['geosite-private'], target: 'DIRECT' },
        { id: 'preset-cn-dom', name: 'Direct CN domains', enabled: true, rule_set: ['geosite-cn'], target: 'DIRECT' },
        { id: 'preset-cn-ip', name: 'Direct CN IPs', enabled: true, rule_set: ['geoip-cn'], no_resolve: true, target: 'DIRECT' },
      ],
    }
  }
  if (preset === 'gfw_list') {
    return {
      ...current,
      mode: 'smart_rule',
      preset_mode: 'gfw_list',
      final_target: 'DIRECT',
      rule_sets: mergeRuleSets(current.rule_sets, BUILTIN_RULE_SETS.filter((r) =>
        ['ad-reject', 'geosite-geolocation-!cn'].includes(r.tag),
      )),
      rules: [
        { id: 'preset-ad', name: 'Block ads', enabled: true, rule_set: ['ad-reject'], action: 'reject', target: 'REJECT' },
        { id: 'preset-gfw', name: 'Proxy non-CN sites', enabled: true, rule_set: ['geosite-geolocation-!cn'], target: group },
      ],
    }
  }
  if (preset === 'global') {
    return {
      ...current,
      mode: 'global_proxy',
      preset_mode: 'global',
      final_target: group,
    }
  }
  if (preset === 'mesh_only') {
    return {
      ...current,
      mode: 'mesh_only',
      preset_mode: 'mesh_only',
      final_target: 'DIRECT',
    }
  }
  return { ...current, preset_mode: 'custom' }
}

function mergeDnsRules(
  existing: VelaDnsRuleSpec[],
  incoming: VelaDnsRuleSpec[],
): VelaDnsRuleSpec[] {
  const merged: VelaDnsRuleSpec[] = []
  const indexById = new Map<string, number>()
  const upsert = (rule: VelaDnsRuleSpec) => {
    if (rule.id) {
      const idx = indexById.get(rule.id)
      if (idx !== undefined) {
        merged[idx] = rule
        return
      }
      indexById.set(rule.id, merged.length)
    }
    merged.push(rule)
  }
  for (const rule of existing) upsert(rule)
  for (const rule of incoming) upsert(rule)
  return merged
}

export function applyImportToPolicy(
  current: VelaProxyPolicyBundle,
  imported: VelaImportResponse,
  ruleMode: VelaSubscriptionRuleMode,
): VelaProxyPolicyBundle {
  const byId = new Map<string, VelaOutboundEndpointSpec>()
  for (const ep of current.endpoints) byId.set(ep.id, ep)
  for (const ep of imported.endpoints) byId.set(ep.id, ep)
  const endpoints = Array.from(byId.values())

  const newIds = imported.endpoints.map((e) => e.id)
  if (ruleMode === 'nodes_only') {
    const targetGroup = current.default_group || current.groups[0]?.name || 'PROXY'
    let found = false
    const groups = current.groups.map((g) => {
      if (g.name !== targetGroup) return g
      found = true
      return {
        ...g,
        candidates: Array.from(new Set([...g.candidates, ...newIds])),
        default_target: g.default_target || newIds[0] || null,
      }
    })
    if (!found) {
      groups.push({
        name: targetGroup,
        kind: 'select',
        candidates: newIds,
        default_target: newIds[0] || null,
        probe_url: 'https://www.google.com/generate_204',
        probe_interval_secs: 300,
        latency_threshold_ms: 200,
        tolerance_ms: 0,
        region_priority: [],
      })
    }
    return { ...current, default_group: targetGroup, endpoints, groups }
  }

  // full_profile preserves override_rules!
  const groups = imported.groups.length > 0 ? imported.groups : current.groups
  const finalTarget = imported.final_target || groups[0]?.name || current.final_target || 'PROXY'
  return {
    ...current,
    mode: 'smart_rule',
    preset_mode: 'custom',
    default_group: groups[0]?.name || current.default_group || 'PROXY',
    final_target: finalTarget,
    endpoints,
    groups,
    rule_sets: mergeRuleSets(current.rule_sets, imported.rule_sets),
    rules: imported.rules.length > 0 ? imported.rules : current.rules,
    sub_rules:
      Object.keys(imported.sub_rules || {}).length > 0
        ? { ...(current.sub_rules || {}), ...imported.sub_rules }
        : current.sub_rules,
    dns: {
      ...current.dns,
      fake_ip_filter: Array.from(
        new Set([...(current.dns.fake_ip_filter || []), ...(imported.fake_ip_filter || [])]),
      ),
      rules:
        imported.dns_rules.length > 0
          ? mergeDnsRules(current.dns.rules, imported.dns_rules)
          : current.dns.rules,
    },
  }
}

export function describeVelaRule(rule: VelaRuleSpec): string {
  const parts: string[] = []
  if (rule.rule_set?.length) parts.push(`RULE-SET:${rule.rule_set.join(',')}`)
  if (rule.domain?.length) parts.push(`DOMAIN:${rule.domain.join(',')}`)
  if (rule.domain_suffix?.length) parts.push(`DOMAIN-SUFFIX:${rule.domain_suffix.join(',')}`)
  if (rule.domain_keyword?.length) parts.push(`DOMAIN-KEYWORD:${rule.domain_keyword.join(',')}`)
  if (rule.domain_regex?.length) parts.push(`DOMAIN-REGEX:${rule.domain_regex.join(',')}`)
  if (rule.ip_cidr?.length) parts.push(`IP-CIDR:${rule.ip_cidr.join(',')}`)
  if (rule.src_ip_cidr?.length) parts.push(`SRC-IP-CIDR:${rule.src_ip_cidr.join(',')}`)
  if (rule.ip_is_private === true) parts.push('IP-IS-PRIVATE')
  if (rule.dst_port?.length) parts.push(`DST-PORT:${rule.dst_port.join(',')}`)
  if (rule.network?.length) parts.push(`NET:${rule.network.join(',')}`)
  if (rule.process_name?.length) parts.push(`PROCESS:${rule.process_name.join(',')}`)
  if (!parts.length && rule.condition) {
    parts.push(`${rule.condition.type.toUpperCase()}`)
  }
  const base = parts.join(' & ') || rule.name || rule.id || 'MATCH'
  return rule.invert ? `NOT(${base})` : base
}

export function parseTestTarget(
  rawInput: string,
  fallbackPort: string,
): { domain: string | null; dst_ip: string | null; dst_port: number | null } {
  const trimmed = rawInput.trim()
  let host = trimmed
  let port = Number(fallbackPort) || 443
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed)
      host = u.hostname.replace(/^\[|\]$/g, '')
      port = u.port ? Number(u.port) : u.protocol === 'http:' ? 80 : 443
    } catch {
      // fall through
    }
  } else if (trimmed.startsWith('[')) {
    const m = trimmed.match(/^\[([^\]]+)\](?::(\d+))?$/)
    if (m) {
      host = m[1]
      if (m[2]) port = Number(m[2])
    }
  } else {
    const colonCount = (trimmed.match(/:/g) || []).length
    if (colonCount === 1) {
      const [h, p] = trimmed.split(':')
      host = h
      if (p && Number(p)) port = Number(p)
    }
  }
  host = host.replace(/\.$/, '')
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':')
  return {
    domain: isIp ? null : host || null,
    dst_ip: isIp ? host : null,
    dst_port: Number.isFinite(port) && port > 0 ? port : null,
  }
}
