import * as NetworkTypes from '../../../vela-web/frontend-lib/src/types/network'
import { importLocalProxySubscription } from './backend'
import { parseAuthorityUrl } from './url_compat'

export const LOCAL_PROXY_STORAGE_KEY = 'vela.local_proxy.v1'
export const LOCAL_PROXY_INSTANCE_ID = '00000000-0000-4000-8000-000000000001'
export const LOCAL_PROXY_NETWORK_NAME = 'vela-local-proxy'

export type LocalRoutingMode = 'smart_rule' | 'global_proxy' | 'mesh_only'
export type LocalDnsMode = 'real_ip' | 'fake_ip'
export type LocalGroupKind = 'select' | 'url_test' | 'fallback' | 'load_balance'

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

export interface LocalProxyEndpoint {
  id: string
  name: string
  kind: 'external' | 'vela_native' | 'direct' | 'reject' | 'mesh'
  region: string
  tags: string[]
  external?: LocalExternalOutbound | null
  weight?: number
  enabled: boolean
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
  | 'ip_cidr'
  | 'dst_port'
  | 'rule_set'

export interface LocalProxyRule {
  id: string
  name: string
  enabled: boolean
  matchType: LocalRuleMatchType
  value: string
  target: string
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
  subscriptions: LocalSubscriptionProfile[]
  manualNodes: LocalProxyEndpoint[]
  groups: LocalPolicyGroup[]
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

export const CURRENT_LOCAL_PROXY_SCHEMA_VERSION = 2

export function defaultLocalProxyConfig(): LocalProxyConfig {
  return {
    schemaVersion: CURRENT_LOCAL_PROXY_SCHEMA_VERSION,
    enabled: false,
    mode: 'smart_rule',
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
  const migratedMtu = prevVersion < CURRENT_LOCAL_PROXY_SCHEMA_VERSION && rawMtu === 1400 ? 9000 : rawMtu
  const tunMtu = Number.isFinite(migratedMtu) ? Math.max(1280, Math.min(9000, Math.round(migratedMtu))) : base.network.tunMtu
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
      upstreamStrategy: parsed.dns?.upstreamStrategy === 'fallback' ? 'fallback' : 'race',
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
    rules: Array.isArray(parsed.rules) ? parsed.rules : [],
    disallowedApplications: Array.isArray(parsed.disallowedApplications) ? parsed.disallowedApplications : [],
    selectedTargets: parsed.selectedTargets && typeof parsed.selectedTargets === 'object' ? parsed.selectedTargets : {},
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

function parseDnsUpstreamSpec(tag: string, raw: string, detour?: string) {
  const value = raw.trim()
  if (value.startsWith('https://')) {
    try {
      const u = new URL(value)
      return {
        type: 'https',
        tag,
        server: u.hostname,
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
        server: u.hostname,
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
): Array<Record<string, unknown>> {
  const list = parseDnsUpstreamList(raw, fallback)
  if (list.length === 1) {
    return [parseDnsUpstreamSpec(tag, list[0], detour)]
  }
  const memberTags = list.map((_, idx) => `${tag}-${idx}`)
  return [
    ...list.map((entry, idx) => parseDnsUpstreamSpec(memberTags[idx], entry, detour)),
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
}

export function compileLocalProxyBundle(
  config: LocalProxyConfig,
  options?: CompileLocalProxyBundleOptions,
): Record<string, unknown> {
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

  const compiledRules: Array<Record<string, unknown>> = []
  const directDnsDomains = new Set<string>()
  const directDnsSuffixes = new Set<string>(['lan', 'local', 'home.arpa', 'cn'])
  const directDnsKeywords = new Set<string>()
  const directDnsRuleSets = new Set<string>(['geosite-cn'])

  const pushRule = (rule: LocalProxyRule) => {
    if (!rule.enabled || !rule.value.trim()) return
    const values = rule.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean)
    if (!values.length) return
    const target = rule.target || 'PROXY'
    const condition =
      rule.matchType === 'domain'
        ? { type: 'domain', values }
        : rule.matchType === 'domain_keyword'
          ? { type: 'domain_keyword', values }
          : rule.matchType === 'ip_cidr'
            ? { type: 'ip_cidr', values }
            : rule.matchType === 'dst_port'
              ? { type: 'dst_port', ports: values }
              : rule.matchType === 'rule_set'
                ? { type: 'rule_set', tags: values }
                : { type: 'domain_suffix', values }
    compiledRules.push({
      id: rule.id,
      name: rule.name || rule.value,
      enabled: true,
      condition,
      target,
    })
    // Single source of truth: automatically mirror all DIRECT domain rules into dns.rules
    // so direct traffic never leaks through remote proxy DoH and receives domestic CDN IPs.
    if (target.toUpperCase() === 'DIRECT') {
      if (rule.matchType === 'domain') values.forEach(v => directDnsDomains.add(v))
      else if (rule.matchType === 'domain_suffix') values.forEach(v => directDnsSuffixes.add(v))
      else if (rule.matchType === 'domain_keyword') values.forEach(v => directDnsKeywords.add(v))
      else if (rule.matchType === 'rule_set') values.forEach(v => directDnsRuleSets.add(v))
    }
  }

  for (const rule of normalized.rules) {
    pushRule(rule)
  }
  for (const sub of normalized.subscriptions) {
    if (!sub.enabled || !Array.isArray(sub.rules)) continue
    for (const rule of sub.rules) {
      pushRule(rule)
    }
  }

  if (normalized.presets.adReject) {
    compiledRules.push({
      id: 'preset-ad-reject',
      name: '广告拦截',
      enabled: true,
      condition: { type: 'rule_set', tags: ['ad-reject'] },
      target: 'REJECT',
    })
  }
  if (normalized.presets.cnDirect) {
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
    compiledRules.push({
      id: 'preset-cn-direct',
      name: '国内直连',
      enabled: true,
      condition: {
        type: 'domain_suffix',
        values: cnPresetSuffixes,
      },
      target: 'DIRECT',
    })
  }
  if (normalized.presets.overseasProxy) {
    compiledRules.push({
      id: 'preset-overseas-proxy',
      name: '海外代理',
      enabled: true,
      condition: { type: 'match_all' },
      target: compiledGroups[0]?.name ?? 'PROXY',
    })
  }

  const dnsServers = [
    { type: 'magic_dns', tag: 'magic-dns', accept_search_domain: true },
    ...buildDnsUpstreamSpecs(
      'direct-dns',
      normalized.dns.domesticServer,
      '223.5.5.5',
      normalized.dns.upstreamStrategy,
    ),
    ...buildDnsUpstreamSpecs(
      'remote-dns',
      normalized.dns.remoteServer,
      'https://dns.google/dns-query',
      normalized.dns.upstreamStrategy,
      compiledGroups[0]?.name ?? 'PROXY',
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

  const dnsRules: Array<Record<string, unknown>> = [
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

  return {
    enabled: normalized.enabled,
    mode: normalized.mode,
    default_group: compiledGroups[0]?.name ?? 'PROXY',
    endpoints,
    groups: compiledGroups,
    rule_sets: [],
    rules: compiledRules,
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
    },
    disallowed_applications: normalized.perAppEnabled
      ? normalized.disallowedApplications.map(s => s.trim()).filter(Boolean)
      : [],
    direct_bypass_cidrs: bypassCidrs,
    sniffer_enabled: normalized.dns.snifferEnabled,
    tun_mtu: normalized.network.tunMtu,
    local_inbound: {
      mixed_enabled: normalized.inbound.enabled || autoLoopbackSystemProxy,
      mixed_port: normalized.inbound.port,
      allow_lan: normalized.inbound.enabled ? normalized.inbound.allowLan : false,
      auth_username: normalized.inbound.username,
      auth_password: normalized.inbound.password,
    },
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
  const name = url.hash ? decodeURIComponent(url.hash.slice(1)) : `${url.hostname}:${url.port || 443}`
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
          uuid: decodeURIComponent(url.username),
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
          password: decodeURIComponent(url.username),
        },
      },
    }
  }

  if (scheme === 'ss') {
    let method = ''
    let password = ''
    if (url.password) {
      method = decodeURIComponent(url.username)
      password = decodeURIComponent(url.password)
    } else {
      const decoded = decodeBase64Utf8(decodeURIComponent(url.username))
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
          password: decodeURIComponent(url.username),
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
          uuid: decodeURIComponent(url.username),
          password: decodeURIComponent(url.password),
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
    if (inProxies && /^\S/.test(line) && !/^\s*#/.test(line)) {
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
