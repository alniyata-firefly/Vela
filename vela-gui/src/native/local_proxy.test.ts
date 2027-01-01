import { describe, expect, it } from 'vitest'
import { decodeProtoBytesJson, parseUint64Safe } from './backend'
import {
  applyLocalProxyPreset,
  buildLocalProxyBaseline,
  compileLocalProxyBundle,
  computeMobileProxyHintsLocal,
  CURRENT_LOCAL_PROXY_SCHEMA_VERSION,
  defaultLocalProxyConfig,
  describeRuleSpec,
  formatBytes,
  formatDurationSecs,
  getEffectiveMobileProxyHintsFromHost,
  normalizeLocalProxyConfig,
  parseDnsUpstreamList,
  parseLocalProxyTextFallback,
  parseSingleShareUri,
  protocolBadge,
  setLatestHostProxySnapshot,
  toggleDnsUpstreamInText,
  type DeviceProxyHostSnapshot,
} from './local_proxy'

describe('local proxy store and multi-format parser', () => {
  it('parses all 6 share URI schemes including vmess, hysteria2, and tuic', () => {
    const vmessPayload = btoa(
      unescape(
        encodeURIComponent(
          JSON.stringify({
            v: '2',
            ps: '香港 VMess 01',
            add: 'hk-vmess.example.com',
            port: 443,
            id: '11111111-2222-3333-4444-555555555555',
            aid: 0,
            net: 'ws',
            path: '/ws',
            tls: 'tls',
          }),
        ),
      ),
    )

    const samples = [
      'vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?security=reality&sni=www.microsoft.com&pbk=pub&sid=0102#HK-VLESS',
      'trojan://secret@tw.example.com:443?sni=tw.example.com#台湾专线',
      `ss://${btoa('aes-128-gcm:pass123')}@jp.example.com:8388#JP-Tokyo`,
      `vmess://${vmessPayload}`,
      'hysteria2://hy2pass@sg.example.com:8443?sni=sg.example.com#新加坡-Hy2',
      'tuic://11111111-2222-3333-4444-555555555555:tuicpw@us.example.com:443?sni=us.example.com#US-TUIC',
    ]

    const parsed = samples.map(parseSingleShareUri)
    expect(parsed.every(Boolean)).toBe(true)
    expect(parsed.map(ep => protocolBadge(ep!))).toEqual(['VLESS', 'Trojan', 'SS', 'VMess', 'Hy2', 'TUIC'])
    expect(parsed.map(ep => ep!.region)).toEqual(['HK', 'TW', 'JP', 'HK', 'SG', 'US'])
  })

  it('parses Clash YAML and sing-box JSON and filters free nodes', () => {
    const clashYaml = `
proxies:
  - name: "香港 IEPL 01"
    type: trojan
    server: hk1.example.com
    port: 443
    password: secret
    sni: hk1.example.com
  - name: "免费试用-新加坡"
    type: ss
    server: free.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
`
    const clash = parseLocalProxyTextFallback(clashYaml, '免费|试用')
    expect(clash.detectedFormat).toBe('clash')
    expect(clash.totalParsed).toBe(2)
    expect(clash.endpoints).toHaveLength(1)
    expect(clash.endpoints[0].region).toBe('HK')

    const singboxJson = JSON.stringify({
      outbounds: [
        {
          type: 'vless',
          tag: 'JP-Tokyo-01',
          server: 'jp.example.com',
          server_port: 443,
          uuid: '11111111-2222-3333-4444-555555555555',
          tls: { enabled: true, server_name: 'www.microsoft.com' },
        },
      ],
    })
    const sb = parseLocalProxyTextFallback(singboxJson)
    expect(sb.detectedFormat).toBe('sing-box')
    expect(sb.endpoints).toHaveLength(1)
    expect(sb.endpoints[0].region).toBe('JP')
  })

  it('compiles local proxy bundle with RealIP default, LAN bypass, and per-app exclusions', () => {
    const cfg = defaultLocalProxyConfig()
    cfg.enabled = true
    cfg.disallowedApplications = ['com.tencent.mm', 'tv.danmaku.bili']
    const ep = parseSingleShareUri('trojan://pw@hk.example.com:443?sni=hk.example.com#HK-01')!
    cfg.manualNodes = [ep]
    cfg.rules = [
      {
        id: 'r1',
        name: 'OpenAI',
        enabled: true,
        matchType: 'domain_suffix',
        value: 'openai.com',
        target: 'PROXY',
      },
    ]

    const bundle = compileLocalProxyBundle(cfg) as Record<string, unknown>
    expect(bundle.enabled).toBe(true)
    expect(bundle.mode).toBe('smart_rule')
    expect(bundle.disallowed_applications).toEqual(['com.tencent.mm', 'tv.danmaku.bili'])
    expect(Array.isArray(bundle.direct_bypass_cidrs)).toBe(true)
    expect((bundle.direct_bypass_cidrs as string[])).toContain('fc00::/7')
    expect((bundle.dns as Record<string, unknown>).mode).toBe('real_ip')
    expect((bundle.endpoints as unknown[]).length).toBe(1)
    expect(bundle.tun_mtu).toBe(9000)
    expect((bundle.local_inbound as Record<string, unknown>).mixed_enabled).toBe(false)

    // Android systemHttpProxy mode enables loopback-only mixed inbound automatically without exposing LAN.
    const androidBundle = compileLocalProxyBundle(cfg, { enableAndroidSystemHttpProxy: true }) as Record<string, unknown>
    const inbound = androidBundle.local_inbound as Record<string, unknown>
    expect(inbound.mixed_enabled).toBe(true)
    expect(inbound.allow_lan).toBe(false)
    expect(inbound.mixed_port).toBe(7890)
  })

  it('compiles multi-upstream DNS groups with selectable strategy and preserves single-upstream format', () => {
    expect(parseDnsUpstreamList('223.5.5.5\n119.29.29.29, 223.5.5.5')).toEqual(['223.5.5.5', '119.29.29.29'])
    expect(toggleDnsUpstreamInText('223.5.5.5', '119.29.29.29')).toBe('223.5.5.5\n119.29.29.29')
    expect(toggleDnsUpstreamInText('223.5.5.5\n119.29.29.29', '119.29.29.29')).toBe('223.5.5.5')
    expect(toggleDnsUpstreamInText('223.5.5.5', '223.5.5.5')).toBe('223.5.5.5')

    const cfg = defaultLocalProxyConfig()
    cfg.dns.upstreamStrategy = 'fallback'
    cfg.dns.domesticServer = '223.5.5.5\nhttps://dns.alidns.com/dns-query\n119.29.29.29'
    cfg.dns.remoteServer = 'https://dns.google/dns-query'

    const bundle = compileLocalProxyBundle(cfg) as { dns: { servers: Array<Record<string, unknown>> } }
    const directGroup = bundle.dns.servers.find(s => s.tag === 'direct-dns')
    expect(directGroup).toEqual({
      type: 'group',
      tag: 'direct-dns',
      servers: ['direct-dns-0', 'direct-dns-1', 'direct-dns-2'],
      strategy: 'fallback',
    })
    expect(bundle.dns.servers.find(s => s.tag === 'direct-dns-0')?.type).toBe('udp')
    expect(bundle.dns.servers.find(s => s.tag === 'direct-dns-1')?.type).toBe('https')
    expect(bundle.dns.servers.find(s => s.tag === 'remote-dns')?.type).toBe('https')

    // In race mode with plaintext domestic upstreams, auto-include physical `local` DNS for
    // low-latency LAN/router responses, while leaving DoH-only domestic configs strictly encrypted.
    const racePlain = defaultLocalProxyConfig()
    racePlain.dns.upstreamStrategy = 'race'
    racePlain.dns.domesticServer = '223.5.5.5\n119.29.29.29'
    const raceBundle = compileLocalProxyBundle(racePlain) as { dns: { servers: Array<Record<string, unknown>> } }
    expect(raceBundle.dns.servers.find(s => s.tag === 'direct-dns')).toEqual({
      type: 'group',
      tag: 'direct-dns',
      servers: ['direct-dns-0', 'direct-dns-1', 'direct-dns-2'],
      strategy: 'race',
    })
    expect(raceBundle.dns.servers.find(s => s.tag === 'direct-dns-0')?.type).toBe('local')

    const raceEncrypted = defaultLocalProxyConfig()
    raceEncrypted.dns.upstreamStrategy = 'race'
    raceEncrypted.dns.domesticServer = 'https://dns.alidns.com/dns-query\nhttps://doh.pub/dns-query'
    const encBundle = compileLocalProxyBundle(raceEncrypted) as { dns: { servers: Array<Record<string, unknown>> } }
    expect(encBundle.dns.servers.find(s => s.tag === 'direct-dns-0')?.type).toBe('https')
    expect(encBundle.dns.servers.some(s => s.type === 'local')).toBe(false)
  })

  it('compiles system_http_proxy, auth, bypass_lan, tun_enabled, tun_mtu and computes MobileProxyHints', () => {
    const cfg = defaultLocalProxyConfig()
    cfg.enabled = true
    cfg.bypassLan = false
    cfg.network.tunMtu = 1480
    cfg.network.tunEnabled = true
    cfg.inbound.enabled = false
    cfg.inbound.systemHttpProxy = true
    cfg.inbound.port = 8899
    cfg.inbound.allowLan = true
    cfg.disallowedApplications = ['com.example.bank']

    const baseline = buildLocalProxyBaseline(cfg)
    expect(baseline.source).toBe('gui')
    expect(baseline.policy.tun_enabled).toBe(true)
    expect(baseline.policy.tun_mtu).toBe(1480)
    expect(baseline.policy.bypass_lan).toBe(false)
    expect(baseline.policy.local_inbound.system_http_proxy).toBe(true)
    expect(baseline.policy.local_inbound.mixed_enabled).toBe(false)
    expect(baseline.policy.local_inbound.allow_lan).toBe(false)

    // Without auth: system_http_proxy_enabled is true and auto-enables loopback mixed inbound.
    const hintsPure = computeMobileProxyHintsLocal(baseline.policy, false)
    expect(hintsPure.enabled).toBe(true)
    expect(hintsPure.desired_mtu).toBe(1480)
    expect(hintsPure.system_http_proxy_enabled).toBe(true)
    expect(hintsPure.mixed_enabled).toBe(true)
    expect(hintsPure.allow_lan).toBe(false)
    expect(hintsPure.has_inbound_auth).toBe(false)
    expect(hintsPure.mixed_port).toBe(8899)
    expect(hintsPure.bypass_lan).toBe(false)
    expect(hintsPure.disallowed_applications).toEqual(['com.example.bank'])

    // With Mesh active: desired_mtu is capped at 1300.
    const hintsWithMesh = computeMobileProxyHintsLocal(baseline.policy, true)
    expect(hintsWithMesh.desired_mtu).toBe(1300)

    // Adding inbound auth disables Android system_http_proxy_enabled.
    cfg.inbound.username = 'vela'
    const authBundle = compileLocalProxyBundle(cfg, { enableAndroidSystemHttpProxy: true })
    expect(authBundle.local_inbound.system_http_proxy).toBe(true)
    expect(authBundle.local_inbound.mixed_enabled).toBe(false)
    const authHints = computeMobileProxyHintsLocal(authBundle, false)
    expect(authHints.has_inbound_auth).toBe(true)
    expect(authHints.system_http_proxy_enabled).toBe(false)
    expect(authHints.mixed_enabled).toBe(false)

    // Authoritative host snapshot overrides localStorage fallback.
    try {
      const hostSnap: DeviceProxyHostSnapshot = {
        state_generation: 5,
        remote_override_enabled: true,
        has_local_baseline: true,
        visible_native_endpoints: [],
        effective_policy: { ...baseline.policy, tun_mtu: 9000, bypass_lan: true },
        mobile_hints: {
          enabled: true,
          desired_mtu: 9000,
          system_http_proxy_enabled: true,
          mixed_enabled: true,
          mixed_port: 7891,
          allow_lan: false,
          has_inbound_auth: false,
          bypass_lan: true,
          disallowed_applications: ['com.host.bypass'],
        },
        accepted_sync_seq: 9,
        persisted_controller_revision_sha256: 'ctrl-rev',
        desired_effective_revision_sha256: 'eff-rev-5',
        applied_effective_revision_sha256: 'eff-rev-4',
        apply_state: 'pending',
        last_apply_error: null,
      }
      setLatestHostProxySnapshot(hostSnap)
      const resolvedPure = getEffectiveMobileProxyHintsFromHost(false)
      expect(resolvedPure.fromHost).toBe(true)
      expect(resolvedPure.desiredRevision).toBe('eff-rev-5')
      expect(resolvedPure.hints.desired_mtu).toBe(9000)
      expect(resolvedPure.hints.mixed_port).toBe(7891)
      expect(resolvedPure.hints.disallowed_applications).toEqual(['com.host.bypass'])
      expect(getEffectiveMobileProxyHintsFromHost(true).hints.desired_mtu).toBe(1300)
    } finally {
      setLatestHostProxySnapshot(null)
    }
  })

  it('decodes protobuf bytes JSON payloads and parses uint64 strings safely', () => {
    const sample = { ok: true, region: '香港', seq: '42' }
    const jsonText = JSON.stringify(sample)
    const utf8Bytes = new TextEncoder().encode(jsonText)
    const base64 = Buffer.from(utf8Bytes).toString('base64')

    expect(decodeProtoBytesJson<typeof sample>(utf8Bytes)).toEqual(sample)
    expect(decodeProtoBytesJson<typeof sample>(Array.from(utf8Bytes))).toEqual(sample)
    expect(decodeProtoBytesJson<typeof sample>(base64)).toEqual(sample)
    expect(decodeProtoBytesJson<typeof sample>(jsonText)).toEqual(sample)
    expect(decodeProtoBytesJson<typeof sample>(sample)).toEqual(sample)

    expect(parseUint64Safe(42)).toBe(42)
    expect(parseUint64Safe('42')).toBe(42)
    expect(parseUint64Safe(42n)).toBe(42)
    expect(parseUint64Safe('9007199254740991')).toBe(Number.MAX_SAFE_INTEGER)
    expect(parseUint64Safe('18446744073709551615')).toBe(Number.MAX_SAFE_INTEGER)
    expect(parseUint64Safe('-1', 7)).toBe(7)
    expect(parseUint64Safe('not-a-number', 9)).toBe(9)
    expect(parseUint64Safe(undefined, 3)).toBe(3)
  })

  it('supports Vela structured rules, presets, rule-sets, and auto-unit helpers', () => {
    const base = defaultLocalProxyConfig()
    const gfw = applyLocalProxyPreset(base, 'gfw_list')
    expect(gfw.presetMode).toBe('gfw_list')
    expect(gfw.finalTarget).toBe('DIRECT')

    const bundle = compileLocalProxyBundle(gfw)
    expect(bundle.preset_mode).toBe('gfw_list')
    expect(bundle.final_target).toBe('DIRECT')
    expect(bundle.rule_sets.some(rs => rs.tag === 'geosite-geolocation-!cn')).toBe(true)
    expect(bundle.dns.fake_ip_filter?.includes('*.lan')).toBe(true)

    expect(
      describeRuleSpec({
        id: 'legacy-1',
        name: 'Legacy',
        enabled: true,
        condition: { type: 'domain_suffix', values: ['google.com'] },
        target: 'PROXY',
      }),
    ).toBe('DOMAIN-SUFFIX: google.com')

    expect(
      describeRuleSpec({
        id: 'struct-1',
        name: 'QUIC block',
        enabled: true,
        network: ['udp'],
        dst_port: ['443'],
        any: [{ domain_suffix: ['googlevideo.com'] }, { rule_set: ['geosite-youtube'] }],
        no_resolve: true,
        action: 'reject_drop',
        target: 'REJECT',
      }),
    ).toBe('NETWORK: udp AND DST-PORT: 443 AND ANY(DOMAIN-SUFFIX: googlevideo.com | RULE-SET: geosite-youtube) [no-resolve] [REJECT-DROP]')

    expect(formatBytes(16 * 1024 * 1024)).toBe('16 MiB')
    expect(formatDurationSecs(86_400)).toBe('1 d')
  })

  it('parses IPv6 DNS upstreams, malformed share URI fragments, and unindented Clash YAML proxies', () => {
    const cfg = defaultLocalProxyConfig()
    cfg.dns.domesticServer = '[2001:db8::1]:5353\nhttps://[2001:4860:4860::8888]/dns-query'
    const bundle = compileLocalProxyBundle(cfg)
    const directUdp = bundle.dns.servers.find(s => s.tag.startsWith('direct-dns') && s.type === 'udp')
    expect(directUdp).toMatchObject({ type: 'udp', server: '2001:db8::1', server_port: 5353 })
    const directHttps = bundle.dns.servers.find(s => s.tag.startsWith('direct-dns') && s.type === 'https')
    expect(directHttps).toMatchObject({ type: 'https', server: '2001:4860:4860::8888', server_port: 443 })

    const bulk = [
      'vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?security=tls#100%',
      'trojan://secret@5.6.7.8:443#HK-Valid',
    ].join('\n')
    const parsedShare = parseLocalProxyTextFallback(bulk)
    expect(parsedShare.endpoints).toHaveLength(2)
    expect(parsedShare.endpoints[0].name).toBe('100%')
    expect(parsedShare.endpoints[1].name).toBe('HK-Valid')

    const unindentedYaml = [
      'proxies:',
      '- name: HK-1',
      '  type: trojan',
      '  server: hk1.example.com',
      '  port: 443',
      '  password: pw1',
      '- name: JP-1',
      '  type: vless',
      '  server: jp1.example.com',
      '  port: 443',
      '  uuid: 11111111-1111-4111-8111-111111111111',
      'proxy-groups:',
      '- name: PROXY',
    ].join('\n')
    const parsedYaml = parseLocalProxyTextFallback(unindentedYaml)
    expect(parsedYaml.endpoints.map(e => e.name)).toEqual(['HK-1', 'JP-1'])
  })

  it('compiles bypass_cn with geosite-private, geosite-cn, geoip-cn rules and migrates legacy single-server fallback DNS', () => {
    const cfg = defaultLocalProxyConfig()
    const bundle = compileLocalProxyBundle(cfg)
    const ruleIds = bundle.rules.map(r => r.id)
    expect(ruleIds).toContain('preset-private-direct')
    expect(ruleIds).toContain('preset-cn-geosite-direct')
    expect(ruleIds).toContain('preset-cn-direct')
    expect(ruleIds).toContain('preset-cn-geoip-direct')

    const geoipRule = bundle.rules.find(r => r.id === 'preset-cn-geoip-direct')
    expect(geoipRule).toMatchObject({
      rule_set: ['geoip-cn'],
      no_resolve: true,
      target: 'DIRECT',
    })
    const geositeRule = bundle.rules.find(r => r.id === 'preset-cn-geosite-direct')
    expect(geositeRule).toMatchObject({
      rule_set: ['geosite-cn'],
      target: 'DIRECT',
    })
    expect(ruleIds.indexOf('preset-cn-geoip-direct')).toBeLessThan(
      ruleIds.indexOf('preset-overseas-proxy'),
    )
    expect(bundle.dns.rules.find(r => r.id === 'local-direct-cn')?.rule_sets).toEqual(
      expect.arrayContaining(['geosite-private', 'geosite-cn']),
    )

    // Plaintext fallback domestic DNS also prepends `local` LAN resolver.
    const plainFallback = defaultLocalProxyConfig()
    plainFallback.dns.upstreamStrategy = 'fallback'
    plainFallback.dns.domesticServer = '114.114.114.114'
    const fbBundle = compileLocalProxyBundle(plainFallback)
    expect(fbBundle.dns.servers.find(s => s.tag === 'direct-dns')).toEqual({
      type: 'group',
      tag: 'direct-dns',
      servers: ['direct-dns-0', 'direct-dns-1'],
      strategy: 'fallback',
    })
    expect(fbBundle.dns.servers.find(s => s.tag === 'direct-dns-0')?.type).toBe('local')

    // Schema v2 -> v3 migration upgrades legacy unmodified fallback + 223.5.5.5 to race mode.
    const migrated = normalizeLocalProxyConfig({
      schemaVersion: 2,
      dns: {
        ...defaultLocalProxyConfig().dns,
        upstreamStrategy: 'fallback',
        domesticServer: '223.5.5.5',
      },
    })
    expect(migrated.schemaVersion).toBe(CURRENT_LOCAL_PROXY_SCHEMA_VERSION)
    expect(migrated.dns.upstreamStrategy).toBe('race')
    expect(migrated.dns.domesticServer).toBe('223.5.5.5\n119.29.29.29')

    // Custom domestic DNS in v2 fallback mode is preserved untouched.
    const customV2 = normalizeLocalProxyConfig({
      schemaVersion: 2,
      dns: {
        ...defaultLocalProxyConfig().dns,
        upstreamStrategy: 'fallback',
        domesticServer: '10.0.3.2',
      },
    })
    expect(customV2.dns.upstreamStrategy).toBe('fallback')
    expect(customV2.dns.domesticServer).toBe('10.0.3.2')
  })
})
