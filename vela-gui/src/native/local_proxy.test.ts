import { describe, expect, it } from 'vitest'
import {
  compileLocalProxyBundle,
  defaultLocalProxyConfig,
  parseLocalProxyTextFallback,
  parseSingleShareUri,
  protocolBadge,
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
})
