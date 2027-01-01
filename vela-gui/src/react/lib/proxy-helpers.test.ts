import { describe, expect, it } from 'vitest';
import type { LocalProxyEndpoint } from '../../native/local_proxy';
import {
  assignStableSubscriptionEndpoints,
  isValidDstPortEntry,
  validateProxyCidrSettings,
  validateProxyRuleValue,
} from './proxy-helpers';

function makeEndpoint(name: string, server: string, port: number, protocol: 'vless' | 'trojan' = 'vless'): LocalProxyEndpoint {
  return {
    id: 'tmp',
    name,
    kind: 'external',
    region: '',
    tags: [protocol],
    enabled: false,
    weight: 1,
    external: {
      server,
      port,
      udp: true,
      transport: { network: 'tcp', tls: true },
      protocol: protocol === 'vless' ? { protocol: 'vless', uuid: 'u' } : { protocol: 'trojan', password: 'p' },
    },
  };
}

describe('stable subscription endpoint IDs', () => {
  it('assigns identical IDs regardless of provider ordering and disambiguates duplicates', () => {
    const a = makeEndpoint('香港 01', 'hk1.example.com', 443, 'vless');
    const b = makeEndpoint('日本 01', 'jp1.example.com', 8443, 'trojan');
    const aDup = makeEndpoint('香港 01', 'HK1.EXAMPLE.COM', 443, 'vless');

    const first = assignStableSubscriptionEndpoints('profile-1', [a, b, aDup]);
    const reordered = assignStableSubscriptionEndpoints('profile-1', [b, a, aDup]);

    expect(first[0].id).toMatch(/^sub:profile-1:[0-9a-f]{16}$/);
    expect(first[0].id).toBe(reordered[1].id);
    expect(first[1].id).toBe(reordered[0].id);
    expect(first[2].id).toBe(`${first[0].id}:2`);
    expect(reordered[2].id).toBe(`${first[0].id}:2`);
    expect(first.every(ep => ep.enabled)).toBe(true);
  });
});

describe('proxy CIDR and rule validation', () => {
  it('validates customBypassCidrs, fakeipV4Range, and fakeipV6Range', () => {
    expect(
      validateProxyCidrSettings({
        customBypassCidrs: ['10.20.0.0/16', '2001:db8::/32'],
        fakeipV4Range: '198.18.0.0/15',
        fakeipV6Range: 'fc00:f853:ccd:e793::/64',
      }),
    ).toBeUndefined();

    expect(
      validateProxyCidrSettings({
        customBypassCidrs: ['10.0.0.0/08'],
        fakeipV4Range: '198.18.0.0/15',
        fakeipV6Range: 'fc00:f853:ccd:e793::/64',
      }),
    ).toBeDefined();

    expect(
      validateProxyCidrSettings({
        customBypassCidrs: [],
        fakeipV4Range: 'fc00::/64',
        fakeipV6Range: 'fc00:f853:ccd:e793::/64',
      }),
    ).toBeDefined();

    expect(
      validateProxyCidrSettings({
        customBypassCidrs: [],
        fakeipV4Range: '198.18.0.0/15',
        fakeipV6Range: '198.18.0.0/15',
      }),
    ).toBeDefined();
  });

  it('validates ip_cidr, src_ip_cidr, dst_port, and domain_regex rule values', () => {
    expect(validateProxyRuleValue('ip_cidr', '8.8.8.8/32, 2001:db8::/48')).toBeUndefined();
    expect(validateProxyRuleValue('ip_cidr', '08.8.8.8/32')).toBeDefined();
    expect(validateProxyRuleValue('src_ip_cidr', '192.168.1.0/24')).toBeUndefined();
    expect(validateProxyRuleValue('src_ip_cidr', 'not-a-cidr')).toBeDefined();

    expect(validateProxyRuleValue('dst_port', '80, 443, 8000-8080')).toBeUndefined();
    expect(validateProxyRuleValue('dst_port', '0')).toBeDefined();
    expect(validateProxyRuleValue('dst_port', '65536')).toBeDefined();
    expect(validateProxyRuleValue('dst_port', '8080-8000')).toBeDefined();
    expect(validateProxyRuleValue('dst_port', '080')).toBeDefined();
    expect(isValidDstPortEntry('443')).toBe(true);
    expect(isValidDstPortEntry('1-65535')).toBe(true);

    expect(validateProxyRuleValue('domain_regex', '^api\\d{1,3}\\.example\\.com$')).toBeUndefined();
    expect(validateProxyRuleValue('domain_regex', '[unterminated(')).toBeDefined();
  });
});
