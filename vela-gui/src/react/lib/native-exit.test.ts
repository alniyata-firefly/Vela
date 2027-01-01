import { describe, expect, it } from 'vitest';
import {
  applyNativeProxyExitToConfig,
  buildNativeProxyExitListenerUrl,
  parseNativeProxyExitFromConfig,
  validateNativeProxyExitDraft,
} from './native-exit';
import { NetworkTypes } from './shared';

describe('native-exit listener parsing and compilation', () => {
  it('preserves non-443 dest port on parse and round-trip while keeping default 443 normalized', () => {
    const base = NetworkTypes.DEFAULT_NETWORK_CONFIG();
    const withCustomPort = {
      ...base,
      member_role: 'proxy_exit',
      listener_urls: [
        'reality://0.0.0.0:8443?dest=cdn.example.com:9443&private_key=abc123&short_id=a1b2c3d4&mode=l3&service_id=exit-hk&parallel_lanes=3',
      ],
    };

    const parsed = parseNativeProxyExitFromConfig(withCustomPort);
    expect(parsed.sni).toBe('cdn.example.com:9443');
    expect(validateNativeProxyExitDraft(parsed)).toBeUndefined();

    const rebuilt = buildNativeProxyExitListenerUrl(parsed);
    expect(rebuilt).toContain('dest=cdn.example.com:9443');
    expect(rebuilt).not.toContain('cdn.example.com:9443:443');

    const withIpv6Port = {
      ...base,
      member_role: 'proxy_exit',
      listener_urls: [
        'reality://0.0.0.0:8443?dest=[2001:db8::1]:8443&private_key=abc123&short_id=a1b2c3d4&mode=l3&service_id=exit-v6',
      ],
    };
    const parsedV6 = parseNativeProxyExitFromConfig(withIpv6Port);
    expect(parsedV6.sni).toBe('[2001:db8::1]:8443');
    expect(buildNativeProxyExitListenerUrl(parsedV6)).toContain('dest=[2001:db8::1]:8443');

    const withDefaultIpv6Port = {
      ...base,
      member_role: 'proxy_exit',
      listener_urls: [
        'reality://0.0.0.0:8443?dest=[2001:db8::1]:443&private_key=abc123&short_id=a1b2c3d4&mode=l3&service_id=exit-v6',
      ],
    };
    const parsedDefaultV6 = parseNativeProxyExitFromConfig(withDefaultIpv6Port);
    expect(parsedDefaultV6.sni).toBe('[2001:db8::1]');
    expect(buildNativeProxyExitListenerUrl(parsedDefaultV6)).toContain('dest=[2001:db8::1]:443');
  });

  it('preserves unknown query params across parse and apply round-trip', () => {
    const base = NetworkTypes.DEFAULT_NETWORK_CONFIG();
    const original = {
      ...base,
      member_role: 'proxy_exit',
      listener_urls: [
        'tcp://0.0.0.0:11010',
        'reality://0.0.0.0:8443?dest=www.microsoft.com:443&private_key=testkey&short_id=deadbeef&mode=l3&service_id=exit-1&xver=1&max_time_diff=60000&server_names=a.example.com,b.example.com',
      ],
    };

    const parsed = parseNativeProxyExitFromConfig(original);
    expect(parsed.extraParams).toEqual([
      ['xver', '1'],
      ['max_time_diff', '60000'],
      ['server_names', 'a.example.com,b.example.com'],
    ]);

    const applied = applyNativeProxyExitToConfig(original, { ...parsed, region: 'JP' });
    const l3 = applied.listener_urls.find(url => url.startsWith('reality://'));
    expect(l3).toBeDefined();
    expect(l3).toContain('region=JP');
    expect(l3).toContain('xver=1');
    expect(l3).toContain('max_time_diff=60000');
    expect(l3).toContain('server_names=a.example.com,b.example.com');
  });

  it('preserves legacy raw + and percent-encoded %2B in private_key without turning + into space', () => {
    const base = NetworkTypes.DEFAULT_NETWORK_CONFIG();
    const rawPlusConfig = {
      ...base,
      member_role: 'proxy_exit',
      listener_urls: [
        'reality://0.0.0.0:8443?dest=www.microsoft.com:443&private_key=abc+def/123+xyz=&short_id=a1b2&mode=l3&service_id=exit-plus',
      ],
    };
    const parsedRaw = parseNativeProxyExitFromConfig(rawPlusConfig);
    expect(parsedRaw.privateKey).toBe('abc+def/123+xyz=');

    const rebuilt = buildNativeProxyExitListenerUrl(parsedRaw);
    expect(rebuilt).toContain('private_key=abc%2Bdef%2F123%2Bxyz%3D');

    const reparsed = parseNativeProxyExitFromConfig({
      ...base,
      member_role: 'proxy_exit',
      listener_urls: [rebuilt],
    });
    expect(reparsed.privateKey).toBe('abc+def/123+xyz=');
  });

  it('rejects invalid dest port in sni during draft validation', () => {
    const baseDraft = {
      enabled: true,
      listenPort: 8443,
      sni: 'www.microsoft.com:0',
      privateKey: 'privkey',
      publicKey: '',
      shortId: 'a1b2',
      serviceId: 'exit-1',
      region: '',
      parallelLanes: 2,
      publicEndpoints: [],
    };
    expect(validateNativeProxyExitDraft(baseDraft)).toBeDefined();
    expect(validateNativeProxyExitDraft({ ...baseDraft, sni: 'www.microsoft.com:70000' })).toBeDefined();
    expect(validateNativeProxyExitDraft({ ...baseDraft, sni: 'www.microsoft.com:abc' })).toBeDefined();
    expect(validateNativeProxyExitDraft({ ...baseDraft, sni: '[2001:db8::1]:99999' })).toBeDefined();
    expect(validateNativeProxyExitDraft({ ...baseDraft, sni: 'www.microsoft.com:8443' })).toBeUndefined();
    expect(validateNativeProxyExitDraft({ ...baseDraft, sni: '[2001:db8::1]:8443' })).toBeUndefined();
  });
});
