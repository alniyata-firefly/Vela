import { describe, expect, it } from 'vitest';
import {
  applyNativeProxyExitToConfig,
  parseNativeProxyExitFromConfig,
  validateNativeProxyExitDraft,
} from './native-exit';
import {
  applyNodePatch,
  isValidCidr,
  isValidIp,
  parseUint64Input,
  prepareNodeParametersForBackend,
  validateNodeParameters,
} from './node-config';
import { NetworkTypes } from './shared';
import { normalizeUplinkForTarget, supportsUplinkSelectionForTarget } from './uplink-capabilities';

describe('client configuration boundaries', () => {
  it('preserves IPv6 preference, uint64 limits, and peer public keys through native JSON', () => {
    const config = NetworkTypes.DEFAULT_NETWORK_CONFIG();
    config.peer_urls = ['udp://192.0.2.1:11010'];
    config.peers = [{ uri: config.peer_urls[0], peer_public_key: 'test-peer-key' }];
    config.prefer_ipv6 = true;
    config.instance_recv_bps_limit = '9007199254740993';
    const result = NetworkTypes.normalizeNetworkConfig(NetworkTypes.toBackendNetworkConfig(config));
    expect(result.prefer_ipv6).toBe(true);
    expect(result.instance_recv_bps_limit).toBe('9007199254740993');
    expect(result.peers[0].peer_public_key).toBe('test-peer-key');
  });
  it('compiles public server and standalone choices into their effective native peer lists', () => {
    const config = NetworkTypes.DEFAULT_NETWORK_CONFIG();
    config.peer_urls = ['udp://192.0.2.2:11010'];
    config.networking_method = NetworkTypes.NetworkingMethod.PublicServer;
    config.public_server_url = 'udp://192.0.2.1:11010';
    const server = NetworkTypes.toBackendNetworkConfig(config);
    expect(server.peer_urls).toEqual(['udp://192.0.2.1:11010']);
    config.networking_method = NetworkTypes.NetworkingMethod.Standalone;
    expect(NetworkTypes.toBackendNetworkConfig(config).peer_urls ?? []).toEqual([]);
  });
  it('compiles a temporary credential into secure identity without a shared network secret', () => {
    const config = NetworkTypes.DEFAULT_NETWORK_CONFIG();
    config.network_secret = 'unused-secret'; config.credential_secret = 'test-device-credential';
    const native = NetworkTypes.toBackendNetworkConfig(config);
    expect(native.network_secret).toBeUndefined();
    expect(native.secure_mode?.enabled).toBe(true);
    expect(native.secure_mode?.local_private_key).toBe('test-device-credential');
  });
  it('rejects invalid or overflowing rates without rounding', () => {
    expect(parseUint64Input('18446744073709551615')).toEqual({ valid: true, value: '18446744073709551615' });
    for (const input of ['18446744073709551616', '-1', '1.5', '1e3']) expect(parseUint64Input(input).valid).toBe(false);
  });
  it('validates IPv6 prefix providers and forwarding endpoints', () => {
    expect(validateNodeParameters({ ipv6_public_addr_provider: true, ipv6_public_addr_prefix: '2001:db8::/64' })).toEqual([]);
    expect(validateNodeParameters({ ipv6_public_addr_provider: true, ipv6_public_addr_prefix: '10.0.0.0/24' })).toContainEqual({ path: 'ipv6_public_addr_prefix', key: 'errors.ipv6Cidr', values: undefined });
    const valid = { proto: 'udp', bind_ip: '::', bind_port: 5353, dst_ip: '2001:db8::2', dst_port: 53 };
    expect(validateNodeParameters({ port_forwards: [valid] })).toEqual([]);
    expect(prepareNodeParametersForBackend({ port_forwards: [valid] }).port_forwards).toEqual([{ ...valid, bind_ip: '[::]', dst_ip: '[2001:db8::2]' }]);
    expect(validateNodeParameters({ port_forwards: [{ ...valid, dst_port: 65536 }] }).some(issue => issue.path === 'port_forwards.0.dst_port')).toBe(true);
  });

  it('rejects leading zeros in IPv4 octets and CIDR prefixes and enforces matching brackets in port_forwards', () => {
    expect(isValidIp('0.0.0.0')).toBe(true);
    expect(isValidIp('10.0.0.1')).toBe(true);
    expect(isValidIp('2001:db8::1')).toBe(true);
    expect(isValidIp('01.2.3.4')).toBe(false);
    expect(isValidIp('10.00.0.1')).toBe(false);
    expect(isValidIp('::ffff:01.2.3.4')).toBe(false);

    expect(isValidCidr('0.0.0.0/0')).toBe(true);
    expect(isValidCidr('10.0.0.0/8')).toBe(true);
    expect(isValidCidr('2001:db8::/64')).toBe(true);
    expect(isValidCidr('01.2.3.0/24')).toBe(false);
    expect(isValidCidr('10.0.0.0/08')).toBe(false);
    expect(isValidCidr('10.0.0.0/00')).toBe(false);
    expect(isValidCidr('2001:db8::/064')).toBe(false);

    expect(
      validateNodeParameters({
        enable_manual_routes: true,
        routes: ['10.0.0.0/08'],
      }).some(issue => issue.path === 'routes'),
    ).toBe(true);

    expect(
      validateNodeParameters({
        port_forwards: [{ proto: 'tcp', bind_ip: '[::1]', bind_port: 8080, dst_ip: '[2001:db8::2]', dst_port: 80 }],
      }),
    ).toEqual([]);

    for (const badIp of ['[::1', '::1]', '[1.2.3.4]', '[[::1]]', '01.2.3.4']) {
      expect(
        validateNodeParameters({
          port_forwards: [{ proto: 'tcp', bind_ip: badIp, bind_port: 8080, dst_ip: '127.0.0.1', dst_port: 80 }],
        }).some(issue => issue.path === 'port_forwards.0.bind_ip'),
      ).toBe(true);
    }

    expect(
      validateNodeParameters({
        vpn_portal_config: { wireguard_listen: '[1.2.3.4]:11010', clients: [] },
      }).some(issue => issue.path === 'vpn_portal_config.wireguard_listen'),
    ).toBe(true);
  });
});


describe('uplink interface policy', () => {
  it('validates allowlists and clears manual selection when switching to automatic', () => {
    const manual = { uplink: { mode: 'manual', interfaces: ['eth0', 'Ethernet 2'] }, mtu: 1280 };
    expect(validateNodeParameters(manual)).toEqual([]);
    for (const interfaces of [[], ['eth0', 'eth0'], [' eth0'], ['eth0\0']]) expect(validateNodeParameters({ uplink: { mode: 'manual', interfaces } })[0].key).toBe('errors.uplinkInterfaces');
    expect(validateNodeParameters({ uplink: { mode: 'unknown' } })[0].key).toBe('errors.uplinkMode');
    const reset = applyNodePatch(manual, { uplink: { mode: 'auto', interfaces: [] } });
    expect(validateNodeParameters(reset)).toEqual([]);
    expect(reset.uplink).toEqual({ mode: 'auto', interfaces: [] });
    expect(manual.uplink.interfaces).toEqual(['eth0', 'Ethernet 2']);
  });
});


describe('uplink target capabilities', () => {
  it('hides local mobile controls without restricting a mobile viewer of a remote Core', () => {
    for (const platform of ['android', 'ios']) {
      expect(supportsUplinkSelectionForTarget(platform, { mode: 'normal' })).toBe(false);
      expect(supportsUplinkSelectionForTarget(platform, { mode: 'service' })).toBe(false);
      expect(supportsUplinkSelectionForTarget(platform, { mode: 'remote' })).toBe(true);
    }
    for (const platform of ['linux', 'windows', 'macos']) expect(supportsUplinkSelectionForTarget(platform, { mode: 'normal' })).toBe(true);
  });
  it('drops imported local mobile policy while preserving every remote field and the original object', () => {
    const source = { uplink: { mode: 'manual', interfaces: ['eth0'] }, mtu: 1280, future: { keep: true } };
    const local = normalizeUplinkForTarget(source, false);
    expect(local).toEqual({ mtu: 1280, future: { keep: true }, bind_device: false });
    expect(normalizeUplinkForTarget(source, true)).toEqual(source);
    expect(source.uplink).toEqual({ mode: 'manual', interfaces: ['eth0'] });
    expect(local.future).toBe(source.future);
  });
});

describe('compression configuration', () => {
  it('accepts supported wire enums and preserves explicit Off', () => {
    for (const data_compress_algo of [undefined, 1, 2, 3, 4]) expect(validateNodeParameters({ data_compress_algo })).toEqual([]);
    for (const data_compress_algo of [0, 5, 'Zstd', true]) expect(validateNodeParameters({ data_compress_algo })[0].key).toBe('errors.compression');
    expect(applyNodePatch({ data_compress_algo: 2, mtu: 1280 }, { data_compress_algo: 1 })).toEqual({ data_compress_algo: 1, mtu: 1280 });
    expect(applyNodePatch({ data_compress_algo: 2, mtu: 1280 }, { data_compress_algo: undefined })).toEqual({ mtu: 1280 });
  });
});

describe('self-managed native proxy exit listener compilation', () => {
  it('compiles and round-trips reality mode=l3 listener and member_role=proxy_exit', () => {
    const config = NetworkTypes.DEFAULT_NETWORK_CONFIG();
    const draft = {
      enabled: true,
      listenPort: 8443,
      sni: 'www.microsoft.com',
      privateKey: 'privkey-base64',
      publicKey: 'pubkey-base64',
      shortId: 'a1b2c3d4',
      serviceId: 'hk-exit-01',
      region: 'HK',
      parallelLanes: 4,
      publicEndpoints: ['203.0.113.10:8443', '[2001:db8::1]:8443'],
    };
    expect(validateNativeProxyExitDraft(draft)).toBeUndefined();

    const patched = { ...config, ...applyNativeProxyExitToConfig(config, draft) };
    expect(patched.member_role).toBe('proxy_exit');
    expect(validateNodeParameters(patched as unknown as Record<string, unknown>)).toEqual([]);

    const l3 = patched.listener_urls.find(u => u.startsWith('reality://0.0.0.0:8443?'));
    expect(l3).toBeDefined();
    expect(l3).toContain('dest=www.microsoft.com:443');
    expect(l3).toContain('private_key=privkey-base64');
    expect(l3).toContain('short_id=a1b2c3d4');
    expect(l3).toContain('mode=l3');
    expect(l3).toContain('service_id=hk-exit-01');
    expect(l3).toContain('region=HK');
    expect(l3).toContain('parallel_lanes=4');
    expect(l3).toContain('endpoints=203.0.113.10:8443,[2001:db8::1]:8443');

    const parsed = parseNativeProxyExitFromConfig(patched);
    expect(parsed.enabled).toBe(true);
    expect(parsed.listenPort).toBe(8443);
    expect(parsed.sni).toBe('www.microsoft.com');
    expect(parsed.privateKey).toBe('privkey-base64');
    expect(parsed.shortId).toBe('a1b2c3d4');
    expect(parsed.serviceId).toBe('hk-exit-01');
    expect(parsed.region).toBe('HK');
    expect(parsed.parallelLanes).toBe(4);
    expect(parsed.publicEndpoints).toEqual(['203.0.113.10:8443', '[2001:db8::1]:8443']);

    // Turning off removes reality mode=l3 listener while preserving mesh listeners.
    const disabled = applyNativeProxyExitToConfig(patched, { ...draft, enabled: false });
    expect(disabled.member_role).toBe('mesh');
    expect(disabled.listener_urls).toEqual(config.listener_urls);
  });
});
