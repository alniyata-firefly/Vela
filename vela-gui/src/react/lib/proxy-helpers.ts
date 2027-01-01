import type { LocalProxyEndpoint, LocalRuleMatchType } from '../../native/local_proxy';
import { isValidCidr, isValidIpv4Cidr, isValidIpv6Cidr } from './node-config';

const FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
const FNV_PRIME_64 = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;
const CANONICAL_PORT_RE = /^[1-9]\d{0,4}$/;

function fnv1a64Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_BASIS_64;
  for (const byte of bytes) {
    hash ^= BigInt(byte);
    hash = (hash * FNV_PRIME_64) & MASK_64;
  }
  return hash.toString(16).padStart(16, '0');
}

function stableEndpointSignature(ep: LocalProxyEndpoint): string {
  const proto = ep.external?.protocol?.protocol ?? ep.kind;
  const server = (ep.external?.server ?? ep.native_peer_ip ?? '').trim().toLowerCase();
  const port = ep.external?.port ?? ep.native_l3?.reality_listen_port ?? 0;
  const name = ep.name.trim();
  return `${proto}|${server}|${port}|${name}`;
}

export function assignStableSubscriptionEndpoints(
  profileId: string,
  endpoints: LocalProxyEndpoint[],
): LocalProxyEndpoint[] {
  const counts = new Map<string, number>();
  return endpoints.map(ep => {
    const baseKey = fnv1a64Hex(stableEndpointSignature(ep));
    const seen = (counts.get(baseKey) ?? 0) + 1;
    counts.set(baseKey, seen);
    const id = seen === 1 ? `sub:${profileId}:${baseKey}` : `sub:${profileId}:${baseKey}:${seen}`;
    return {
      ...ep,
      id,
      enabled: true,
    };
  });
}

export function isValidDstPortEntry(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  const parts = trimmed.split('-');
  if (parts.length > 2) return false;
  if (!parts.every(part => CANONICAL_PORT_RE.test(part))) return false;
  const nums = parts.map(Number);
  if (nums.some(port => !Number.isInteger(port) || port < 1 || port > 65535)) return false;
  return parts.length === 1 || nums[0] <= nums[1];
}

export function validateProxyRuleValue(matchType: LocalRuleMatchType, rawValue: string): string | undefined {
  const trimmed = rawValue.trim();
  if (!trimmed) return '请填写规则匹配值';

  if (matchType === 'domain_regex') {
    try {
      void new RegExp(trimmed);
      return undefined;
    } catch {
      return 'DOMAIN-REGEX 正则表达式语法无效';
    }
  }

  const values = trimmed
    .split(',')
    .map(item => item.trim())
    .filter(Boolean);
  if (values.length === 0) {
    return '请填写有效的规则匹配值';
  }

  if (matchType === 'ip_cidr' || matchType === 'src_ip_cidr') {
    const invalid = values.find(item => !isValidCidr(item));
    if (invalid) {
      return `${matchType === 'ip_cidr' ? 'IP-CIDR' : 'SRC-IP-CIDR'} 格式无效：${invalid}`;
    }
  } else if (matchType === 'dst_port') {
    const invalid = values.find(item => !isValidDstPortEntry(item));
    if (invalid) {
      return `DST-PORT 端口格式无效（需为 1-65535 或起止范围）：${invalid}`;
    }
  }

  return undefined;
}

export function validateProxyCidrSettings(input: {
  customBypassCidrs: string[];
  fakeipV4Range: string;
  fakeipV6Range: string;
}): string | undefined {
  const invalidBypass = input.customBypassCidrs.find(cidr => !isValidCidr(cidr));
  if (invalidBypass) {
    return `自定义直连绕过网段格式无效：${invalidBypass}`;
  }

  const v4 = input.fakeipV4Range.trim();
  if (v4 && !isValidIpv4Cidr(v4)) {
    return `FakeIP IPv4 网段格式无效：${v4}`;
  }

  const v6 = input.fakeipV6Range.trim();
  if (v6 && !isValidIpv6Cidr(v6)) {
    return `FakeIP IPv6 网段格式无效：${v6}`;
  }

  return undefined;
}
