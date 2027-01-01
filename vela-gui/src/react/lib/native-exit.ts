import type * as NetworkTypes from '../../../../vela-web/frontend-lib/src/types/network';
import { parseAuthorityUrl } from '../../native/url_compat';

export interface NativeProxyExitDraft {
  enabled: boolean;
  listenPort: number;
  sni: string;
  privateKey: string;
  publicKey: string;
  shortId: string;
  serviceId: string;
  region: string;
  parallelLanes: number;
  publicEndpoints: string[];
  extraParams?: Array<[string, string]>;
}

export const DEFAULT_NATIVE_EXIT_PORT = 8443;
export const DEFAULT_NATIVE_EXIT_SNI = 'www.microsoft.com';
export const DEFAULT_NATIVE_EXIT_LANES = 2;

const KNOWN_NATIVE_EXIT_QUERY_KEYS = new Set([
  'dest',
  'private_key',
  'priv',
  'short_id',
  'sids',
  'mode',
  'service_id',
  'region',
  'parallel_lanes',
  'lanes',
  'endpoints',
]);

function safeDecodeQueryComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

// Parse query string using RFC 3986 percent-decoding instead of application/x-www-form-urlencoded,
// so legacy unencoded '+' in base64 private_key values is preserved as '+' rather than turned into ' '.
function parseRawQueryParams(search: string): Array<[string, string]> {
  const raw = search.startsWith('?') ? search.slice(1) : search;
  if (!raw) return [];
  const entries: Array<[string, string]> = [];
  for (const part of raw.split('&')) {
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const rawVal = eqIdx === -1 ? '' : part.slice(eqIdx + 1);
    const key = safeDecodeQueryComponent(rawKey);
    const val = safeDecodeQueryComponent(rawVal);
    if (key) entries.push([key, val]);
  }
  return entries;
}

function getQueryParam(entries: Array<[string, string]>, ...keys: string[]): string {
  for (const target of keys) {
    const found = entries.find(([k]) => k === target);
    if (found) return found[1];
  }
  return '';
}

function parseDestToSniInput(rawDest: string): string {
  const trimmed = rawDest.trim();
  if (!trimmed) return DEFAULT_NATIVE_EXIT_SNI;
  const bracketMatch = /^(\[[^\]]+\])(?::(\d+))?$/.exec(trimmed);
  if (bracketMatch) {
    const [, host, port] = bracketMatch;
    if (!port || port === '443') return host;
    return `${host}:${port}`;
  }
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon > 0 && trimmed.indexOf(':') === lastColon) {
    const host = trimmed.slice(0, lastColon).trim();
    const port = trimmed.slice(lastColon + 1).trim();
    if (!host) return DEFAULT_NATIVE_EXIT_SNI;
    if (!port || port === '443') return host;
    return `${host}:${port}`;
  }
  return trimmed;
}

function formatDestFromSniInput(rawSni: string): string {
  const trimmed = rawSni.trim() || DEFAULT_NATIVE_EXIT_SNI;
  const bracketMatch = /^(\[[^\]]+\])(?::(\d+))?$/.exec(trimmed);
  if (bracketMatch) {
    const [, host, port] = bracketMatch;
    return `${host}:${port || '443'}`;
  }
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon > 0 && trimmed.indexOf(':') === lastColon) {
    const host = trimmed.slice(0, lastColon).trim();
    const port = trimmed.slice(lastColon + 1).trim();
    return port ? `${host}:${port}` : `${host}:443`;
  }
  if (trimmed.includes(':')) {
    return `[${trimmed}]:443`;
  }
  return `${trimmed}:443`;
}

export function isNativeProxyExitListener(rawUrl: string): boolean {
  try {
    const parsed = parseAuthorityUrl(rawUrl.trim());
    if (parsed.protocol !== 'reality:') return false;
    const entries = parseRawQueryParams(parsed.search);
    return getQueryParam(entries, 'mode') === 'l3';
  } catch {
    return false;
  }
}

export function defaultNativeProxyExitDraft(serviceId = ''): NativeProxyExitDraft {
  return {
    enabled: false,
    listenPort: DEFAULT_NATIVE_EXIT_PORT,
    sni: DEFAULT_NATIVE_EXIT_SNI,
    privateKey: '',
    publicKey: '',
    shortId: '',
    serviceId,
    region: '',
    parallelLanes: DEFAULT_NATIVE_EXIT_LANES,
    publicEndpoints: [],
    extraParams: [],
  };
}

export function parseNativeProxyExitFromConfig(
  config: Pick<NetworkTypes.NetworkConfig, 'member_role' | 'listener_urls' | 'instance_id'>,
): NativeProxyExitDraft {
  const listeners = Array.isArray(config.listener_urls) ? config.listener_urls : [];
  const matched = listeners.find(isNativeProxyExitListener);
  const fallbackServiceId = config.instance_id ? `exit-${config.instance_id.slice(0, 8)}` : '';
  const base = defaultNativeProxyExitDraft(fallbackServiceId);

  if (!matched) {
    return {
      ...base,
      enabled: config.member_role === 'proxy_exit',
    };
  }

  try {
    const url = parseAuthorityUrl(matched.trim());
    const entries = parseRawQueryParams(url.search);
    const rawPort = Number(url.port);
    const listenPort =
      Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : DEFAULT_NATIVE_EXIT_PORT;
    const rawDest = getQueryParam(entries, 'dest');
    const sni = parseDestToSniInput(rawDest);
    const rawLanes = Number(getQueryParam(entries, 'parallel_lanes', 'lanes') || DEFAULT_NATIVE_EXIT_LANES);
    const parallelLanes = Number.isFinite(rawLanes)
      ? Math.max(1, Math.min(8, Math.round(rawLanes)))
      : DEFAULT_NATIVE_EXIT_LANES;
    const publicEndpoints = getQueryParam(entries, 'endpoints')
      .split(',')
      .map(item => item.trim())
      .filter(Boolean);
    const extraParams = entries.filter(([key]) => !KNOWN_NATIVE_EXIT_QUERY_KEYS.has(key));

    return {
      enabled: config.member_role === 'proxy_exit' || Boolean(matched),
      listenPort,
      sni,
      privateKey: getQueryParam(entries, 'private_key', 'priv').trim(),
      publicKey: '',
      shortId: getQueryParam(entries, 'short_id', 'sids').trim(),
      serviceId: (getQueryParam(entries, 'service_id') || fallbackServiceId).trim(),
      region: getQueryParam(entries, 'region').trim(),
      parallelLanes,
      publicEndpoints,
      extraParams,
    };
  } catch {
    return {
      ...base,
      enabled: config.member_role === 'proxy_exit',
    };
  }
}

function encodeQueryValue(value: string): string {
  return encodeURIComponent(value)
    .replace(/%3A/gi, ':')
    .replace(/%2C/gi, ',')
    .replace(/%5B/gi, '[')
    .replace(/%5D/gi, ']');
}

export function buildNativeProxyExitListenerUrl(draft: NativeProxyExitDraft): string {
  const port = Math.max(1, Math.min(65535, Math.round(Number(draft.listenPort) || DEFAULT_NATIVE_EXIT_PORT)));
  const dest = formatDestFromSniInput(draft.sni);
  const lanes = Math.max(1, Math.min(8, Math.round(Number(draft.parallelLanes) || DEFAULT_NATIVE_EXIT_LANES)));
  const pairs: Array<[string, string]> = [
    ['dest', dest],
    ['private_key', draft.privateKey.trim()],
    ['short_id', draft.shortId.trim()],
    ['mode', 'l3'],
  ];
  if (draft.serviceId.trim()) {
    pairs.push(['service_id', draft.serviceId.trim()]);
  }
  if (draft.region.trim()) {
    pairs.push(['region', draft.region.trim()]);
  }
  pairs.push(['parallel_lanes', String(lanes)]);
  const endpoints = draft.publicEndpoints.map(item => item.trim()).filter(Boolean);
  if (endpoints.length > 0) {
    pairs.push(['endpoints', endpoints.join(',')]);
  }
  const encodedKnown = pairs
    .filter(([, val]) => val.length > 0)
    .map(([key, val]) => `${key}=${encodeQueryValue(val)}`);
  const encodedExtra = (draft.extraParams ?? [])
    .filter(([key]) => key.length > 0 && !KNOWN_NATIVE_EXIT_QUERY_KEYS.has(key))
    .map(([key, val]) => `${encodeURIComponent(key)}=${encodeQueryValue(val)}`);
  const query = [...encodedKnown, ...encodedExtra].join('&');
  return `reality://0.0.0.0:${port}?${query}`;
}

export function applyNativeProxyExitToConfig(
  config: Pick<NetworkTypes.NetworkConfig, 'listener_urls' | 'member_role'>,
  draft: NativeProxyExitDraft,
): { member_role: string; listener_urls: string[] } {
  const otherListeners = (config.listener_urls ?? []).filter(url => !isNativeProxyExitListener(url));
  if (!draft.enabled) {
    return {
      member_role: 'mesh',
      listener_urls: otherListeners,
    };
  }
  return {
    member_role: 'proxy_exit',
    listener_urls: [...otherListeners, buildNativeProxyExitListenerUrl(draft)],
  };
}

export function validateNativeProxyExitDraft(draft: NativeProxyExitDraft): string | undefined {
  if (!draft.enabled) return undefined;
  if (!Number.isInteger(draft.listenPort) || draft.listenPort < 1 || draft.listenPort > 65535) {
    return '监听端口需在 1-65535 之间';
  }
  const trimmedSni = draft.sni.trim();
  if (!trimmedSni) {
    return '请填写 REALITY SNI';
  }
  const bracketPortMatch = /^\[([^\]]+)\]:(.*)$/.exec(trimmedSni);
  if (bracketPortMatch) {
    const [, host, portText] = bracketPortMatch;
    const portNum = Number(portText);
    if (!host.trim() || !/^\d+$/.test(portText) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return 'REALITY 目标端口需在 1-65535 之间';
    }
  } else if (trimmedSni.includes(':') && trimmedSni.indexOf(':') === trimmedSni.lastIndexOf(':')) {
    const [host, portText] = trimmedSni.split(':');
    const portNum = Number(portText);
    if (!host.trim() || !/^\d+$/.test(portText) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return 'REALITY 目标端口需在 1-65535 之间';
    }
  }
  if (!draft.privateKey.trim() || !draft.shortId.trim()) {
    return '请填写或生成 REALITY 私钥与 Short ID';
  }
  if (!draft.serviceId.trim()) {
    return '请填写稳定的服务标识 (service_id)';
  }
  if (!Number.isInteger(draft.parallelLanes) || draft.parallelLanes < 1 || draft.parallelLanes > 8) {
    return '并发通道数需在 1-8 之间';
  }
  return undefined;
}
