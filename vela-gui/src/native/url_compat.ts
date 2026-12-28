export interface ParsedAuthorityUrl {
  protocol: string
  username: string
  password: string
  hostname: string
  port: string
  pathname: string
  search: string
  searchParams: URLSearchParams
  hash: string
  readonly href: string
}

const SPECIAL_PROTOCOLS = new Set(['http:', 'https:', 'ws:', 'wss:', 'ftp:'])
const SCHEME_AUTHORITY_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//
const EXPLICIT_PORT_RE = /^(?:\[[^\]]+\]|[^:]+):(\d+)$/

function wrapNativeUrl(nativeUrl: URL): ParsedAuthorityUrl {
  return {
    get protocol() {
      return nativeUrl.protocol
    },
    set protocol(value: string) {
      nativeUrl.protocol = value
    },
    get username() {
      return nativeUrl.username
    },
    set username(value: string) {
      nativeUrl.username = value
    },
    get password() {
      return nativeUrl.password
    },
    set password(value: string) {
      nativeUrl.password = value
    },
    get hostname() {
      return nativeUrl.hostname
    },
    set hostname(value: string) {
      nativeUrl.hostname = value
    },
    get port() {
      return nativeUrl.port
    },
    set port(value: string) {
      nativeUrl.port = value
    },
    get pathname() {
      return nativeUrl.pathname
    },
    set pathname(value: string) {
      nativeUrl.pathname = value
    },
    get search() {
      return nativeUrl.search
    },
    set search(value: string) {
      nativeUrl.search = value
    },
    get searchParams() {
      return nativeUrl.searchParams
    },
    get hash() {
      return nativeUrl.hash
    },
    set hash(value: string) {
      nativeUrl.hash = value
    },
    get href() {
      return nativeUrl.href
    },
  }
}

// 兼容旧版 Android System WebView：非特殊协议（udp/tcp/quic/tls/socks5/vless 等）
// 在旧版 Chromium 中会被解析为 opaque path 导致 hostname/port/username 为空，
// 这里统一借由 http:// 解析 authority，并保留显式 :80 端口与非特殊协议空路径语义。
export function parseAuthorityUrl(raw: string): ParsedAuthorityUrl {
  const trimmed = raw.trim()
  const match = SCHEME_AUTHORITY_RE.exec(trimmed)
  if (!match) {
    return wrapNativeUrl(new URL(trimmed))
  }

  const protocol = `${match[1].toLowerCase()}:`
  if (SPECIAL_PROTOCOLS.has(protocol) || protocol === 'file:') {
    return wrapNativeUrl(new URL(trimmed))
  }

  const rest = trimmed.slice(match[0].length)
  const authorityEnd = rest.search(/[/?#]/)
  const rawAuthority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd)
  if (!rawAuthority || rawAuthority.includes('\\')) {
    throw new TypeError('Invalid URL authority')
  }

  const hasExplicitSlash = authorityEnd !== -1 && rest[authorityEnd] === '/'
  const proxy = new URL(`http://${rest}`)

  let port = proxy.port
  if (!port) {
    const atIdx = rawAuthority.lastIndexOf('@')
    const hostPort = atIdx === -1 ? rawAuthority : rawAuthority.slice(atIdx + 1)
    const explicitPort = EXPLICIT_PORT_RE.exec(hostPort)
    if (explicitPort) {
      port = String(Number(explicitPort[1]))
    }
  }

  return {
    protocol,
    username: proxy.username,
    password: proxy.password,
    hostname: proxy.hostname,
    port,
    pathname: hasExplicitSlash ? proxy.pathname : '',
    search: proxy.search,
    searchParams: proxy.searchParams,
    hash: proxy.hash,
    get href() {
      const auth = this.username || this.password
        ? `${this.username}${this.password ? `:${this.password}` : ''}@`
        : ''
      const portPart = this.port ? `:${this.port}` : ''
      const pathPart = this.pathname
        ? (this.pathname.startsWith('/') ? this.pathname : `/${this.pathname}`)
        : ''
      return `${this.protocol}//${auth}${this.hostname}${portPart}${pathPart}${this.search}${this.hash}`
    },
  }
}
