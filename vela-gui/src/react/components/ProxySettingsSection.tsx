import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { getNetworkInterfaces, listInstalledApps, type InstalledAppInfo } from '../../native/backend';
import {
  defaultLocalProxyConfig,
  normalizeLocalProxyConfig,
  parseDnsUpstreamList,
  toggleDnsUpstreamInText,
  type LocalDnsMode,
  type LocalDnsUpstreamStrategy,
  type LocalProxyConfig,
} from '../../native/local_proxy';
import { copyText } from '../../native/bridge';
import { validateProxyCidrSettings } from '../lib/proxy-helpers';
import { Alert, Button, Dialog, Field, Panel, useNotice } from './ui';

const PROBE_URL_PRESETS: Array<{ label: string; url: string }> = [
  { label: 'gstatic', url: 'https://www.gstatic.com/generate_204' },
  { label: 'Google', url: 'https://www.google.com/generate_204' },
  { label: 'Cloudflare', url: 'https://cp.cloudflare.com/generate_204' },
];

const DOMESTIC_DNS_PRESETS: Array<{ label: string; value: string }> = [
  { label: '阿里 UDP', value: '223.5.5.5' },
  { label: '阿里 DoH', value: 'https://dns.alidns.com/dns-query' },
  { label: '腾讯 UDP', value: '119.29.29.29' },
];

const REMOTE_DNS_PRESETS: Array<{ label: string; value: string }> = [
  { label: 'Google DoH', value: 'https://dns.google/dns-query' },
  { label: 'Cloudflare DoH', value: 'https://1.1.1.1/dns-query' },
  { label: 'Google DoT', value: 'tls://8.8.8.8:853' },
];

interface SettingsDraft {
  tunEnabled: boolean;
  tunMtu: number;
  enableIpv6: boolean;
  enableUdp: boolean;
  allowInsecure: boolean;
  bypassLan: boolean;
  customBypassCidrsText: string;
  inboundEnabled: boolean;
  inboundPort: number;
  inboundAllowLan: boolean;
  inboundUsername: string;
  inboundPassword: string;
  systemHttpProxy: boolean;
  probeUrl: string;
  probeIntervalSec: number;
  probeLatencyThresholdMs: number;
  probeToleranceMs: number;
  dnsMode: LocalDnsMode;
  dnsUpstreamStrategy: LocalDnsUpstreamStrategy;
  domesticServer: string;
  remoteServer: string;
  fakeipV4Range: string;
  fakeipV6Range: string;
  fakeipTtlSecs: number;
  hijackPort53: boolean;
  snifferEnabled: boolean;
  reverseMapping: boolean;
  perAppEnabled: boolean;
  appsText: string;
}

function buildSettingsDraft(config: LocalProxyConfig): SettingsDraft {
  const c = normalizeLocalProxyConfig(config);
  return {
    tunEnabled: c.network.tunEnabled,
    tunMtu: c.network.tunMtu,
    enableIpv6: c.network.enableIpv6,
    enableUdp: c.network.enableUdp,
    allowInsecure: c.network.allowInsecure,
    bypassLan: c.bypassLan,
    customBypassCidrsText: c.network.customBypassCidrs.join('\n'),
    inboundEnabled: c.inbound.enabled,
    inboundPort: c.inbound.port,
    inboundAllowLan: c.inbound.allowLan,
    inboundUsername: c.inbound.username,
    inboundPassword: c.inbound.password,
    systemHttpProxy: c.inbound.systemHttpProxy,
    probeUrl: c.probe.url,
    probeIntervalSec: c.probe.intervalSec,
    probeLatencyThresholdMs: c.probe.latencyThresholdMs,
    probeToleranceMs: c.probe.toleranceMs,
    dnsMode: c.dns.mode,
    dnsUpstreamStrategy: c.dns.upstreamStrategy,
    domesticServer: c.dns.domesticServer,
    remoteServer: c.dns.remoteServer,
    fakeipV4Range: c.dns.fakeipV4Range,
    fakeipV6Range: c.dns.fakeipV6Range,
    fakeipTtlSecs: c.dns.fakeipTtlSecs,
    hijackPort53: c.dns.hijackPort53,
    snifferEnabled: c.dns.snifferEnabled,
    reverseMapping: c.dns.reverseMapping,
    perAppEnabled: c.perAppEnabled,
    appsText: c.disallowedApplications.join('\n'),
  };
}

export function ProxySettingsSection({
  config,
  busy,
  platform,
  remoteManaged = false,
  onConfigChange,
}: {
  config: LocalProxyConfig;
  busy: boolean;
  platform?: string;
  remoteManaged?: boolean;
  onConfigChange: (next: LocalProxyConfig) => Promise<boolean>;
}) {
  const notice = useNotice();
  const [saving, setSaving] = useState(false);
  const [settingsDraft, setSettingsDraft] = useState<SettingsDraft>(() => buildSettingsDraft(config));
  const [settingsDirty, setSettingsDirty] = useState(false);
  const [validationError, setValidationError] = useState('');

  const [backupDialogOpen, setBackupDialogOpen] = useState(false);
  const [backupText, setBackupText] = useState('');
  const [backupError, setBackupError] = useState('');
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);

  // Native Android installed apps picker state
  const [installedApps, setInstalledApps] = useState<InstalledAppInfo[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [appSearch, setAppSearch] = useState('');
  const [showSystemApps, setShowSystemApps] = useState(false);
  const [onlySelectedApps, setOnlySelectedApps] = useState(false);
  const [lanHosts, setLanHosts] = useState<string[]>([]);

  const loadApps = useCallback(async () => {
    setAppsLoading(true);
    try {
      const list = await listInstalledApps();
      setInstalledApps(Array.isArray(list) ? list : []);
    } finally {
      setAppsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadApps();
    void getNetworkInterfaces()
      .then(inv => {
        const ips: string[] = [];
        for (const iface of inv.interfaces) {
          if (iface.up === false) continue;
          const lower = iface.name.toLowerCase();
          if (lower.startsWith('tun') || lower.startsWith('lo') || lower.startsWith('docker')) continue;
          for (const raw of iface.addresses) {
            const ip = raw.split('/')[0]?.trim() || '';
            if (!ip || ip === '127.0.0.1' || ip === '::1' || ip.startsWith('fe80:') || ip.startsWith('169.254.')) continue;
            if (!ips.includes(ip)) ips.push(ip);
          }
        }
        setLanHosts(ips.slice(0, 4));
      })
      .catch(() => {});
  }, [loadApps]);

  useEffect(() => {
    if (!settingsDirty) {
      setSettingsDraft(buildSettingsDraft(config));
    }
  }, [config, settingsDirty]);

  const updateDraft = <K extends keyof SettingsDraft>(key: K, value: SettingsDraft[K]) => {
    setSettingsDraft(prev => ({ ...prev, [key]: value }));
    setSettingsDirty(true);
    setValidationError('');
  };

  const currentBypassAppSet = useMemo(
    () =>
      new Set(
        settingsDraft.appsText
          .split(/\r?\n/)
          .map(s => s.trim())
          .filter(Boolean),
      ),
    [settingsDraft.appsText],
  );

  const filteredApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return installedApps
      .filter(app => {
        const isChecked = currentBypassAppSet.has(app.packageName);
        if (onlySelectedApps && !isChecked) return false;
        if (!showSystemApps && app.isSystem && !app.hasLauncher && !isChecked) return false;
        if (!showSystemApps && app.isSystem && !isChecked) return false;
        if (!q) return true;
        return app.label.toLowerCase().includes(q) || app.packageName.toLowerCase().includes(q);
      })
      .sort((a, b) => {
        const aSel = currentBypassAppSet.has(a.packageName) ? 0 : 1;
        const bSel = currentBypassAppSet.has(b.packageName) ? 0 : 1;
        if (aSel !== bSel) return aSel - bSel;
        if (a.hasLauncher !== b.hasLauncher) return a.hasLauncher ? -1 : 1;
        if (a.isSystem !== b.isSystem) return a.isSystem ? 1 : -1;
        return a.label.localeCompare(b.label, 'zh-CN');
      });
  }, [installedApps, appSearch, showSystemApps, onlySelectedApps, currentBypassAppSet]);

  const handleToggleAppPackage = (pkg: string) => {
    const next = new Set(currentBypassAppSet);
    if (next.has(pkg)) next.delete(pkg);
    else next.add(pkg);
    updateDraft('appsText', Array.from(next).join('\n'));
  };

  const handleSaveSettings = async (event?: FormEvent) => {
    event?.preventDefault();
    const customBypassCidrs = settingsDraft.customBypassCidrsText
      .split(/\r?\n/)
      .map(s => s.trim())
      .filter(Boolean);
    const fakeipV4Range = settingsDraft.fakeipV4Range.trim() || '198.18.0.0/15';
    const fakeipV6Range = settingsDraft.fakeipV6Range.trim() || 'fc00:f853:ccd:e793::/64';
    const cidrError = validateProxyCidrSettings({
      customBypassCidrs,
      fakeipV4Range,
      fakeipV6Range,
    });
    if (cidrError) {
      setValidationError(cidrError);
      notice(cidrError, 'error');
      return;
    }
    setValidationError('');
    setSaving(true);
    try {
      const next: LocalProxyConfig = normalizeLocalProxyConfig({
        ...config,
        bypassLan: settingsDraft.bypassLan,
        perAppEnabled: settingsDraft.perAppEnabled,
        disallowedApplications: settingsDraft.appsText
          .split(/\r?\n/)
          .map(s => s.trim())
          .filter(Boolean),
        network: {
          enableIpv6: settingsDraft.enableIpv6,
          enableUdp: settingsDraft.enableUdp,
          allowInsecure: settingsDraft.allowInsecure,
          tunEnabled: settingsDraft.tunEnabled,
          tunMtu: Number(settingsDraft.tunMtu) || 9000,
          customBypassCidrs,
        },
        inbound: {
          enabled: settingsDraft.inboundEnabled,
          port: Number(settingsDraft.inboundPort) || 7890,
          allowLan: settingsDraft.inboundAllowLan,
          username: settingsDraft.inboundUsername.trim(),
          password: settingsDraft.inboundPassword,
          systemHttpProxy: settingsDraft.systemHttpProxy,
        },
        probe: {
          url: settingsDraft.probeUrl.trim() || 'https://www.gstatic.com/generate_204',
          intervalSec: Number(settingsDraft.probeIntervalSec) || 300,
          latencyThresholdMs: Number(settingsDraft.probeLatencyThresholdMs) || 200,
          toleranceMs: Number(settingsDraft.probeToleranceMs) || 0,
        },
        dns: {
          mode: settingsDraft.dnsMode,
          upstreamStrategy: settingsDraft.dnsUpstreamStrategy,
          domesticServer: parseDnsUpstreamList(settingsDraft.domesticServer, '223.5.5.5').join('\n'),
          remoteServer: parseDnsUpstreamList(settingsDraft.remoteServer, 'https://dns.google/dns-query').join('\n'),
          fakeipV4Range,
          fakeipV6Range,
          fakeipTtlSecs: Number(settingsDraft.fakeipTtlSecs) || 5,
          hijackPort53: settingsDraft.hijackPort53,
          snifferEnabled: settingsDraft.snifferEnabled,
          reverseMapping: settingsDraft.reverseMapping,
        },
      });
      const ok = await onConfigChange(next);
      if (!ok) return;
      setSettingsDirty(false);
      notice('代理设置已保存并应用');
    } finally {
      setSaving(false);
    }
  };

  const handleResetSettings = async () => {
    setSaving(true);
    try {
      const defaults = defaultLocalProxyConfig();
      const next: LocalProxyConfig = {
        ...config,
        bypassLan: defaults.bypassLan,
        perAppEnabled: defaults.perAppEnabled,
        network: defaults.network,
        inbound: defaults.inbound,
        probe: defaults.probe,
        dns: defaults.dns,
      };
      const ok = await onConfigChange(next);
      if (!ok) return;
      setSettingsDraft(buildSettingsDraft(next));
      setSettingsDirty(false);
      setValidationError('');
      setResetConfirmOpen(false);
      notice('已恢复默认代理设置');
    } finally {
      setSaving(false);
    }
  };

  const handleImportBackupJson = async (event: FormEvent) => {
    event.preventDefault();
    setBackupError('');
    let next: LocalProxyConfig;
    try {
      const parsed = JSON.parse(backupText) as Partial<LocalProxyConfig>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('invalid');
      }
      next = normalizeLocalProxyConfig(parsed);
    } catch {
      setBackupError('JSON 格式无效，请检查后重试');
      return;
    }
    setSaving(true);
    try {
      const ok = await onConfigChange(next);
      if (!ok) {
        setBackupError('配置应用失败，请重试');
        return;
      }
      setSettingsDraft(buildSettingsDraft(next));
      setSettingsDirty(false);
      setValidationError('');
      setBackupDialogOpen(false);
      notice('已导入本地代理备份配置');
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <form className="form-stack" onSubmit={event => void handleSaveSettings(event)}>
        {remoteManaged && (
          <Alert tone="info">
            <span>当前代理策略由控制器远程托管，本地基线修改将在解除远程覆盖后生效。</span>
          </Alert>
        )}
        {validationError && <Alert tone="error">{validationError}</Alert>}
        {settingsDirty && (
          <div className="proxy-settings-toolbar sticky">
            <Button type="submit" icon="check" tone="primary" busy={busy || saving}>
              保存并应用更改
            </Button>
          </div>
        )}

        <Panel title="网络与传输">
          <div className="form-grid">
            <Field label="TUN MTU">
              <input
                type="number"
                min={1280}
                max={9000}
                className="mono"
                value={settingsDraft.tunMtu}
                onChange={event => updateDraft('tunMtu', Number(event.target.value))}
              />
            </Field>
          </div>
          <div className="form-stack setting-actions">
            {platform !== 'android' && (
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={settingsDraft.tunEnabled}
                  onChange={event => updateDraft('tunEnabled', event.target.checked)}
                />
                启用系统 TUN 透明代理
              </label>
            )}
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.enableIpv6}
                onChange={event => updateDraft('enableIpv6', event.target.checked)}
              />
              启用 IPv6 代理转发
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.enableUdp}
                onChange={event => updateDraft('enableUdp', event.target.checked)}
              />
              启用 UDP 转发
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.allowInsecure}
                onChange={event => updateDraft('allowInsecure', event.target.checked)}
              />
              允许不安全证书
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.bypassLan}
                onChange={event => updateDraft('bypassLan', event.target.checked)}
              />
              绕过局域网与保留网段
            </label>
            <Field label="自定义直连绕过网段">
              <textarea
                className="mono"
                rows={3}
                placeholder={'10.20.0.0/16\n192.168.50.0/24'}
                value={settingsDraft.customBypassCidrsText}
                onChange={event => updateDraft('customBypassCidrsText', event.target.value)}
              />
            </Field>
          </div>
        </Panel>

        <Panel title="局域网代理">
          <div className="form-stack">
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.inboundEnabled}
                onChange={event => updateDraft('inboundEnabled', event.target.checked)}
              />
              启用混合代理监听
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.systemHttpProxy}
                onChange={event => updateDraft('systemHttpProxy', event.target.checked)}
              />
              挂载系统 HTTP 代理
            </label>
            <div className="form-grid">
              <Field label="监听端口">
                <input
                  type="number"
                  min={1024}
                  max={65535}
                  className="mono"
                  value={settingsDraft.inboundPort}
                  onChange={event => updateDraft('inboundPort', Number(event.target.value))}
                />
              </Field>
              <Field label="鉴权用户名">
                <input
                  className="mono"
                  placeholder="可选"
                  value={settingsDraft.inboundUsername}
                  onChange={event => updateDraft('inboundUsername', event.target.value)}
                />
              </Field>
              <Field label="鉴权密码">
                <input
                  type="password"
                  className="mono"
                  placeholder="可选"
                  value={settingsDraft.inboundPassword}
                  onChange={event => updateDraft('inboundPassword', event.target.value)}
                />
              </Field>
            </div>
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.inboundAllowLan}
                onChange={event => updateDraft('inboundAllowLan', event.target.checked)}
              />
              允许局域网设备连接
            </label>
            {settingsDraft.inboundEnabled && (
              <div className="proxy-chip-row">
                {(settingsDraft.inboundAllowLan && lanHosts.length > 0 ? lanHosts : ['127.0.0.1']).map(host => {
                  const formattedHost = host.includes(':') ? `[${host}]` : host;
                  const port = Number(settingsDraft.inboundPort) || 7890;
                  const httpUrl = `http://${formattedHost}:${port}`;
                  const socksUrl = `socks5://${formattedHost}:${port}`;
                  return (
                    <div key={host} className="actions">
                      <Button
                        tone="ghost"
                        icon="copy"
                        onClick={() => void copyText(httpUrl).then(() => notice(`已复制 ${httpUrl}`))}
                      >
                        {httpUrl}
                      </Button>
                      <Button
                        tone="ghost"
                        icon="copy"
                        onClick={() => void copyText(socksUrl).then(() => notice(`已复制 ${socksUrl}`))}
                      >
                        {socksUrl}
                      </Button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Panel>

        <Panel title="测速与自动切换">
          <div className="form-stack">
            <Field label="延迟探测 URL">
              <input
                className="mono"
                value={settingsDraft.probeUrl}
                onChange={event => updateDraft('probeUrl', event.target.value)}
              />
            </Field>
            <div className="proxy-preset-grid">
              {PROBE_URL_PRESETS.map(item => (
                <Button
                  key={item.label}
                  tone={settingsDraft.probeUrl === item.url ? 'primary' : 'ghost'}
                  onClick={() => updateDraft('probeUrl', item.url)}
                >
                  {item.label}
                </Button>
              ))}
            </div>
            <div className="form-grid">
              <Field label="探测间隔 / 秒">
                <input
                  type="number"
                  min={30}
                  max={3600}
                  className="mono"
                  value={settingsDraft.probeIntervalSec}
                  onChange={event => updateDraft('probeIntervalSec', Number(event.target.value))}
                />
              </Field>
              <Field label="切换延迟阈值 / ms">
                <input
                  type="number"
                  min={50}
                  max={5000}
                  className="mono"
                  value={settingsDraft.probeLatencyThresholdMs}
                  onChange={event => updateDraft('probeLatencyThresholdMs', Number(event.target.value))}
                />
              </Field>
              <Field label="切换容差 / ms">
                <input
                  type="number"
                  min={0}
                  max={2000}
                  className="mono"
                  value={settingsDraft.probeToleranceMs}
                  onChange={event => updateDraft('probeToleranceMs', Number(event.target.value))}
                />
              </Field>
            </div>
          </div>
        </Panel>

        <Panel title="DNS 与协议嗅探">
          <div className="form-grid">
            <Field label="DNS 解析模式">
              <select
                aria-label="DNS 解析模式"
                value={settingsDraft.dnsMode}
                onChange={event => updateDraft('dnsMode', event.target.value as LocalDnsMode)}
              >
                <option value="real_ip">原生解析</option>
                <option value="fake_ip">FakeIP 虚拟映射</option>
              </select>
            </Field>
            <Field label="多上游策略">
              <select
                aria-label="多上游策略"
                value={settingsDraft.dnsUpstreamStrategy}
                onChange={event => updateDraft('dnsUpstreamStrategy', event.target.value as LocalDnsUpstreamStrategy)}
              >
                <option value="race">并发竞速</option>
                <option value="fallback">主备回退</option>
              </select>
            </Field>
          </div>
          <div className="form-stack setting-actions">
            <Field label="国内直连 DNS">
              <textarea
                rows={3}
                className="mono"
                placeholder="每行一个上游地址，支持 UDP、DoT、DoH 或 local"
                value={settingsDraft.domesticServer}
                onChange={event => updateDraft('domesticServer', event.target.value)}
              />
            </Field>
            <div className="proxy-preset-grid">
              {DOMESTIC_DNS_PRESETS.map(item => {
                const selected = parseDnsUpstreamList(settingsDraft.domesticServer, '').includes(item.value);
                return (
                  <Button
                    key={item.label}
                    tone={selected ? 'primary' : 'ghost'}
                    onClick={() => updateDraft('domesticServer', toggleDnsUpstreamInText(settingsDraft.domesticServer, item.value))}
                  >
                    {item.label}
                  </Button>
                );
              })}
            </div>
            <Field label="海外代理 DNS">
              <textarea
                rows={3}
                className="mono"
                placeholder="每行一个上游地址，支持 UDP、DoT、DoH"
                value={settingsDraft.remoteServer}
                onChange={event => updateDraft('remoteServer', event.target.value)}
              />
            </Field>
            <div className="proxy-preset-grid">
              {REMOTE_DNS_PRESETS.map(item => {
                const selected = parseDnsUpstreamList(settingsDraft.remoteServer, '').includes(item.value);
                return (
                  <Button
                    key={item.label}
                    tone={selected ? 'primary' : 'ghost'}
                    onClick={() => updateDraft('remoteServer', toggleDnsUpstreamInText(settingsDraft.remoteServer, item.value))}
                  >
                    {item.label}
                  </Button>
                );
              })}
            </div>
          </div>
          {settingsDraft.dnsMode === 'fake_ip' && (
            <div className="form-grid setting-actions">
              <Field label="FakeIP IPv4 网段">
                <input
                  className="mono"
                  value={settingsDraft.fakeipV4Range}
                  onChange={event => updateDraft('fakeipV4Range', event.target.value)}
                />
              </Field>
              <Field label="FakeIP IPv6 网段">
                <input
                  className="mono"
                  value={settingsDraft.fakeipV6Range}
                  onChange={event => updateDraft('fakeipV6Range', event.target.value)}
                />
              </Field>
              <Field label="FakeIP TTL / 秒">
                <input
                  type="number"
                  min={1}
                  max={300}
                  className="mono"
                  value={settingsDraft.fakeipTtlSecs}
                  onChange={event => updateDraft('fakeipTtlSecs', Number(event.target.value))}
                />
              </Field>
            </div>
          )}
          <div className="form-stack setting-actions">
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.hijackPort53}
                onChange={event => updateDraft('hijackPort53', event.target.checked)}
              />
              劫持 53 端口统一分流解析
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.snifferEnabled}
                onChange={event => updateDraft('snifferEnabled', event.target.checked)}
              />
              启用首包协议嗅探
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.reverseMapping}
                onChange={event => updateDraft('reverseMapping', event.target.checked)}
              />
              启用 IP 反向域名映射缓存
            </label>
          </div>
        </Panel>

        <Panel
          title="分应用代理"
          action={
            <Button tone="ghost" icon="refresh" busy={appsLoading} onClick={() => void loadApps()}>
              刷新应用
            </Button>
          }
        >
          <div className="form-stack">
            <label className="check-row">
              <input
                type="checkbox"
                checked={settingsDraft.perAppEnabled}
                onChange={event => updateDraft('perAppEnabled', event.target.checked)}
              />
              启用分应用绕过
            </label>

            {installedApps.length > 0 ? (
              <>
                <div className="app-picker-toolbar">
                  <input
                    type="search"
                    aria-label="搜索应用名称或包名"
                    placeholder="搜索应用名称或包名"
                    value={appSearch}
                    onChange={event => setAppSearch(event.target.value)}
                  />
                  <div className="proxy-chip-row">
                    <label className="check-row">
                      <input
                        type="checkbox"
                        checked={showSystemApps}
                        onChange={event => setShowSystemApps(event.target.checked)}
                      />
                      显示系统应用
                    </label>
                    <Button
                      tone={onlySelectedApps ? 'primary' : 'ghost'}
                      onClick={() => setOnlySelectedApps(v => !v)}
                    >
                      仅看已选 · {currentBypassAppSet.size}
                    </Button>
                    {currentBypassAppSet.size > 0 && (
                      <Button tone="ghost" onClick={() => updateDraft('appsText', '')}>
                        清空已选
                      </Button>
                    )}
                  </div>
                </div>

                <div className="app-picker-list" role="list" aria-label="已安装应用列表">
                  {filteredApps.length === 0 ? (
                    <div className="entity-secondary" style={{ padding: '14px 12px' }}>
                      未找到匹配的应用
                    </div>
                  ) : (
                    filteredApps.map(app => {
                      const checked = currentBypassAppSet.has(app.packageName);
                      return (
                        <label
                          key={app.packageName}
                          role="listitem"
                          className={`app-picker-row ${checked ? 'selected' : ''}`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => handleToggleAppPackage(app.packageName)}
                          />
                          <span className="app-picker-name">
                            <strong>{app.label}</strong>
                            <small className="mono">{app.packageName}</small>
                          </span>
                          <span className="proxy-badge">{app.isSystem ? '系统' : '应用'}</span>
                        </label>
                      );
                    })
                  )}
                </div>
              </>
            ) : (
              <div className="entity-secondary">
                {appsLoading ? '正在读取本机已安装应用...' : '当前平台未提供已安装应用列表，可在下方手动维护包名。'}
              </div>
            )}

            <details className="advanced-fields">
              <summary>手动编辑包名列表</summary>
              <Field label="排除应用包名">
                <textarea
                  className="mono"
                  rows={4}
                  placeholder={'com.tencent.mm\ntv.danmaku.bili'}
                  value={settingsDraft.appsText}
                  onChange={event => updateDraft('appsText', event.target.value)}
                />
              </Field>
            </details>
          </div>
        </Panel>

        <Panel title="配置管理">
          <div className="proxy-settings-manage-actions">
            <Button
              tone="ghost"
              disabled={busy || saving}
              onClick={() => {
                setBackupText(JSON.stringify(config, null, 2));
                setBackupError('');
                setBackupDialogOpen(true);
              }}
            >
              导入 / 导出 JSON
            </Button>
            <Button
              tone="danger"
              disabled={busy || saving}
              onClick={() => setResetConfirmOpen(true)}
            >
              恢复默认设置
            </Button>
          </div>
        </Panel>
      </form>

      <Dialog
        open={resetConfirmOpen}
        title="恢复默认设置"
        onClose={() => setResetConfirmOpen(false)}
        footer={
          <>
            <Button tone="ghost" onClick={() => setResetConfirmOpen(false)}>
              取消
            </Button>
            <Button
              tone="danger"
              busy={busy || saving}
              onClick={() => void handleResetSettings()}
            >
              确认恢复
            </Button>
          </>
        }
      >
        <p className="entity-secondary">将重置网络、局域网代理、测速、DNS 与分应用绕过选项，已导入的订阅与节点会保留。</p>
      </Dialog>

      <Dialog
        open={backupDialogOpen}
        title="代理配置 JSON"
        onClose={() => setBackupDialogOpen(false)}
        wide
      >
        {backupError && <Alert tone="error">{backupError}</Alert>}
        <form className="form-stack" onSubmit={event => void handleImportBackupJson(event)}>
          <Field label="JSON 配置">
            <textarea
              className="mono"
              rows={10}
              value={backupText}
              onChange={event => setBackupText(event.target.value)}
            />
          </Field>
          <div className="actions end">
            <Button
              tone="ghost"
              icon="copy"
              onClick={() => {
                void copyText(backupText);
                notice('配置 JSON 已复制');
              }}
            >
              复制
            </Button>
            <Button tone="ghost" onClick={() => setBackupDialogOpen(false)}>
              取消
            </Button>
            <Button type="submit" disabled={!backupText.trim()}>
              导入覆盖
            </Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}
