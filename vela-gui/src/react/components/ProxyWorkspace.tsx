import { useMemo, useState, type FormEvent } from 'react';
import {
  type GuiProxyRuntimeSnapshot,
  selectProxyGroupTarget,
  triggerProxyProbe,
} from '../../native/backend';
import {
  collectEnabledEndpoints,
  DEFAULT_EXCLUDE_REGEX,
  inferRegion,
  parseOrFetchLocalSubscription,
  protocolBadge,
  type LocalGroupKind,
  type LocalPolicyGroup,
  type LocalProxyConfig,
  type LocalProxyEndpoint,
  type LocalProxyRule,
  type LocalRoutingMode,
  type LocalRuleMatchType,
  type LocalSubscriptionProfile,
} from '../../native/local_proxy';
import { RuntimeDisplay } from '../lib/shared';
import { Alert, Button, Dialog, Empty, Field, Panel, Status, Tabs, useNotice } from './ui';

const MODES: Array<{ id: LocalRoutingMode; label: string }> = [
  { id: 'smart_rule', label: '规则' },
  { id: 'global_proxy', label: '全局' },
  { id: 'mesh_only', label: '直连' },
];

const RULE_MATCH_TYPES: Array<{ id: LocalRuleMatchType; label: string }> = [
  { id: 'domain_suffix', label: 'DOMAIN-SUFFIX' },
  { id: 'domain', label: 'DOMAIN' },
  { id: 'domain_keyword', label: 'DOMAIN-KEYWORD' },
  { id: 'ip_cidr', label: 'IP-CIDR' },
  { id: 'dst_port', label: 'DST-PORT' },
  { id: 'rule_set', label: 'RULE-SET' },
];

const GROUP_KINDS: Array<{ id: LocalGroupKind; label: string }> = [
  { id: 'select', label: '手动选择' },
  { id: 'url_test', label: '自动测速' },
  { id: 'fallback', label: '故障转移' },
  { id: 'load_balance', label: '负载均衡' },
];

function formatLatency(rtt?: number | null): string {
  if (rtt == null || !Number.isFinite(rtt)) return '—';
  if (rtt >= 1000) return `${(rtt / 1000).toFixed(2)} s`;
  return `${Math.round(rtt)} ms`;
}

function latencyTone(rtt?: number | null, alive?: boolean): string {
  if (alive === false) return 'danger';
  if (rtt == null || !Number.isFinite(rtt)) return 'muted';
  if (rtt < 150) return 'good';
  if (rtt < 300) return 'warn';
  return 'danger';
}

function formatSyncedTime(unixMs?: number): string {
  if (!unixMs) return '未同步';
  const deltaSec = Math.max(0, Math.floor((Date.now() - unixMs) / 1000));
  if (deltaSec < 60) return '刚刚';
  if (deltaSec < 3600) return `${Math.floor(deltaSec / 60)} 分钟前`;
  if (deltaSec < 86400) return `${Math.floor(deltaSec / 3600)} 小时前`;
  return `${Math.floor(deltaSec / 86400)} 天前`;
}

interface ManualNodeDraft {
  id?: string;
  name: string;
  protocol: 'vless' | 'trojan' | 'shadowsocks' | 'vmess' | 'hysteria2' | 'tuic';
  server: string;
  port: number;
  secret: string;
  password: string;
  method: string;
  flow: string;
  alterId: number;
  vmessSecurity: string;
  obfs: string;
  obfsPassword: string;
  congestionControl: string;
  udp: boolean;
  tls: boolean;
  skipCertVerify: boolean;
  sni: string;
  alpn: string;
  fingerprint: string;
  network: string;
  wsPath: string;
  wsHost: string;
  grpcServiceName: string;
  realityPublicKey: string;
  realityShortId: string;
}

function defaultManualDraft(): ManualNodeDraft {
  return {
    name: '',
    protocol: 'vless',
    server: '',
    port: 443,
    secret: '',
    password: '',
    method: 'aes-128-gcm',
    flow: '',
    alterId: 0,
    vmessSecurity: 'auto',
    obfs: '',
    obfsPassword: '',
    congestionControl: 'bbr',
    udp: true,
    tls: true,
    skipCertVerify: false,
    sni: '',
    alpn: '',
    fingerprint: 'chrome',
    network: 'tcp',
    wsPath: '',
    wsHost: '',
    grpcServiceName: '',
    realityPublicKey: '',
    realityShortId: '',
  };
}

function draftFromEndpoint(ep: LocalProxyEndpoint): ManualNodeDraft {
  const ext = ep.external;
  const proto = ext?.protocol;
  const base = defaultManualDraft();
  return {
    ...base,
    id: ep.id,
    name: ep.name,
    protocol: proto?.protocol ?? 'vless',
    server: ext?.server ?? '',
    port: ext?.port ?? 443,
    secret:
      proto?.protocol === 'vless' || proto?.protocol === 'vmess' || proto?.protocol === 'tuic'
        ? proto.uuid
        : proto?.protocol === 'trojan' || proto?.protocol === 'shadowsocks' || proto?.protocol === 'hysteria2'
          ? proto.password
          : '',
    password: proto?.protocol === 'tuic' ? proto.password : '',
    method: proto?.protocol === 'shadowsocks' ? proto.method : 'aes-128-gcm',
    flow: proto?.protocol === 'vless' ? (proto.flow ?? '') : '',
    alterId: proto?.protocol === 'vmess' ? (proto.alter_id ?? 0) : 0,
    vmessSecurity: proto?.protocol === 'vmess' ? (proto.security ?? 'auto') : 'auto',
    obfs: proto?.protocol === 'hysteria2' ? (proto.obfs ?? '') : '',
    obfsPassword: proto?.protocol === 'hysteria2' ? (proto.obfs_password ?? '') : '',
    congestionControl: proto?.protocol === 'tuic' ? (proto.congestion_control ?? 'bbr') : 'bbr',
    udp: ext?.udp ?? true,
    tls: ext?.transport.tls ?? true,
    skipCertVerify: ext?.transport.skip_cert_verify ?? false,
    sni: ext?.transport.server_name ?? '',
    alpn: (ext?.transport.alpn ?? []).join(','),
    fingerprint: ext?.transport.fingerprint ?? 'chrome',
    network: ext?.transport.network ?? 'tcp',
    wsPath: ext?.transport.ws_path ?? '',
    wsHost: ext?.transport.ws_headers?.Host ?? ext?.transport.ws_headers?.host ?? '',
    grpcServiceName: ext?.transport.grpc_service_name ?? '',
    realityPublicKey: ext?.transport.reality_public_key ?? '',
    realityShortId: ext?.transport.reality_short_id ?? '',
  };
}

function endpointFromDraft(draft: ManualNodeDraft): LocalProxyEndpoint {
  const server = draft.server.trim();
  const port = Math.max(1, Math.min(65535, Number(draft.port) || 443));
  const name = draft.name.trim() || `${server}:${port}`;
  const isQuic = draft.protocol === 'hysteria2' || draft.protocol === 'tuic';
  const protocol =
    draft.protocol === 'vless'
      ? ({ protocol: 'vless', uuid: draft.secret.trim(), flow: draft.flow.trim() || null } as const)
      : draft.protocol === 'trojan'
        ? ({ protocol: 'trojan', password: draft.secret.trim() } as const)
        : draft.protocol === 'shadowsocks'
          ? ({ protocol: 'shadowsocks', method: draft.method.trim() || 'aes-128-gcm', password: draft.secret.trim() } as const)
          : draft.protocol === 'vmess'
            ? ({
                protocol: 'vmess',
                uuid: draft.secret.trim(),
                alter_id: Math.max(0, Number(draft.alterId) || 0),
                security: draft.vmessSecurity.trim() || 'auto',
              } as const)
            : draft.protocol === 'hysteria2'
              ? ({
                  protocol: 'hysteria2',
                  password: draft.secret.trim(),
                  obfs: draft.obfs.trim() || null,
                  obfs_password: draft.obfsPassword.trim() || null,
                } as const)
              : ({
                  protocol: 'tuic',
                  uuid: draft.secret.trim(),
                  password: draft.password.trim() || draft.secret.trim(),
                  congestion_control: draft.congestionControl.trim() || 'bbr',
                } as const);

  const alpn = draft.alpn
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  const wsHeaders: Record<string, string> = {};
  if (draft.wsHost.trim()) wsHeaders.Host = draft.wsHost.trim();

  return {
    id: draft.id || `manual-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    name,
    kind: 'external',
    region: inferRegion(name),
    tags: [draft.protocol],
    enabled: true,
    weight: 1,
    external: {
      server,
      port,
      udp: draft.udp,
      transport: {
        network: isQuic ? 'quic' : draft.network || 'tcp',
        tls: isQuic || draft.protocol === 'trojan' ? true : draft.tls,
        server_name: draft.sni.trim() || null,
        alpn,
        skip_cert_verify: draft.skipCertVerify,
        fingerprint: draft.fingerprint.trim() || null,
        ws_path: draft.wsPath.trim() || null,
        ws_headers: wsHeaders,
        grpc_service_name: draft.grpcServiceName.trim() || null,
        reality_public_key: draft.realityPublicKey.trim() || null,
        reality_short_id: draft.realityShortId.trim() || null,
      },
      protocol,
    },
  };
}

async function readClipboardSafe(): Promise<string> {
  try {
    const mod = await import('@tauri-apps/plugin-clipboard-manager');
    if (typeof mod.readText === 'function') {
      const value = await mod.readText();
      if (value) return value;
    }
  } catch {
    // Fallback to browser clipboard
  }
  if (typeof navigator !== 'undefined' && navigator.clipboard?.readText) {
    return (await navigator.clipboard.readText()) ?? '';
  }
  return '';
}

export function ProxyWorkspace({
  instanceId,
  config,
  enabled,
  runtime,
  busy,
  onConfigChange,
  onRefreshRuntime,
}: {
  instanceId: string;
  config: LocalProxyConfig;
  enabled: boolean;
  runtime?: GuiProxyRuntimeSnapshot;
  busy: boolean;
  onConfigChange: (next: LocalProxyConfig) => Promise<void>;
  onRefreshRuntime: (includeConnections?: boolean) => Promise<void>;
}) {
  const notice = useNotice();
  const [subTab, setSubTab] = useState<'nodes' | 'profiles' | 'rules' | 'connections'>('nodes');
  const [selectedGroupName, setSelectedGroupName] = useState<string>(config.groups[0]?.name ?? 'PROXY');
  const [probing, setProbing] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);

  // Subscription dialog state (supports both add & edit)
  const [subDialogOpen, setSubDialogOpen] = useState(false);
  const [editingSubId, setEditingSubId] = useState<string>();
  const [subName, setSubName] = useState('');
  const [subInput, setSubInput] = useState('');
  const [subExcludeRegex, setSubExcludeRegex] = useState(DEFAULT_EXCLUDE_REGEX);
  const [subError, setSubError] = useState('');
  const [syncingSubId, setSyncingSubId] = useState<string>();

  // Node dialog state (supports share-link paste and manual editing in one dialog)
  const [nodeDialogOpen, setNodeDialogOpen] = useState(false);
  const [nodeDialogMode, setNodeDialogMode] = useState<'uri' | 'manual'>('uri');
  const [uriText, setUriText] = useState('');
  const [uriError, setUriError] = useState('');
  const [nodeDraft, setNodeDraft] = useState<ManualNodeDraft>(() => defaultManualDraft());

  // Destructive delete confirmation (prevents accidental tap deletion)
  const [pendingDelete, setPendingDelete] = useState<
    | { kind: 'subscription'; id: string; name: string }
    | { kind: 'node'; id: string; name: string }
    | { kind: 'group'; name: string }
  >();

  // Rule add form state
  const [newRuleType, setNewRuleType] = useState<LocalRuleMatchType>('domain_suffix');
  const [newRuleValue, setNewRuleValue] = useState('');
  const [newRuleTarget, setNewRuleTarget] = useState(config.groups[0]?.name ?? 'PROXY');

  // Group add form state
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupKind, setNewGroupKind] = useState<LocalGroupKind>('url_test');
  const [newGroupThreshold, setNewGroupThreshold] = useState(200);

  const allEndpoints = useMemo(() => collectEnabledEndpoints(config), [config]);
  const endpointById = useMemo(() => new Map(allEndpoints.map(ep => [ep.id, ep])), [allEndpoints]);
  const runtimeEndpointById = useMemo(
    () => new Map((runtime?.endpoints ?? []).map(ep => [ep.id, ep])),
    [runtime?.endpoints],
  );
  const runtimeGroupByName = useMemo(
    () => new Map((runtime?.groups ?? []).map(g => [g.name, g])),
    [runtime?.groups],
  );

  const activeGroup =
    config.groups.find(g => g.name === selectedGroupName) ?? config.groups[0];
  const runtimeActiveGroup = activeGroup ? runtimeGroupByName.get(activeGroup.name) : undefined;
  const activeGroupCandidates = useMemo(() => {
    if (!activeGroup) return [];
    if (runtimeActiveGroup?.candidates?.length) return runtimeActiveGroup.candidates;
    const ids = allEndpoints.map(ep => ep.id);
    if (activeGroup.kind === 'select') {
      return Array.from(new Set([...activeGroup.candidates, ...ids, 'DIRECT']));
    }
    return activeGroup.candidates.length ? activeGroup.candidates : ids;
  }, [activeGroup, runtimeActiveGroup, allEndpoints]);

  const activeTargetId =
    runtimeActiveGroup?.active_target ??
    (activeGroup ? config.selectedTargets[activeGroup.name] : undefined) ??
    activeGroupCandidates[0] ??
    '';

  const totalTx = (runtime?.endpoints ?? []).reduce((sum, ep) => sum + (Number(ep.tx_bytes) || 0), 0);
  const totalRx = (runtime?.endpoints ?? []).reduce((sum, ep) => sum + (Number(ep.rx_bytes) || 0), 0);

  const handleModeChange = async (mode: LocalRoutingMode) => {
    setActionBusy(true);
    try {
      await onConfigChange({ ...config, mode });
      if (config.enabled && instanceId) {
        await selectProxyGroupTarget(instanceId, '', '', mode).catch(() => {});
        await onRefreshRuntime();
      }
    } finally {
      setActionBusy(false);
    }
  };

  const handleSelectCandidate = async (groupName: string, targetId: string) => {
    setActionBusy(true);
    try {
      const next: LocalProxyConfig = {
        ...config,
        selectedTargets: { ...config.selectedTargets, [groupName]: targetId },
      };
      await onConfigChange(next);
      if (config.enabled && instanceId) {
        await selectProxyGroupTarget(instanceId, groupName, targetId).catch(() => {});
        await onRefreshRuntime();
      }
    } finally {
      setActionBusy(false);
    }
  };

  const handleProbe = async () => {
    if (!instanceId || !config.enabled) return;
    setProbing(true);
    try {
      await triggerProxyProbe(instanceId, activeGroup?.name);
      await onRefreshRuntime();
    } catch {
      notice('测速失败，请确认代理已开启', 'error');
    } finally {
      setProbing(false);
    }
  };

  const openAddSubscription = () => {
    setEditingSubId(undefined);
    setSubName('');
    setSubInput('');
    setSubExcludeRegex(DEFAULT_EXCLUDE_REGEX);
    setSubError('');
    setSubDialogOpen(true);
  };

  const openEditSubscription = (profile: LocalSubscriptionProfile) => {
    setEditingSubId(profile.id);
    setSubName(profile.name);
    setSubInput(profile.url);
    setSubExcludeRegex(profile.excludeRegex || DEFAULT_EXCLUDE_REGEX);
    setSubError('');
    setSubDialogOpen(true);
  };

  const handleSaveSubscription = async (event: FormEvent) => {
    event.preventDefault();
    if (!subInput.trim() && !editingSubId) return;
    setActionBusy(true);
    setSubError('');
    try {
      if (editingSubId) {
        const existing = config.subscriptions.find(item => item.id === editingSubId);
        if (!existing) throw new Error('订阅不存在');
        const trimmedInput = subInput.trim();
        let updated: LocalSubscriptionProfile = {
          ...existing,
          name: subName.trim() || existing.name,
          url: /^https?:\/\//i.test(trimmedInput) ? trimmedInput : existing.url,
          excludeRegex: subExcludeRegex.trim(),
        };
        if (trimmedInput) {
          const parsed = await parseOrFetchLocalSubscription(trimmedInput, subExcludeRegex.trim());
          if (parsed.endpoints.length === 0) {
            throw new Error('未解析出有效节点，请检查订阅链接或排除正则');
          }
          updated = {
            ...updated,
            detectedFormat: parsed.detectedFormat,
            lastSyncedUnixMs: Date.now(),
            lastError: undefined,
            endpoints: parsed.endpoints.map((ep, idx) => ({
              ...ep,
              id: `sub:${existing.id}:${idx}`,
              enabled: true,
            })),
            rules: parsed.rules.map((r, idx) => ({
              ...r,
              id: `sub:${existing.id}:rule:${idx}`,
            })),
          };
        }
        await onConfigChange({
          ...config,
          subscriptions: config.subscriptions.map(item => (item.id === existing.id ? updated : item)),
        });
        setSubDialogOpen(false);
        setEditingSubId(undefined);
        notice(`已更新订阅，共 ${updated.endpoints.length} 个节点`);
        return;
      }

      const parsed = await parseOrFetchLocalSubscription(subInput.trim(), subExcludeRegex.trim());
      if (parsed.endpoints.length === 0) {
        throw new Error('未解析出有效节点，请检查订阅链接或格式');
      }
      const id = `profile-${Date.now()}`;
      const profile: LocalSubscriptionProfile = {
        id,
        name: subName.trim() || `订阅 ${config.subscriptions.length + 1}`,
        url: /^https?:\/\//i.test(subInput.trim()) ? subInput.trim() : '',
        enabled: true,
        excludeRegex: subExcludeRegex.trim(),
        detectedFormat: parsed.detectedFormat,
        lastSyncedUnixMs: Date.now(),
        endpoints: parsed.endpoints.map((ep, idx) => ({
          ...ep,
          id: `sub:${id}:${idx}`,
          enabled: true,
        })),
        rules: parsed.rules.map((r, idx) => ({
          ...r,
          id: `sub:${id}:rule:${idx}`,
        })),
      };
      await onConfigChange({
        ...config,
        subscriptions: [...config.subscriptions, profile],
      });
      setSubDialogOpen(false);
      setSubName('');
      setSubInput('');
      notice(`已导入 ${profile.endpoints.length} 个节点`);
    } catch (err) {
      setSubError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const handlePasteTo = async (setter: (value: string) => void) => {
    const text = (await readClipboardSafe()).trim();
    if (!text) {
      notice('剪贴板为空', 'error');
      return;
    }
    setter(text);
  };

  const openAddNode = (mode: 'uri' | 'manual' = 'uri') => {
    setNodeDialogMode(mode);
    setUriError('');
    setUriText('');
    setNodeDraft(defaultManualDraft());
    setNodeDialogOpen(true);
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
    const target = pendingDelete;
    setPendingDelete(undefined);
    if (target.kind === 'subscription') {
      await onConfigChange({
        ...config,
        subscriptions: config.subscriptions.filter(item => item.id !== target.id),
      });
    } else if (target.kind === 'node') {
      await onConfigChange({
        ...config,
        manualNodes: config.manualNodes.filter(item => item.id !== target.id),
      });
    } else {
      await onConfigChange({
        ...config,
        groups: config.groups.filter(item => item.name !== target.name),
      });
    }
  };

  const handleSyncSubscription = async (profile: LocalSubscriptionProfile) => {
    if (!profile.url) {
      notice('该配置为离线文本导入，无远程订阅链接', 'info');
      return;
    }
    setSyncingSubId(profile.id);
    try {
      const parsed = await parseOrFetchLocalSubscription(profile.url, profile.excludeRegex);
      const updated: LocalSubscriptionProfile = {
        ...profile,
        detectedFormat: parsed.detectedFormat,
        lastSyncedUnixMs: Date.now(),
        lastError: undefined,
        endpoints: parsed.endpoints.map((ep, idx) => ({
          ...ep,
          id: `sub:${profile.id}:${idx}`,
          enabled: true,
        })),
        rules: parsed.rules.map((r, idx) => ({
          ...r,
          id: `sub:${profile.id}:rule:${idx}`,
        })),
      };
      await onConfigChange({
        ...config,
        subscriptions: config.subscriptions.map(item => (item.id === profile.id ? updated : item)),
      });
      notice(`已更新 ${updated.endpoints.length} 个节点`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await onConfigChange({
        ...config,
        subscriptions: config.subscriptions.map(item =>
          item.id === profile.id ? { ...item, lastError: msg } : item,
        ),
      });
      notice(`订阅更新失败：${msg}`, 'error');
    } finally {
      setSyncingSubId(undefined);
    }
  };

  const handleImportUris = async (event: FormEvent) => {
    event.preventDefault();
    if (!uriText.trim()) return;
    setActionBusy(true);
    setUriError('');
    try {
      const parsed = await parseOrFetchLocalSubscription(uriText.trim());
      if (parsed.endpoints.length === 0) {
        throw new Error('未识别到有效分享链接');
      }
      const imported = parsed.endpoints.map((ep, idx) => ({
        ...ep,
        id: `manual:${Date.now()}-${idx}`,
        enabled: true,
      }));
      await onConfigChange({
        ...config,
        manualNodes: [...config.manualNodes, ...imported],
      });
      setNodeDialogOpen(false);
      setUriText('');
      notice(`已导入 ${imported.length} 个节点`);
    } catch (err) {
      setUriError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const handleSaveManualNode = async (event: FormEvent) => {
    event.preventDefault();
    if (!nodeDraft.server.trim()) return;
    setActionBusy(true);
    try {
      const ep = endpointFromDraft(nodeDraft);
      const exists = config.manualNodes.some(item => item.id === ep.id);
      const manualNodes = exists
        ? config.manualNodes.map(item => (item.id === ep.id ? ep : item))
        : [...config.manualNodes, ep];
      await onConfigChange({ ...config, manualNodes });
      setNodeDialogOpen(false);
      notice('节点已保存');
    } finally {
      setActionBusy(false);
    }
  };

  const handleAddRule = async (event: FormEvent) => {
    event.preventDefault();
    if (!newRuleValue.trim()) return;
    const rule: LocalProxyRule = {
      id: `rule-${Date.now()}`,
      name: newRuleValue.trim(),
      enabled: true,
      matchType: newRuleType,
      value: newRuleValue.trim(),
      target: newRuleTarget || 'PROXY',
    };
    await onConfigChange({ ...config, rules: [rule, ...config.rules] });
    setNewRuleValue('');
  };

  const handleAddGroup = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = newGroupName.trim();
    if (!trimmed || config.groups.some(g => g.name === trimmed)) return;
    const group: LocalPolicyGroup = {
      name: trimmed,
      kind: newGroupKind,
      candidates: [],
      latencyThresholdMs: Math.max(0, Number(newGroupThreshold) || 200),
      regionPriority: ['HK', 'TW', 'JP'],
    };
    await onConfigChange({ ...config, groups: [...config.groups, group] });
    setNewGroupName('');
    setSelectedGroupName(trimmed);
  };

  const ruleTargets = [...config.groups.map(g => g.name), 'DIRECT', 'REJECT'];

  return (
    <div className="form-stack proxy-workspace">
      <Panel
        title="本地代理"
        action={<Status state={enabled ? 'online' : 'offline'} label={enabled ? '运行中' : '已关闭'} />}
      >
        <div className="client-metrics">
          <div>
            <span>节点数</span>
            <strong>{allEndpoints.length}</strong>
          </div>
          <div>
            <span>发送</span>
            <strong>{RuntimeDisplay.formatQuantity(totalTx, true)}</strong>
          </div>
          <div>
            <span>接收</span>
            <strong>{RuntimeDisplay.formatQuantity(totalRx, true)}</strong>
          </div>
        </div>

        <div className="proxy-mode-bar">
          <div className="proxy-mode-group" role="group" aria-label="代理模式">
            {MODES.map(mode => (
              <Button
                key={mode.id}
                tone={config.mode === mode.id ? 'primary' : 'ghost'}
                disabled={busy || actionBusy}
                onClick={() => void handleModeChange(mode.id)}
              >
                {mode.label}
              </Button>
            ))}
          </div>
          <Button
            tone="ghost"
            icon="refresh"
            disabled={!enabled || allEndpoints.length === 0}
            busy={probing}
            onClick={() => void handleProbe()}
          >
            测速
          </Button>
        </div>
      </Panel>

      <Tabs
        items={[
          { id: 'nodes', label: '节点', count: allEndpoints.length },
          { id: 'profiles', label: '配置', count: config.subscriptions.length + config.manualNodes.length },
          { id: 'rules', label: '分流', count: config.rules.length },
          { id: 'connections', label: '连接', count: runtime?.connections?.length ?? 0 },
        ]}
        value={subTab}
        onChange={next => {
          const id = next as typeof subTab;
          setSubTab(id);
          if (id === 'connections') {
            void onRefreshRuntime(true);
          }
        }}
      />

      {subTab === 'nodes' && (
        allEndpoints.length === 0 ? (
          <Panel>
            <Empty
              title="尚未导入代理节点"
              action={
                <div className="proxy-profile-actions">
                  <Button icon="plus" onClick={() => { setSubTab('profiles'); openAddSubscription(); }}>
                    添加订阅
                  </Button>
                  <Button tone="ghost" icon="download" onClick={() => { setSubTab('profiles'); openAddNode('uri'); }}>
                    添加节点
                  </Button>
                </div>
              }
            />
          </Panel>
        ) : (
          <div className="form-stack">
            <div className="proxy-group-pills" role="tablist" aria-label="策略组">
              {config.groups.map(group => (
                <Button
                  key={group.name}
                  tone={activeGroup?.name === group.name ? 'primary' : 'ghost'}
                  onClick={() => setSelectedGroupName(group.name)}
                >
                  {group.name}
                </Button>
              ))}
            </div>

            <Panel
              title={activeGroup ? `${activeGroup.name} · ${GROUP_KINDS.find(k => k.id === activeGroup.kind)?.label ?? activeGroup.kind}` : '节点'}
            >
              <div className="proxy-node-grid">
                {activeGroupCandidates.map(cid => {
                  const ep = endpointById.get(cid);
                  const rt = runtimeEndpointById.get(cid);
                  const isActive = activeTargetId === cid;
                  const isGroupRef = config.groups.some(g => g.name === cid);
                  const label = ep?.name ?? (cid === 'DIRECT' ? '直连' : cid === 'REJECT' ? '拒绝' : cid);
                  const badge = isGroupRef ? '策略组' : ep ? protocolBadge(ep) : cid;
                  const rttClass = latencyTone(rt?.rtt_ms, rt?.alive);

                  return (
                    <button
                      key={cid}
                      type="button"
                      className={`proxy-node-card ${isActive ? 'selected' : ''}`}
                      disabled={busy || actionBusy}
                      onClick={() => activeGroup && void handleSelectCandidate(activeGroup.name, cid)}
                    >
                      <div className="proxy-node-card-top">
                        <strong className="proxy-node-name">{label}</strong>
                        <span className={`proxy-latency ${rttClass}`}>
                          {rt?.alive === false ? '超时' : formatLatency(rt?.rtt_ms)}
                        </span>
                      </div>
                      <div className="proxy-node-card-meta">
                        <span className="proxy-badge">{badge}</span>
                        {ep?.region && <span className="proxy-badge">{ep.region}</span>}
                        {ep?.external?.transport.network && ep.external.transport.network !== 'tcp' && (
                          <span className="proxy-badge">{ep.external.transport.network.toUpperCase()}</span>
                        )}
                        {isActive && <span className="proxy-active-mark">当前</span>}
                      </div>
                    </button>
                  );
                })}
              </div>
            </Panel>
          </div>
        )
      )}

      {subTab === 'profiles' && (
        <div className="form-stack">
          <div className="proxy-profile-actions">
            <Button icon="plus" onClick={openAddSubscription}>
              添加订阅
            </Button>
            <Button tone="ghost" icon="download" onClick={() => openAddNode('uri')}>
              添加节点
            </Button>
          </div>

          <Panel title="订阅配置">
            {config.subscriptions.length === 0 ? (
              <Empty title="暂无订阅配置" />
            ) : (
              <div className="entity-list">
                {config.subscriptions.map(profile => (
                  <article className="entity-row" key={profile.id}>
                    <div className="entity-name">
                      <span className={`connection-dot ${profile.enabled ? 'online' : ''}`} aria-hidden="true" />
                      <span>
                        <strong>{profile.name}</strong>
                        <small>
                          {profile.detectedFormat.toUpperCase()} · {profile.endpoints.length} 个节点 · {formatSyncedTime(profile.lastSyncedUnixMs)}
                        </small>
                        {profile.lastError && <small className="error-text">{profile.lastError}</small>}
                      </span>
                    </div>
                    <div className="actions">
                      {profile.url && (
                        <Button
                          tone="ghost"
                          icon="refresh"
                          busy={syncingSubId === profile.id}
                          onClick={() => void handleSyncSubscription(profile)}
                        >
                          更新
                        </Button>
                      )}
                      <Button
                        tone="ghost"
                        icon="edit"
                        aria-label={`编辑 ${profile.name}`}
                        onClick={() => openEditSubscription(profile)}
                      />
                      <Button
                        tone="ghost"
                        onClick={() =>
                          void onConfigChange({
                            ...config,
                            subscriptions: config.subscriptions.map(item =>
                              item.id === profile.id ? { ...item, enabled: !item.enabled } : item,
                            ),
                          })
                        }
                      >
                        {profile.enabled ? '停用' : '启用'}
                      </Button>
                      <Button
                        tone="danger"
                        icon="trash"
                        aria-label={`删除 ${profile.name}`}
                        onClick={() => setPendingDelete({ kind: 'subscription', id: profile.id, name: profile.name })}
                      />
                    </div>
                  </article>
                ))}
              </div>
            )}
          </Panel>

          <Panel title="手动节点">
            {config.manualNodes.length === 0 ? (
              <Empty title="暂无手动节点" />
            ) : (
              <div className="entity-list">
                {config.manualNodes.map(ep => (
                  <article className="entity-row" key={ep.id}>
                    <div className="entity-name">
                      <span className={`connection-dot ${ep.enabled ? 'online' : ''}`} aria-hidden="true" />
                      <span>
                        <strong>{ep.name}</strong>
                        <small className="mono">
                          {protocolBadge(ep)}
                          {ep.region ? ` · ${ep.region}` : ''}
                          {ep.external ? ` · ${ep.external.server}:${ep.external.port}` : ''}
                        </small>
                      </span>
                    </div>
                    <div className="actions">
                      <Button
                        tone="ghost"
                        icon="edit"
                        aria-label={`编辑 ${ep.name}`}
                        onClick={() => {
                          setNodeDraft(draftFromEndpoint(ep));
                          setNodeDialogMode('manual');
                          setNodeDialogOpen(true);
                        }}
                      />
                      <Button
                        tone="danger"
                        icon="trash"
                        aria-label={`删除 ${ep.name}`}
                        onClick={() => setPendingDelete({ kind: 'node', id: ep.id, name: ep.name })}
                      />
                    </div>
                  </article>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {subTab === 'rules' && (
        <div className="form-stack">
          <Panel title="内置分流预设">
            <div className="form-stack">
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={config.presets.cnDirect}
                  onChange={event =>
                    void onConfigChange({
                      ...config,
                      presets: { ...config.presets, cnDirect: event.target.checked },
                    })
                  }
                />
                国内常见域名直连
              </label>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={config.presets.adReject}
                  onChange={event =>
                    void onConfigChange({
                      ...config,
                      presets: { ...config.presets, adReject: event.target.checked },
                    })
                  }
                />
                精简广告拦截
              </label>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={config.presets.overseasProxy}
                  onChange={event =>
                    void onConfigChange({
                      ...config,
                      presets: { ...config.presets, overseasProxy: event.target.checked },
                    })
                  }
                />
                其余流量走默认策略组
              </label>
            </div>
          </Panel>

          <Panel title="自定义分流规则">
            <form className="proxy-inline-form" onSubmit={event => void handleAddRule(event)}>
              <select
                aria-label="规则类型"
                value={newRuleType}
                onChange={event => setNewRuleType(event.target.value as LocalRuleMatchType)}
              >
                {RULE_MATCH_TYPES.map(item => (
                  <option key={item.id} value={item.id}>{item.label}</option>
                ))}
              </select>
              <input
                className="mono"
                placeholder="例如 openai.com, github.com 或 8.8.8.8/32"
                value={newRuleValue}
                onChange={event => setNewRuleValue(event.target.value)}
              />
              <select
                aria-label="规则动作"
                value={newRuleTarget}
                onChange={event => setNewRuleTarget(event.target.value)}
              >
                {ruleTargets.map(target => (
                  <option key={target} value={target}>{target}</option>
                ))}
              </select>
              <Button type="submit" icon="plus" disabled={!newRuleValue.trim()}>
                添加
              </Button>
            </form>

            {config.rules.length === 0 ? (
              <Empty title="暂无自定义规则" />
            ) : (
              <div className="entity-list setting-actions">
                {config.rules.map(rule => (
                  <article className="entity-row" key={rule.id}>
                    <div className="entity-name">
                      <span>
                        <strong className="mono">{rule.value}</strong>
                        <small>{rule.matchType.toUpperCase()} -&gt; {rule.target}</small>
                      </span>
                    </div>
                    <Button
                      tone="danger"
                      icon="trash"
                      aria-label={`删除规则 ${rule.value}`}
                      onClick={() =>
                        void onConfigChange({
                          ...config,
                          rules: config.rules.filter(item => item.id !== rule.id),
                        })
                      }
                    />
                  </article>
                ))}
              </div>
            )}
          </Panel>

          <Panel title="策略组">
            <form className="proxy-inline-form" onSubmit={event => void handleAddGroup(event)}>
              <input
                placeholder="香港优选"
                value={newGroupName}
                onChange={event => setNewGroupName(event.target.value)}
              />
              <select
                aria-label="策略组类型"
                value={newGroupKind}
                onChange={event => setNewGroupKind(event.target.value as LocalGroupKind)}
              >
                {GROUP_KINDS.map(item => (
                  <option key={item.id} value={item.id}>{item.label}</option>
                ))}
              </select>
              <input
                type="number"
                min={0}
                max={5000}
                aria-label="延迟阈值 ms"
                value={newGroupThreshold}
                onChange={event => setNewGroupThreshold(Number(event.target.value))}
              />
              <Button type="submit" icon="plus" disabled={!newGroupName.trim()}>
                新建
              </Button>
            </form>

            <div className="entity-list setting-actions">
              {config.groups.map(group => (
                <article className="entity-row" key={group.name}>
                  <div className="entity-name">
                    <span>
                      <strong>{group.name}</strong>
                      <small>
                        {GROUP_KINDS.find(k => k.id === group.kind)?.label ?? group.kind}
                        {group.latencyThresholdMs > 0 ? ` · 阈值 ${group.latencyThresholdMs} ms` : ''}
                      </small>
                    </span>
                  </div>
                  {group.name !== 'PROXY' && (
                    <Button
                      tone="danger"
                      icon="trash"
                      aria-label={`删除策略组 ${group.name}`}
                      onClick={() => setPendingDelete({ kind: 'group', name: group.name })}
                    />
                  )}
                </article>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {subTab === 'connections' && (
        <Panel
          title="实时连接"
          action={
            <Button tone="ghost" icon="refresh" onClick={() => void onRefreshRuntime(true)}>
              刷新
            </Button>
          }
        >
          {!runtime?.connections?.length ? (
            <Empty title="暂无活跃代理连接" />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>目标</th>
                    <th>规则</th>
                    <th>出站</th>
                    <th>流量</th>
                  </tr>
                </thead>
                <tbody>
                  {runtime.connections.map(conn => (
                    <tr key={conn.id}>
                      <td className="mono">{conn.dst_host || conn.dst_ip}:{conn.dst_port}</td>
                      <td>{conn.matched_rule}</td>
                      <td>{conn.outbound_id}</td>
                      <td className="mono">
                        {RuntimeDisplay.formatQuantity(Number(conn.tx_bytes) || 0, true)} / {RuntimeDisplay.formatQuantity(Number(conn.rx_bytes) || 0, true)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      <Dialog
        open={subDialogOpen}
        title={editingSubId ? '编辑订阅配置' : '添加订阅配置'}
        onClose={() => { if (!actionBusy) { setSubDialogOpen(false); setEditingSubId(undefined); } }}
        wide
      >
        {subError && <Alert tone="error">{subError}</Alert>}
        <form className="form-stack" onSubmit={event => void handleSaveSubscription(event)}>
          <Field label="配置名称">
            <input
              placeholder="例如 主力订阅"
              value={subName}
              disabled={actionBusy}
              onChange={event => setSubName(event.target.value)}
            />
          </Field>
          <Field label="订阅链接或原始配置">
            <textarea
              className="mono"
              rows={6}
              placeholder="https://example.com/subscribe?clash=1"
              value={subInput}
              disabled={actionBusy}
              onChange={event => setSubInput(event.target.value)}
            />
          </Field>
          <Field label="排除节点关键字正则">
            <input
              className="mono"
              value={subExcludeRegex}
              disabled={actionBusy}
              onChange={event => setSubExcludeRegex(event.target.value)}
            />
          </Field>
          <div className="actions end">
            <Button tone="ghost" icon="copy" disabled={actionBusy} onClick={() => void handlePasteTo(setSubInput)}>
              粘贴剪贴板
            </Button>
            <Button tone="ghost" disabled={actionBusy} onClick={() => { setSubDialogOpen(false); setEditingSubId(undefined); }}>
              取消
            </Button>
            <Button type="submit" busy={actionBusy} disabled={!editingSubId && !subInput.trim()}>
              {editingSubId ? '保存并更新' : '导入并保存'}
            </Button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={nodeDialogOpen}
        title={nodeDraft.id ? '编辑代理节点' : '添加节点'}
        onClose={() => { if (!actionBusy) setNodeDialogOpen(false); }}
        wide
      >
        {!nodeDraft.id && (
          <Tabs
            items={[
              { id: 'uri', label: '分享链接' },
              { id: 'manual', label: '手动填写' },
            ]}
            value={nodeDialogMode}
            onChange={next => {
              setNodeDialogMode(next as 'uri' | 'manual');
              setUriError('');
            }}
          />
        )}
        {!nodeDraft.id && nodeDialogMode === 'uri' ? (
          <>
            {uriError && <Alert tone="error">{uriError}</Alert>}
            <form className="form-stack" onSubmit={event => void handleImportUris(event)}>
              <Field label="分享链接">
                <textarea
                  className="mono"
                  rows={8}
                  placeholder={'vless://...\ntrojan://...\nss://...'}
                  value={uriText}
                  disabled={actionBusy}
                  onChange={event => setUriText(event.target.value)}
                />
              </Field>
              <div className="actions end">
                <Button tone="ghost" icon="copy" disabled={actionBusy} onClick={() => void handlePasteTo(setUriText)}>
                  粘贴剪贴板
                </Button>
                <Button tone="ghost" disabled={actionBusy} onClick={() => setNodeDialogOpen(false)}>
                  取消
                </Button>
                <Button type="submit" busy={actionBusy} disabled={!uriText.trim()}>
                  解析并导入
                </Button>
              </div>
            </form>
          </>
        ) : (
        <form className="form-stack" onSubmit={event => void handleSaveManualNode(event)}>
          <div className="form-grid">
            <Field label="节点名称">
              <input
                placeholder="例如 香港节点 01"
                value={nodeDraft.name}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, name: event.target.value }))}
              />
            </Field>
            <Field label="协议">
              <select
                value={nodeDraft.protocol}
                disabled={actionBusy}
                onChange={event =>
                  setNodeDraft(prev => ({ ...prev, protocol: event.target.value as ManualNodeDraft['protocol'] }))
                }
              >
                <option value="vless">VLESS</option>
                <option value="trojan">Trojan</option>
                <option value="shadowsocks">Shadowsocks</option>
                <option value="vmess">VMess</option>
                <option value="hysteria2">Hysteria2</option>
                <option value="tuic">TUIC</option>
              </select>
            </Field>
          </div>

          <div className="form-grid">
            <Field label="服务器地址">
              <input
                className="mono"
                required
                value={nodeDraft.server}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, server: event.target.value }))}
              />
            </Field>
            <Field label="端口">
              <input
                type="number"
                min={1}
                max={65535}
                value={nodeDraft.port}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, port: Number(event.target.value) }))}
              />
            </Field>
          </div>

          <div className="form-grid">
            <Field label={nodeDraft.protocol === 'vless' || nodeDraft.protocol === 'vmess' || nodeDraft.protocol === 'tuic' ? 'UUID' : '密码'}>
              <input
                className="mono"
                value={nodeDraft.secret}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, secret: event.target.value }))}
              />
            </Field>
            {nodeDraft.protocol === 'tuic' && (
              <Field label="TUIC 密码">
                <input
                  className="mono"
                  value={nodeDraft.password}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, password: event.target.value }))}
                />
              </Field>
            )}
            {nodeDraft.protocol === 'shadowsocks' && (
              <Field label="加密方式">
                <input
                  className="mono"
                  value={nodeDraft.method}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, method: event.target.value }))}
                />
              </Field>
            )}
            {nodeDraft.protocol === 'vless' && (
              <Field label="Flow">
                <input
                  className="mono"
                  placeholder="xtls-rprx-vision"
                  value={nodeDraft.flow}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, flow: event.target.value }))}
                />
              </Field>
            )}
            {nodeDraft.protocol === 'vmess' && (
              <Field label="加密方式">
                <input
                  className="mono"
                  value={nodeDraft.vmessSecurity}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, vmessSecurity: event.target.value }))}
                />
              </Field>
            )}
            {nodeDraft.protocol === 'hysteria2' && (
              <Field label="混淆类型">
                <input
                  className="mono"
                  placeholder="salamander"
                  value={nodeDraft.obfs}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, obfs: event.target.value }))}
                />
              </Field>
            )}
            {nodeDraft.protocol === 'hysteria2' && (
              <Field label="混淆密码">
                <input
                  className="mono"
                  value={nodeDraft.obfsPassword}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, obfsPassword: event.target.value }))}
                />
              </Field>
            )}
            {nodeDraft.protocol === 'tuic' && (
              <Field label="拥塞控制">
                <select
                  value={nodeDraft.congestionControl}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, congestionControl: event.target.value }))}
                >
                  <option value="bbr">bbr</option>
                  <option value="cubic">cubic</option>
                  <option value="new_reno">new_reno</option>
                </select>
              </Field>
            )}
          </div>

          <div className="form-grid">
            <Field label="传输协议">
              <select
                value={nodeDraft.network}
                disabled={actionBusy || nodeDraft.protocol === 'hysteria2' || nodeDraft.protocol === 'tuic'}
                onChange={event => setNodeDraft(prev => ({ ...prev, network: event.target.value }))}
              >
                <option value="tcp">TCP</option>
                <option value="ws">WebSocket</option>
                <option value="grpc">gRPC</option>
                <option value="httpupgrade">HTTPUpgrade</option>
                <option value="quic">QUIC</option>
              </select>
            </Field>
            <Field label="SNI">
              <input
                className="mono"
                value={nodeDraft.sni}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, sni: event.target.value }))}
              />
            </Field>
            <Field label="uTLS 指纹">
              <select
                value={nodeDraft.fingerprint}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, fingerprint: event.target.value }))}
              >
                <option value="">默认</option>
                <option value="chrome">chrome</option>
                <option value="firefox">firefox</option>
                <option value="safari">safari</option>
                <option value="ios">ios</option>
                <option value="randomized">randomized</option>
              </select>
            </Field>
            <Field label="ALPN">
              <input
                className="mono"
                placeholder="h2,http/1.1"
                value={nodeDraft.alpn}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, alpn: event.target.value }))}
              />
            </Field>
          </div>

          {(nodeDraft.network === 'ws' || nodeDraft.network === 'httpupgrade') && (
            <div className="form-grid">
              <Field label="WebSocket Path">
                <input
                  className="mono"
                  placeholder="/"
                  value={nodeDraft.wsPath}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, wsPath: event.target.value }))}
                />
              </Field>
              <Field label="WebSocket Host">
                <input
                  className="mono"
                  value={nodeDraft.wsHost}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, wsHost: event.target.value }))}
                />
              </Field>
            </div>
          )}

          {nodeDraft.network === 'grpc' && (
            <Field label="gRPC ServiceName">
              <input
                className="mono"
                value={nodeDraft.grpcServiceName}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, grpcServiceName: event.target.value }))}
              />
            </Field>
          )}

          {nodeDraft.protocol === 'vless' && (
            <div className="form-grid">
              <Field label="REALITY PublicKey">
                <input
                  className="mono"
                  value={nodeDraft.realityPublicKey}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, realityPublicKey: event.target.value }))}
                />
              </Field>
              <Field label="REALITY ShortId">
                <input
                  className="mono"
                  value={nodeDraft.realityShortId}
                  disabled={actionBusy}
                  onChange={event => setNodeDraft(prev => ({ ...prev, realityShortId: event.target.value }))}
                />
              </Field>
            </div>
          )}

          <div className="proxy-chip-row">
            <label className="check-row">
              <input
                type="checkbox"
                checked={nodeDraft.tls}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, tls: event.target.checked }))}
              />
              启用 TLS
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={nodeDraft.skipCertVerify}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, skipCertVerify: event.target.checked }))}
              />
              跳过证书校验
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={nodeDraft.udp}
                disabled={actionBusy}
                onChange={event => setNodeDraft(prev => ({ ...prev, udp: event.target.checked }))}
              />
              UDP 转发
            </label>
          </div>

          <div className="actions end">
            <Button tone="ghost" disabled={actionBusy} onClick={() => setNodeDialogOpen(false)}>
              取消
            </Button>
            <Button type="submit" busy={actionBusy} disabled={!nodeDraft.server.trim()}>
              保存节点
            </Button>
          </div>
        </form>
        )}
      </Dialog>

      <Dialog
        open={Boolean(pendingDelete)}
        title={
          pendingDelete?.kind === 'subscription'
            ? '删除订阅'
            : pendingDelete?.kind === 'node'
              ? '删除节点'
              : '删除策略组'
        }
        onClose={() => setPendingDelete(undefined)}
        footer={
          <>
            <Button tone="ghost" onClick={() => setPendingDelete(undefined)}>
              取消
            </Button>
            <Button tone="danger" onClick={() => void handleConfirmDelete()}>
              确认删除
            </Button>
          </>
        }
      >
        <p className="entity-secondary">确认删除「{pendingDelete?.name}」？</p>
      </Dialog>
    </div>
  );
}
