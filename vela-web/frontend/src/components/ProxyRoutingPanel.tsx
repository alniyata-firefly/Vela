import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import ApiClient, {
  type ExternalProxyProviderRecord,
  type ProxyPolicyBundle,
  type RoutingMode,
  type RuleSpec,
} from '../lib/api';
import { useResource } from '../lib/hooks';
import { useMetricFormat } from './MetricFormat';
import { Alert, Button, Dialog, Empty, Field, Panel, Status, Tabs, useNotice } from './ui';
import { errorMessage } from './NetworkSettingsForm';

interface ProxyRoutingPanelProps {
  api: ApiClient;
  networkId: string;
}

const PRESET_RULESETS = [
  { tag: 'geosite-cn', labelKey: 'proxy.presetCnDirect', target: 'DIRECT' },
  { tag: 'geosite-geolocation-!cn', labelKey: 'proxy.presetOverseas', target: 'PROXY' },
  { tag: 'ad-reject', labelKey: 'proxy.presetAdReject', target: 'REJECT' },
] as const;

export function ProxyRoutingPanel({ api, networkId }: ProxyRoutingPanelProps) {
  const { t } = useTranslation('networks');
  const fmt = useMetricFormat();
  const notice = useNotice();

  const policyRes = useResource(() => api.get_proxy_policy(networkId), `proxy-policy:${networkId}`);
  const runtimeRes = useResource(
    () => api.query_proxy_runtime(networkId),
    `proxy-runtime:${networkId}`,
    8000,
  );
  const providersRes = useResource(
    () => api.list_proxy_providers(networkId),
    `proxy-providers:${networkId}`,
  );

  const [draft, setDraft] = useState<ProxyPolicyBundle>();
  const [subTab, setSubTab] = useState<'groups' | 'rules' | 'providers'>('groups');
  const [busy, setBusy] = useState(false);
  const [probing, setProbing] = useState(false);
  const [error, setError] = useState<unknown>(null);

  // New custom rule inline inputs
  const [newRuleValue, setNewRuleValue] = useState('');
  const [newRuleTarget, setNewRuleTarget] = useState('PROXY');

  // Add subscription dialog state
  const [providerDialogOpen, setProviderDialogOpen] = useState(false);
  const [provName, setProvName] = useState('');
  const [provUrl, setProvUrl] = useState('');
  const [provExclude, setProvExclude] = useState('免费|过期|剩余|官网');
  const [syncingId, setSyncingId] = useState<string>();

  useEffect(() => {
    if (policyRes.data) {
      setDraft(policyRes.data.policy);
    }
  }, [policyRes.data]);

  const proxyCompatEnabled = policyRes.data?.proxy_compat_enabled ?? false;

  const savePolicy = async (next: ProxyPolicyBundle) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await api.update_proxy_policy(networkId, next);
      setDraft(updated.policy);
      policyRes.refresh();
      runtimeRes.refresh();
      notice({ key: 'proxy.saved', ns: 'networks' }, 'success');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleSelectTarget = async (groupName: string, targetId: string, modeOverride?: RoutingMode) => {
    setBusy(true);
    setError(null);
    try {
      await api.select_proxy_group_target(networkId, groupName, {
        target_id: targetId,
        mode_override: modeOverride,
      });
      runtimeRes.refresh();
      policyRes.refresh();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleProbe = async () => {
    setProbing(true);
    setError(null);
    try {
      await api.trigger_proxy_probe(networkId, {});
      runtimeRes.refresh();
    } catch (err) {
      setError(err);
    } finally {
      setProbing(false);
    }
  };

  const togglePresetRule = (tag: string, target: string, enabled: boolean) => {
    if (!draft) return;
    const ruleId = `preset:${tag}`;
    const others = draft.rules.filter(r => r.id !== ruleId);
    const nextRules: RuleSpec[] = enabled
      ? [
          ...others,
          {
            id: ruleId,
            name: tag,
            enabled: true,
            condition: { type: 'rule_set', tags: [tag] },
            target,
          },
        ]
      : others;
    setDraft({ ...draft, rules: nextRules });
  };

  const addCustomRule = () => {
    if (!draft || !newRuleValue.trim()) return;
    const val = newRuleValue.trim();
    const isCidr = val.includes('/') || /^[\d.:]+$/.test(val);
    const nextRule: RuleSpec = {
      id: `custom:${Date.now()}`,
      name: val,
      enabled: true,
      condition: isCidr
        ? { type: 'ip_cidr', values: [val] }
        : { type: 'domain_suffix', values: [val] },
      target: newRuleTarget,
    };
    setDraft({ ...draft, rules: [nextRule, ...draft.rules] });
    setNewRuleValue('');
  };

  const handleAddProvider = async () => {
    if (!provName.trim() || !provUrl.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const created = await api.upsert_proxy_provider(networkId, {
        name: provName.trim(),
        url: provUrl.trim(),
        exclude_regex: provExclude.trim() || null,
        enabled: true,
      });
      setProviderDialogOpen(false);
      setProvName('');
      setProvUrl('');
      setSyncingId(created.id);
      await api.sync_proxy_provider(networkId, created.id);
      providersRes.refresh();
      policyRes.refresh();
      runtimeRes.refresh();
      notice({ key: 'proxy.providers.synced', ns: 'networks' }, 'success');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
      setSyncingId(undefined);
    }
  };

  const handleSyncProvider = async (provider: ExternalProxyProviderRecord) => {
    setSyncingId(provider.id);
    setError(null);
    try {
      await api.sync_proxy_provider(networkId, provider.id);
      providersRes.refresh();
      policyRes.refresh();
      runtimeRes.refresh();
      notice({ key: 'proxy.providers.synced', ns: 'networks' }, 'success');
    } catch (err) {
      setError(err);
    } finally {
      setSyncingId(undefined);
    }
  };

  const handleDeleteProvider = async (providerId: string) => {
    setBusy(true);
    setError(null);
    try {
      await api.delete_proxy_provider(networkId, providerId);
      providersRes.refresh();
      policyRes.refresh();
      runtimeRes.refresh();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  if (policyRes.loading && !draft) {
    return (
      <Panel>
        <p className="loading-lines" role="status">
          {t('actions.loading')}
        </p>
      </Panel>
    );
  }

  if (!draft) {
    return (
      <Empty
        title={t('proxy.enableTitle')}
        action={<Button onClick={policyRes.refresh}>{t('actions.retry')}</Button>}
      />
    );
  }

  // Progressive disclosure: keep pure-mesh networks completely clutter-free when proxy is disabled.
  if (!draft.enabled) {
    return (
      <Panel
        title={t('proxy.enableTitle')}
        action={
          <Button
            busy={busy}
            onClick={() => void savePolicy({ ...draft, enabled: true, mode: 'smart_rule' })}
          >
            {t('proxy.enableAction')}
          </Button>
        }
      >
        {error !== null && <Alert tone="error">{errorMessage(error)}</Alert>}
        <p className="muted">{t('proxy.builtinNotice')}</p>
      </Panel>
    );
  }

  const runtime = runtimeRes.data;
  const endpointById = new Map((runtime?.endpoints ?? []).map(ep => [ep.id, ep]));
  const subTabs = [
    { id: 'groups', label: t('proxy.subtabs.groups') },
    { id: 'rules', label: t('proxy.subtabs.rules') },
    ...(proxyCompatEnabled
      ? [{ id: 'providers', label: t('proxy.subtabs.providers'), count: providersRes.data?.length }]
      : []),
  ];

  return (
    <div className="stack">
      {error !== null && <Alert tone="error">{errorMessage(error)}</Alert>}

      <div className="list-toolbar">
        <Tabs
          items={subTabs}
          value={subTab}
          onChange={next => setSubTab(next as 'groups' | 'rules' | 'providers')}
        />
        <div className="actions">
          <Button
            tone="ghost"
            busy={busy}
            onClick={() => void savePolicy({ ...draft, enabled: false })}
          >
            {t('proxy.disableAction')}
          </Button>
        </div>
      </div>

      {subTab === 'groups' && (
        <>
          <Panel
            title={t('proxy.mode.label')}
            action={
              <Button tone="ghost" icon="refresh" busy={probing} onClick={handleProbe}>
                {probing ? t('proxy.probing') : t('proxy.probe')}
              </Button>
            }
          >
            <div className="actions">
              {(['smart_rule', 'mesh_only', 'global_proxy'] as RoutingMode[]).map(mode => (
                <Button
                  key={mode}
                  tone={draft.mode === mode ? 'primary' : 'ghost'}
                  disabled={busy}
                  onClick={() => void savePolicy({ ...draft, mode })}
                >
                  {t(`proxy.mode.${mode}`)}
                </Button>
              ))}
            </div>
          </Panel>

          {(runtime?.groups ?? []).map(group => (
            <Panel key={group.name} title={group.name}>
              {group.candidates.length === 0 ? (
                <Empty title={t('proxy.noEndpoints')} />
              ) : (
                <div className="entity-list">
                  {group.candidates.map(candidateId => {
                    const ep = endpointById.get(candidateId);
                    const isActive = group.active_target === candidateId;
                    return (
                      <article className="entity-row" key={candidateId}>
                        <div className="entity-name">
                          <span
                            className={`connection-dot ${ep?.alive !== false ? 'online' : ''}`}
                            aria-hidden="true"
                          />
                          <span>
                            <strong>{ep?.name ?? candidateId}</strong>
                            <small>
                              {ep?.kind === 'vela_native'
                                ? t('proxy.nativeTag')
                                : t('proxy.externalTag')}
                              {ep?.region ? ` · ${ep.region}` : ''}
                              {ep && (ep.tx_bytes > 0 || ep.rx_bytes > 0)
                                ? ` · ${fmt.quantity(ep.tx_bytes + ep.rx_bytes, true)}`
                                : ''}
                            </small>
                          </span>
                        </div>
                        <div className="actions">
                          <span className="mono muted">
                            {ep?.rtt_ms != null ? fmt.milliseconds(ep.rtt_ms) : '—'}
                          </span>
                          {isActive ? (
                            <Status state="online" label={t('proxy.active')} />
                          ) : (
                            <Button
                              tone="ghost"
                              disabled={busy}
                              onClick={() => void handleSelectTarget(group.name, candidateId)}
                            >
                              {t('proxy.active')}
                            </Button>
                          )}
                        </div>
                      </article>
                    );
                  })}
                </div>
              )}
            </Panel>
          ))}
        </>
      )}

      {subTab === 'rules' && (
        <Panel
          title={t('proxy.subtabs.rules')}
          action={
            <Button busy={busy} onClick={() => void savePolicy(draft)}>
              {t('proxy.save')}
            </Button>
          }
        >
          <div className="form-stack">
            <Alert tone="info">{t('proxy.builtinNotice')}</Alert>

            <Field label={t('proxy.presets')}>
              <div className="form-stack">
                {PRESET_RULESETS.map(preset => {
                  const checked = draft.rules.some(r => r.id === `preset:${preset.tag}` && r.enabled);
                  return (
                    <label className="checkbox-row" key={preset.tag}>
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={busy}
                        onChange={e => togglePresetRule(preset.tag, preset.target, e.target.checked)}
                      />
                      <span>{t(preset.labelKey)}</span>
                    </label>
                  );
                })}
              </div>
            </Field>

            <Field label={t('proxy.customRules')}>
              <div className="list-toolbar">
                <input
                  className="mono"
                  placeholder={t('proxy.ruleValuePlaceholder')}
                  value={newRuleValue}
                  onChange={e => setNewRuleValue(e.target.value)}
                  disabled={busy}
                />
                <select
                  value={newRuleTarget}
                  onChange={e => setNewRuleTarget(e.target.value)}
                  disabled={busy}
                >
                  <option value={draft.default_group || 'PROXY'}>{draft.default_group || 'PROXY'}</option>
                  <option value="DIRECT">{t('proxy.ruleTargetDirect')}</option>
                  <option value="REJECT">{t('proxy.ruleTargetReject')}</option>
                </select>
                <Button tone="ghost" icon="plus" disabled={busy || !newRuleValue.trim()} onClick={addCustomRule}>
                  {t('proxy.addRule')}
                </Button>
              </div>
            </Field>

            <div className="entity-list">
              {draft.rules
                .filter(r => !r.id.startsWith('preset:'))
                .map(rule => (
                  <article className="entity-row" key={rule.id}>
                    <span className="mono">{rule.name || rule.id}</span>
                    <div className="actions">
                      <span className="muted">{rule.target}</span>
                      <Button
                        tone="danger"
                        icon="trash"
                        disabled={busy}
                        onClick={() =>
                          setDraft({
                            ...draft,
                            rules: draft.rules.filter(item => item.id !== rule.id),
                          })
                        }
                      />
                    </div>
                  </article>
                ))}
            </div>

            <details className="form-stack">
              <summary className="muted">{t('proxy.advancedDns')}</summary>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={draft.dns.hijack_port_53}
                  onChange={e =>
                    setDraft({ ...draft, dns: { ...draft.dns, hijack_port_53: e.target.checked } })
                  }
                />
                <span>{t('proxy.dnsHijack')}</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={draft.dns.reverse_mapping}
                  onChange={e =>
                    setDraft({ ...draft, dns: { ...draft.dns, reverse_mapping: e.target.checked } })
                  }
                />
                <span>{t('proxy.dnsReverse')}</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={draft.dns.store_fakeip}
                  onChange={e =>
                    setDraft({ ...draft, dns: { ...draft.dns, store_fakeip: e.target.checked } })
                  }
                />
                <span>{t('proxy.dnsStoreFakeIp')}</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={draft.sniffer_enabled}
                  onChange={e => setDraft({ ...draft, sniffer_enabled: e.target.checked })}
                />
                <span>{t('proxy.sniffer')}</span>
              </label>
            </details>
          </div>
        </Panel>
      )}

      {subTab === 'providers' && proxyCompatEnabled && (
        <Panel
          title={t('proxy.subtabs.providers')}
          action={
            <Button icon="plus" onClick={() => setProviderDialogOpen(true)}>
              {t('proxy.providers.add')}
            </Button>
          }
        >
          {!providersRes.data || providersRes.data.length === 0 ? (
            <Empty
              title={t('proxy.providers.empty')}
              action={
                <Button onClick={() => setProviderDialogOpen(true)}>
                  {t('proxy.providers.add')}
                </Button>
              }
            />
          ) : (
            <div className="entity-list">
              {providersRes.data.map(prov => (
                <article className="entity-row" key={prov.id}>
                  <div className="entity-name">
                    <span>
                      <strong>{prov.name}</strong>
                      <small className="mono">
                        {prov.format} · {t('proxy.providers.nodesCount', { count: prov.cached_endpoints.length })}
                      </small>
                      {prov.last_error && <small className="error-text">{prov.last_error}</small>}
                    </span>
                  </div>
                  <div className="row-actions">
                    <Button
                      tone="ghost"
                      icon="refresh"
                      busy={syncingId === prov.id}
                      onClick={() => void handleSyncProvider(prov)}
                    >
                      {t('proxy.providers.sync')}
                    </Button>
                    <Button
                      tone="danger"
                      icon="trash"
                      disabled={busy}
                      onClick={() => void handleDeleteProvider(prov.id)}
                    />
                  </div>
                </article>
              ))}
            </div>
          )}
        </Panel>
      )}

      <Dialog
        open={providerDialogOpen}
        title={t('proxy.providers.add')}
        onClose={() => !busy && setProviderDialogOpen(false)}
        footer={
          <>
            <Button tone="ghost" onClick={() => setProviderDialogOpen(false)} disabled={busy}>
              {t('actions.cancel')}
            </Button>
            <Button
              busy={busy}
              disabled={!provName.trim() || !provUrl.trim()}
              onClick={handleAddProvider}
            >
              {t('proxy.providers.add')}
            </Button>
          </>
        }
      >
        <div className="form-stack">
          <Field label={t('proxy.providers.name')}>
            <input value={provName} onChange={e => setProvName(e.target.value)} disabled={busy} />
          </Field>
          <Field label={t('proxy.providers.url')}>
            <input
              className="mono"
              value={provUrl}
              onChange={e => setProvUrl(e.target.value)}
              disabled={busy}
            />
          </Field>
          <Field label={t('proxy.providers.excludeRegex')}>
            <input
              className="mono"
              value={provExclude}
              onChange={e => setProvExclude(e.target.value)}
              disabled={busy}
            />
          </Field>
        </div>
      </Dialog>
    </div>
  );
}
