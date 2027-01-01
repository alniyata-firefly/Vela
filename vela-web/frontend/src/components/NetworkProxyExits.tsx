import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import ApiClient, {
  type CentralNetworkDetail,
  type CentralNetworkMember,
  type ProxyExitUpdateReq,
  type ProxyIsolationMode,
} from '../lib/api';
import { useResource } from '../lib/hooks';
import { Utils } from '../lib/shared';
import { managementConnectionState } from '../lib/management-status';
import { memberName } from './MemberEditor';
import { errorMessage, splitList } from './NetworkSettingsForm';
import { Alert, Button, Dialog, Empty, Field, Panel, Status, useNotice } from './ui';

interface NetworkProxyExitsProps {
  api: ApiClient;
  network: CentralNetworkDetail;
  members: CentralNetworkMember[];
  loading: boolean;
  managementUnknown?: boolean;
  onChanged: () => void;
  onObserve: () => void;
}

interface ProxyExitDraft {
  deviceId: string;
  isNewMember: boolean;
  hostnameOverride: string;
  virtualIpv4: string;
  region: string;
  publicEndpointsText: string;
  isolation: ProxyIsolationMode;
  realitySni: string;
  realityListenPort: number;
  parallelLanes: number;
  disableInnerEncryption: boolean;
  rotateKeys: boolean;
  restrictToAllowedMembers: boolean;
  allowedMemberDeviceIds: string[];
  realityPublicKey: string;
  realityShortId: string;
}

function defaultDraft(deviceId = '', isNewMember = false): ProxyExitDraft {
  return {
    deviceId,
    isNewMember,
    hostnameOverride: '',
    virtualIpv4: '',
    region: '',
    publicEndpointsText: '',
    isolation: 'proxy_only',
    realitySni: 'www.microsoft.com',
    realityListenPort: 443,
    parallelLanes: 2,
    disableInnerEncryption: true,
    rotateKeys: false,
    restrictToAllowedMembers: false,
    allowedMemberDeviceIds: [],
    realityPublicKey: '',
    realityShortId: '',
  };
}

function draftFromMember(member: CentralNetworkMember): ProxyExitDraft {
  const exit = member.proxy_exit;
  return {
    deviceId: member.device_id,
    isNewMember: false,
    hostnameOverride: member.hostname_override ?? '',
    virtualIpv4: member.virtual_ipv4 ?? '',
    region: exit?.region ?? '',
    publicEndpointsText: (exit?.public_endpoints ?? []).join('\n'),
    isolation: exit?.isolation ?? 'proxy_only',
    realitySni: exit?.reality_sni || 'www.microsoft.com',
    realityListenPort: exit?.reality_listen_port || 443,
    parallelLanes: exit?.parallel_lanes || 2,
    disableInnerEncryption: exit?.disable_inner_encryption_on_tls ?? true,
    rotateKeys: false,
    restrictToAllowedMembers: exit?.restrict_to_allowed_members ?? false,
    allowedMemberDeviceIds: [...(exit?.allowed_member_device_ids ?? [])],
    realityPublicKey: exit?.reality_public_key ?? '',
    realityShortId: exit?.reality_short_id ?? '',
  };
}

function isEligibleLinuxOs(os: string | undefined): boolean {
  const norm = (os ?? '').trim().toLowerCase();
  if (!norm) return true;
  return norm === 'linux' || (norm.includes('linux') && !norm.includes('android'));
}

export function NetworkProxyExits({
  api,
  network,
  members,
  loading,
  managementUnknown = false,
  onChanged,
  onObserve,
}: NetworkProxyExitsProps) {
  const { t } = useTranslation('networks');
  const notice = useNotice();

  const [dialogMode, setDialogMode] = useState<'add' | 'edit' | null>(null);
  const [draft, setDraft] = useState<ProxyExitDraft>(() => defaultDraft());
  const [editingMember, setEditingMember] = useState<CentralNetworkMember | null>(null);
  const [demotingMember, setDemotingMember] = useState<CentralNetworkMember | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const devicesResource = useResource(
    () => api.list_machines(),
    `proxy-exit-devices:${network.network_id}`,
    dialogMode === 'add' ? 5000 : 0,
  );

  const deviceInfos = useMemo(
    () => (devicesResource.data ?? []).map(Utils.buildDeviceInfo),
    [devicesResource.data],
  );

  const deviceOsById = useMemo(
    () => new Map(deviceInfos.map(d => [d.machine_id, d.device_os?.os_type ?? ''])),
    [deviceInfos],
  );

  const proxyExits = useMemo(
    () =>
      members
        .filter(m => m.role === 'proxy_exit')
        .sort(
          (left, right) =>
            Number(right.online) - Number(left.online) ||
            memberName(left).localeCompare(memberName(right)),
        ),
    [members],
  );

  const regularMembers = useMemo(
    () =>
      members
        .filter(m => m.role !== 'proxy_exit')
        .sort((left, right) => memberName(left).localeCompare(memberName(right))),
    [members],
  );

  const candidateDevices = useMemo(() => {
    const exitIds = new Set(proxyExits.map(m => m.device_id));
    const memberIds = new Set(members.map(m => m.device_id));
    const existing = regularMembers.map(m => ({
      deviceId: m.device_id,
      label: memberName(m),
      online: m.online,
      inNetwork: true,
      os: deviceOsById.get(m.device_id) ?? '',
    }));
    const external = deviceInfos
      .filter(d => d.machine_id && !memberIds.has(d.machine_id) && !exitIds.has(d.machine_id))
      .map(d => ({
        deviceId: d.machine_id,
        label: d.alias || d.hostname || d.machine_id,
        online: d.online,
        inNetwork: false,
        os: d.device_os?.os_type ?? '',
      }));
    return [...existing, ...external]
      .filter(item => isEligibleLinuxOs(item.os))
      .sort(
      (left, right) =>
        Number(right.inNetwork) - Number(left.inNetwork) ||
        Number(right.online) - Number(left.online) ||
        left.label.localeCompare(right.label),
    );
  }, [proxyExits, regularMembers, members, deviceInfos, deviceOsById]);

  useEffect(() => {
    setDialogMode(null);
    setEditingMember(null);
    setDemotingMember(null);
    setError(null);
  }, [network.network_id]);

  useEffect(() => {
    if (dialogMode === 'add' && !draft.deviceId && candidateDevices.length > 0) {
      const first = candidateDevices[0];
      setDraft(prev =>
        prev.deviceId
          ? prev
          : {
              ...prev,
              deviceId: first.deviceId,
              isNewMember: !first.inNetwork,
            },
      );
    }
  }, [dialogMode, draft.deviceId, candidateDevices]);

  const openAddDialog = () => {
    setError(null);
    setEditingMember(null);
    const first = candidateDevices[0];
    setDraft(defaultDraft(first?.deviceId ?? '', first ? !first.inNetwork : false));
    setDialogMode('add');
    devicesResource.refresh();
  };

  const openEditDialog = (member: CentralNetworkMember) => {
    setError(null);
    setEditingMember(member);
    setDraft(draftFromMember(member));
    setDialogMode('edit');
  };

  const toggleAllowedMember = (deviceId: string) => {
    setDraft(prev => {
      const exists = prev.allowedMemberDeviceIds.includes(deviceId);
      return {
        ...prev,
        allowedMemberDeviceIds: exists
          ? prev.allowedMemberDeviceIds.filter(id => id !== deviceId)
          : [...prev.allowedMemberDeviceIds, deviceId],
      };
    });
  };

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    if (!draft.deviceId || busy) return;
    setBusy(true);
    setError(null);
    let addedNewMember = false;
    try {
      const isAlreadyMember = members.some(m => m.device_id === draft.deviceId);
      if (!isAlreadyMember) {
        await api.add_network_members(network.network_id, [draft.deviceId], false);
        addedNewMember = true;
      }

      const proxyExitReq: ProxyExitUpdateReq = {
        region: draft.region.trim(),
        public_endpoints: splitList(draft.publicEndpointsText),
        isolation: draft.isolation,
        reality_sni: draft.realitySni.trim() || 'www.microsoft.com',
        reality_listen_port: Math.max(1, Math.min(65535, Number(draft.realityListenPort) || 443)),
        parallel_lanes: Math.max(1, Math.min(8, Number(draft.parallelLanes) || 2)),
        disable_inner_encryption_on_tls: draft.disableInnerEncryption,
        rotate_reality_keys: draft.rotateKeys,
        restrict_to_allowed_members: draft.restrictToAllowedMembers,
        allowed_member_device_ids: draft.allowedMemberDeviceIds.filter(id => id !== draft.deviceId),
      };

      await api.update_network_member(network.network_id, draft.deviceId, {
        hostname_override: draft.hostnameOverride.trim(),
        virtual_ipv4: draft.virtualIpv4.trim(),
        role: 'proxy_exit',
        proxy_exit: proxyExitReq,
      });

      setDialogMode(null);
      setEditingMember(null);
      notice({ key: 'proxyExits.saved', ns: 'networks' }, 'success');
      onChanged();
    } catch (failure) {
      if (addedNewMember) {
        await api.remove_network_member(network.network_id, draft.deviceId).catch(() => {});
      }
      setError(failure);
    } finally {
      setBusy(false);
    }
  };

  const handleDemote = async () => {
    if (!demotingMember || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.update_network_member(network.network_id, demotingMember.device_id, {
        role: 'mesh',
      });
      setDemotingMember(null);
      notice({ key: 'proxyExits.demoted', ns: 'networks' }, 'success');
      onChanged();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = (value: string) => {
    if (!value) return;
    void navigator.clipboard
      ?.writeText(value)
      .then(() => notice({ key: 'proxyExits.copied', ns: 'networks' }, 'success'))
      .catch(() => {});
  };

  const eligibleMembers = regularMembers.filter(m => m.device_id !== draft.deviceId);

  return (
    <>
      <Panel
        title={t('proxyExits.title')}
        action={
          <div className="actions">
            <Button tone="ghost" busy={loading} icon="refresh" onClick={onChanged}>
              {t('actions.refresh')}
            </Button>
            <Button icon="plus" onClick={openAddDialog}>
              {t('proxyExits.add')}
            </Button>
          </div>
        }
      >
        {proxyExits.length === 0 ? (
          <Empty
            title={t('proxyExits.emptyTitle')}
            action={
              <Button icon="plus" onClick={openAddDialog}>
                {t('proxyExits.add')}
              </Button>
            }
          />
        ) : (
          <div className="entity-list member-list">
            {proxyExits.map(member => {
              const exit = member.proxy_exit;
              const displayAddress =
                member.runtime_virtual_ipv4 ||
                member.virtual_ipv4 ||
                member.allocated_ipv4 ||
                t('members.addressPending');
              const connectionState = managementConnectionState(member.online, managementUnknown);
              const endpointsSummary = exit?.public_endpoints?.length
                ? exit.public_endpoints.join(', ')
                : `:${exit?.reality_listen_port ?? 443}`;
              const accessSummary = exit?.restrict_to_allowed_members
                ? t('proxyExits.authorizedCount', {
                    count: exit.allowed_member_device_ids?.length ?? 0,
                  })
                : t('proxyExits.allMembersAllowed');
              const revocationState = member.revocation_state ?? exit?.revocation_state ?? null;
              const revocationEpoch = member.revocation_epoch ?? exit?.revocation_epoch ?? null;
              const revocationError = member.revocation_error ?? exit?.revocation_error ?? null;
              const revocationLabel = revocationState
                ? t(`proxyExits.revocation.${revocationState}`, { defaultValue: revocationState })
                : '';
              const revocationTitle = [
                revocationEpoch != null && revocationEpoch > 0
                  ? t('proxyExits.revocationEpoch', { epoch: revocationEpoch })
                  : '',
                revocationError ?? '',
              ]
                .filter(Boolean)
                .join(' · ');

              return (
                <article className="entity-row member-row" key={member.member_id}>
                  <div className="entity-name">
                    <span
                      className={`connection-dot ${!managementUnknown && member.online ? 'online' : ''}`}
                      aria-hidden="true"
                    />
                    <span>
                      <strong>
                        {memberName(member)}
                        {exit?.region ? ` · ${exit.region}` : ''}
                      </strong>
                      <small className="mono">
                        {displayAddress} · {endpointsSummary} · REALITY ×{exit?.parallel_lanes ?? 2}
                      </small>
                      <small>
                        {t(`common:managementStatus.${connectionState}`)}
                        {' · '}
                        {exit?.isolation === 'mesh_and_proxy'
                          ? t('roles.isolationMeshAndProxy')
                          : t('roles.isolationProxyOnly')}
                        {' · '}
                        {accessSummary}
                      </small>
                    </span>
                  </div>

                  <div className="deployment-fact">
                    <div className="status-stack">
                      <Status
                        state={managementUnknown ? 'unknown' : (member.deployment?.state ?? 'unknown')}
                      />
                      {revocationState && (
                        <span title={revocationTitle || undefined}>
                          <Status state={revocationState} label={revocationLabel} />
                        </span>
                      )}
                    </div>
                    {member.deployment?.last_error && (
                      <small className="error-text">{member.deployment.last_error}</small>
                    )}
                    {revocationState === 'failed' && revocationError && (
                      <small className="error-text">{revocationError}</small>
                    )}
                  </div>

                  <div className="row-actions">
                    <Button tone="ghost" onClick={() => openEditDialog(member)}>
                      {t('members.configure')}
                    </Button>
                    <Button tone="ghost" onClick={onObserve} disabled={!member.online}>
                      {t('members.observe')}
                    </Button>
                    <Button
                      tone="danger"
                      onClick={() => {
                        setError(null);
                        setDemotingMember(member);
                      }}
                    >
                      {t('proxyExits.demote')}
                    </Button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </Panel>

      <Dialog
        open={dialogMode !== null}
        title={
          dialogMode === 'edit' && editingMember
            ? t('proxyExits.editTitle', { name: memberName(editingMember) })
            : t('proxyExits.addTitle')
        }
        onClose={() => {
          if (!busy) setDialogMode(null);
        }}
        wide
      >
        {error !== null && <Alert tone="error">{errorMessage(error)}</Alert>}
        <form className="form-stack" onSubmit={handleSave}>
          {dialogMode === 'add' && (
            <Field label={t('proxyExits.selectDevice')}>
              {candidateDevices.length === 0 ? (
                <p className="muted">{t('proxyExits.noCandidateDevices')}</p>
              ) : (
                <select
                  aria-label={t('proxyExits.selectDevice')}
                  value={draft.deviceId}
                  disabled={busy}
                  onChange={event => {
                    const nextId = event.target.value;
                    const chosen = candidateDevices.find(c => c.deviceId === nextId);
                    setDraft(prev => ({
                      ...prev,
                      deviceId: nextId,
                      isNewMember: chosen ? !chosen.inNetwork : false,
                      allowedMemberDeviceIds: prev.allowedMemberDeviceIds.filter(id => id !== nextId),
                    }));
                  }}
                >
                  {candidateDevices.map(item => (
                    <option key={item.deviceId} value={item.deviceId}>
                      {item.label} ({item.inNetwork ? t('proxyExits.memberBadge') : t('proxyExits.newMemberBadge')})
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}

          <div className="form-grid">
            <Field label={t('member.hostname')}>
              <input
                value={draft.hostnameOverride}
                disabled={busy}
                onChange={event => setDraft(prev => ({ ...prev, hostnameOverride: event.target.value }))}
              />
            </Field>
            <Field label={t('roles.region')}>
              <input
                value={draft.region}
                placeholder={t('roles.regionPlaceholder')}
                disabled={busy}
                onChange={event => setDraft(prev => ({ ...prev, region: event.target.value }))}
              />
            </Field>
          </div>

          <div className="form-grid">
            <Field label={t('member.address')}>
              <input
                className="mono"
                value={draft.virtualIpv4}
                disabled={busy}
                onChange={event => setDraft(prev => ({ ...prev, virtualIpv4: event.target.value }))}
              />
            </Field>
            <Field label={t('roles.isolation')}>
              <select
                value={draft.isolation}
                disabled={busy}
                onChange={event =>
                  setDraft(prev => ({ ...prev, isolation: event.target.value as ProxyIsolationMode }))
                }
              >
                <option value="proxy_only">{t('roles.isolationProxyOnly')}</option>
                <option value="mesh_and_proxy">{t('roles.isolationMeshAndProxy')}</option>
              </select>
            </Field>
          </div>

          <Field label={t('roles.publicEndpoints')}>
            <textarea
              className="mono"
              rows={3}
              placeholder={t('roles.publicEndpointsPlaceholder')}
              value={draft.publicEndpointsText}
              disabled={busy}
              onChange={event => setDraft(prev => ({ ...prev, publicEndpointsText: event.target.value }))}
            />
          </Field>

          <div className="form-grid">
            <Field label={t('roles.realitySni')}>
              <input
                className="mono"
                value={draft.realitySni}
                disabled={busy}
                onChange={event => setDraft(prev => ({ ...prev, realitySni: event.target.value }))}
              />
            </Field>
            <Field label={t('roles.realityPort')}>
              <input
                type="number"
                min={1}
                max={65535}
                value={draft.realityListenPort}
                disabled={busy}
                onChange={event =>
                  setDraft(prev => ({ ...prev, realityListenPort: Number(event.target.value) }))
                }
              />
            </Field>
            <Field label={t('roles.parallelLanes')}>
              <input
                type="number"
                min={1}
                max={8}
                value={draft.parallelLanes}
                disabled={busy}
                onChange={event =>
                  setDraft(prev => ({ ...prev, parallelLanes: Number(event.target.value) }))
                }
              />
            </Field>
          </div>

          <label className="check-row">
            <input
              type="checkbox"
              checked={draft.disableInnerEncryption}
              disabled={busy}
              onChange={event =>
                setDraft(prev => ({ ...prev, disableInnerEncryption: event.target.checked }))
              }
            />
            {t('proxyExits.disableInnerEncryption')}
          </label>

          {dialogMode === 'edit' && draft.realityPublicKey && (
            <div className="form-stack">
              <dl className="detail-list">
                <dt>{t('roles.realityPublicKey')}</dt>
                <dd className="mono">
                  {draft.realityPublicKey}{' '}
                  <Button
                    tone="ghost"
                    icon="copy"
                    aria-label={t('roles.realityPublicKey')}
                    onClick={() => handleCopy(draft.realityPublicKey)}
                  />
                </dd>
                <dt>{t('roles.realityShortId')}</dt>
                <dd className="mono">
                  {draft.realityShortId}{' '}
                  <Button
                    tone="ghost"
                    icon="copy"
                    aria-label={t('roles.realityShortId')}
                    onClick={() => handleCopy(draft.realityShortId)}
                  />
                </dd>
              </dl>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={draft.rotateKeys}
                  disabled={busy}
                  onChange={event => setDraft(prev => ({ ...prev, rotateKeys: event.target.checked }))}
                />
                {t('roles.rotateKeys')}
              </label>
            </div>
          )}

          <div className="form-stack">
            <strong>{t('proxyExits.accessControl')}</strong>
            <small className="muted">{t('proxyExits.accessControlHint')}</small>
            <label className="check-row">
              <input
                type="checkbox"
                checked={draft.restrictToAllowedMembers}
                disabled={busy}
                onChange={event =>
                  setDraft(prev => ({ ...prev, restrictToAllowedMembers: event.target.checked }))
                }
              />
              {t('proxyExits.restrictMembers')}
            </label>

            {draft.restrictToAllowedMembers && (
              eligibleMembers.length === 0 ? (
                <p className="muted">{t('proxyExits.noEligibleMembers')}</p>
              ) : (
                <div className="entity-list">
                  {eligibleMembers.map(member => {
                    const checked = draft.allowedMemberDeviceIds.includes(member.device_id);
                    const os = deviceOsById.get(member.device_id);
                    return (
                      <label className="check-row" key={member.device_id}>
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={busy}
                          onChange={() => toggleAllowedMember(member.device_id)}
                        />
                        <span>
                          {memberName(member)}
                          {member.role === 'gateway' ? ` · ${t('roles.gateway')}` : ''}
                          {os ? ` · ${os}` : ''}
                        </span>
                      </label>
                    );
                  })}
                </div>
              )
            )}
          </div>

          <div className="form-actions">
            <Button tone="ghost" type="button" onClick={() => setDialogMode(null)} disabled={busy}>
              {t('actions.cancel')}
            </Button>
            <Button type="submit" busy={busy} disabled={!draft.deviceId}>
              {t('member.save')}
            </Button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={demotingMember !== null}
        title={t('proxyExits.demote')}
        onClose={() => {
          if (!busy) setDemotingMember(null);
        }}
      >
        {error !== null && <Alert tone="error">{errorMessage(error)}</Alert>}
        <p>
          {demotingMember ? t('proxyExits.demoteConfirm', { name: memberName(demotingMember) }) : ''}
        </p>
        <div className="form-actions">
          <Button tone="ghost" onClick={() => setDemotingMember(null)} disabled={busy}>
            {t('actions.cancel')}
          </Button>
          <Button tone="danger" busy={busy} onClick={() => void handleDemote()}>
            {t('proxyExits.demote')}
          </Button>
        </div>
      </Dialog>
    </>
  );
}
