import { listen } from '@tauri-apps/api/event';
import { lazy, Suspense, useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import {
  getDeviceProxySyncState,
  listNetworkInstanceIds,
  purgeMeshNetworkProxyCache,
  queryProxyRuntime,
  saveLocalProxyBaseline,
  setManagedMeshPaused,
  stopLocalMeshInstances,
  type GuiProxyRuntimeSnapshot,
} from '../native/backend';
import {
  Api,
  copyText,
  initializeDesktopTray,
  loadLastNetworkInstanceId,
  NativeSession,
  NetworkTypes,
  saveLastNetworkInstanceId,
  syncMobileVpnService,
  updateDesktopTray,
  Utils,
} from '../native/bridge';
import {
  buildLocalProxyBaseline,
  CURRENT_LOCAL_PROXY_SCHEMA_VERSION,
  hasStoredLocalProxyConfig,
  loadLocalProxyConfig,
  LOCAL_PROXY_INSTANCE_ID,
  LOCAL_PROXY_NETWORK_NAME,
  readStoredLocalProxySchemaVersion,
  saveLocalProxyConfig,
  setLatestHostProxySnapshot,
  type DeviceProxyHostSnapshot,
  type LocalProxyConfig,
} from '../native/local_proxy';
import { loadEnabledNetworks, saveEnabledNetworks } from '../native/storage';
import { normalizeVpnFailureCode } from '../native/types';
import { ProxyWorkspace } from './components/ProxyWorkspace';
import { RuntimePanel } from './components/RuntimePanel';
import {
  Alert,
  BrandMark,
  Button,
  Dialog,
  Empty,
  Field,
  Icon,
  LanguageSwitch,
  Panel,
  Status,
  ThemeSwitch,
  useNotice,
} from './components/ui';
import {
  aggregateNetworkState,
  clientConnectionStatus,
  networkConnectionState,
  networkConnectionStatus,
} from './lib/management-status';
import { initTheme } from './lib/theme';
import { supportsUplinkSelectionForTarget } from './lib/uplink-capabilities';

const NetworkEditor = lazy(() =>
  import('./components/NetworkEditor').then(module => ({ default: module.NetworkEditor })),
);
const SettingsPanel = lazy(() =>
  import('./components/SettingsPanel').then(module => ({ default: module.SettingsPanel })),
);

interface NetworkRow {
  id: string;
  running: boolean;
  meta: Api.NetworkMeta;
}

function isProxyPlaneRow(row: NetworkRow): boolean {
  const name = row.meta.network_name.toLowerCase();
  return row.id === LOCAL_PROXY_INSTANCE_ID || name === LOCAL_PROXY_NETWORK_NAME || name.startsWith('vela-proxy');
}

export function App() {
  const { t, i18n } = useTranslation('client');
  const notice = useNotice();
  const [session] = useState(() => new NativeSession());
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const client = session.remoteClient;

  const localAndroid = snapshot.platform === 'android' && snapshot.mode.mode === 'normal';
  const vpnFailureCode = localAndroid ? normalizeVpnFailureCode(snapshot.vpnFailureCode) : undefined;
  const retryDisconnect = snapshot.vpnStopIncomplete || snapshot.errorCode === 'client_stop_failed';
  const canManageConfigs = snapshot.connected || snapshot.mode.mode === 'normal';
  const configurationScope = JSON.stringify(snapshot.mode);

  const [page, setPage] = useState<'networks' | 'proxy' | 'settings'>('networks');
  const [settingsSection, setSettingsSection] = useState<'general' | 'proxy'>('general');
  const [networks, setNetworks] = useState<NetworkRow[]>([]);
  const [selected, setSelected] = useState<string>(() => loadLastNetworkInstanceId() ?? '');
  const [info, setInfo] = useState<NetworkTypes.NetworkInstanceRunningInfo>();
  const [runtimes, setRuntimes] = useState<Record<string, NetworkTypes.NetworkInstanceRunningInfo>>({});
  const [localProxyConfig, setLocalProxyConfig] = useState<LocalProxyConfig>(() => loadLocalProxyConfig());
  const [hostProxySnapshot, setHostProxySnapshot] = useState<DeviceProxyHostSnapshot>();
  const [proxyRuntime, setProxyRuntime] = useState<GuiProxyRuntimeSnapshot>();
  const [loadingError, setLoadingError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [editor, setEditor] = useState<NetworkTypes.NetworkConfig>();
  const [removing, setRemoving] = useState<string>();
  const [exported, setExported] = useState<{ name: string; text: string }>();
  const [importing, setImporting] = useState(false);
  const [importText, setImportText] = useState('');
  const [importError, setImportError] = useState(false);
  const [meshRequested, setMeshRequested] = useState(false);

  const selectedRef = useRef(selected);
  const busyRef = useRef(false);
  const rpcContextRef = useRef<string | undefined>(undefined);
  const hostProxyGenerationRef = useRef(0);
  const baselineMigratedRef = useRef(false);
  const prevMeshRunningCountRef = useRef(0);
  selectedRef.current = selected;
  busyRef.current = busy || snapshot.busy;

  const meshNetworks = networks.filter(item => !isProxyPlaneRow(item));
  const proxyPlaneRow = networks.find(item => isProxyPlaneRow(item));
  const activeProxyInstanceId = proxyPlaneRow?.id ?? LOCAL_PROXY_INSTANCE_ID;
  const meshRunningCount = meshNetworks.filter(item => item.running).length;
  const controllableMesh = meshNetworks.filter(item => !Api.isManagedNetwork(item.meta));
  const remoteProxyManaged = hostProxySnapshot?.remote_override_enabled === true;
  const effectiveProxyPolicyEnabled = hostProxySnapshot
    ? hostProxySnapshot.effective_policy.enabled
    : localProxyConfig.enabled;
  const proxyEnabled = effectiveProxyPolicyEnabled && !(localAndroid && snapshot.clientPaused);
  const meshEnabled =
    (meshRunningCount > 0 && !(localAndroid && snapshot.clientPaused)) ||
    (meshRequested && !(localAndroid && snapshot.clientPaused)) ||
    (localAndroid &&
      !snapshot.clientPaused &&
      !proxyEnabled &&
      (snapshot.vpnTransition === 'connecting' || snapshot.vpnConnected || !!snapshot.mode.config_server_url));

  const connectionStatus = clientConnectionStatus(
    snapshot,
    loadingError
      ? 'unknown'
      : aggregateNetworkState(
          networks.filter(network => network.running).map(network => network.id),
          runtimes,
        ),
  );

  useEffect(() => {
    void session.initialize();
    return () => session.dispose();
  }, [session]);

  useEffect(() => {
    initTheme();
  }, []);

  useEffect(() => {
    if (snapshot.version) {
      void initializeDesktopTray(snapshot.version, {
        show: i18n.t('tray.show', { ns: 'devices', defaultValue: 'Vela' }),
        exit: t('exit'),
      }).catch(() => {});
    }
  }, [snapshot.version, i18n, t]);

  useEffect(() => {
    if (snapshot.platform !== 'android') {
      void updateDesktopTray(
        { show: 'Vela', exit: t('exit') },
        meshNetworks
          .filter(item => item.running)
          .map(item => item.meta.network_name)
          .join(', '),
      ).catch(() => {});
    }
  }, [networks, snapshot.platform, t]);

  useEffect(() => {
    if (localAndroid && snapshot.clientPaused && meshRequested) {
      setMeshRequested(false);
    }
  }, [localAndroid, snapshot.clientPaused, meshRequested]);

  useEffect(() => {
    const prevCount = prevMeshRunningCountRef.current;
    prevMeshRunningCountRef.current = meshRunningCount;
    if (!busy && !snapshot.busy && prevCount > 0 && meshRunningCount === 0 && meshRequested) {
      setMeshRequested(false);
    }
  }, [busy, snapshot.busy, meshRunningCount, meshRequested]);

  useEffect(() => {
    if (selected) saveLastNetworkInstanceId(selected);
  }, [selected]);

  const refreshHostProxySyncState = useCallback(
    async (allowMigrate = false) => {
      try {
        const res = await getDeviceProxySyncState();
        if (!res?.snapshot) return undefined;
        if (res.state_generation >= hostProxyGenerationRef.current) {
          hostProxyGenerationRef.current = res.state_generation;
          setHostProxySnapshot(res.snapshot);
          setLatestHostProxySnapshot(res.snapshot);
        }
        const storedSchemaVersion = readStoredLocalProxySchemaVersion();
        const needsInitialBaselineMigration =
          !res.snapshot.has_local_baseline && hasStoredLocalProxyConfig();
        const needsGuiSchemaBaselineUpgrade =
          res.snapshot.has_local_baseline &&
          res.snapshot.local_baseline?.source === 'gui' &&
          hasStoredLocalProxyConfig() &&
          storedSchemaVersion < CURRENT_LOCAL_PROXY_SCHEMA_VERSION;
        if (
          allowMigrate &&
          !baselineMigratedRef.current &&
          (needsInitialBaselineMigration || needsGuiSchemaBaselineUpgrade)
        ) {
          baselineMigratedRef.current = true;
          const legacyCfg = loadLocalProxyConfig();
          const prevBaseline = res.snapshot.local_baseline;
          const mergedCfg: LocalProxyConfig = prevBaseline
            ? {
                ...legacyCfg,
                enabled: prevBaseline.policy.enabled,
                mode: prevBaseline.mode_override ?? prevBaseline.policy.mode ?? legacyCfg.mode,
                selectedTargets: {
                  ...legacyCfg.selectedTargets,
                  ...(prevBaseline.selected_group_targets ?? {}),
                },
              }
            : legacyCfg;
          const saved = await saveLocalProxyBaseline(
            buildLocalProxyBaseline(mergedCfg, {
              enableAndroidSystemHttpProxy: localAndroid,
            }),
          ).then(
            () => true,
            () => false,
          );
          if (saved) {
            saveLocalProxyConfig(mergedCfg);
            setLocalProxyConfig(mergedCfg);
          }
          const updated = await getDeviceProxySyncState().catch(() => undefined);
          if (updated?.snapshot && updated.state_generation >= hostProxyGenerationRef.current) {
            hostProxyGenerationRef.current = updated.state_generation;
            setHostProxySnapshot(updated.snapshot);
            setLatestHostProxySnapshot(updated.snapshot);
            return updated.snapshot;
          }
        }
        return res.snapshot;
      } catch {
        return undefined;
      }
    },
    [localAndroid],
  );

  useEffect(() => {
    if (!canManageConfigs) {
      hostProxyGenerationRef.current = 0;
      setHostProxySnapshot(undefined);
      setLatestHostProxySnapshot(null);
      return;
    }
    let alive = true;
    let unlisten: (() => void) | undefined;
    let pollTimer: ReturnType<typeof setTimeout> | undefined;

    const syncOnce = async (allowMigrate = false) => {
      if (!alive) return;
      const nextSnap = await refreshHostProxySyncState(allowMigrate);
      if (!alive || !nextSnap) return;
      if (localAndroid && !snapshot.clientPaused && nextSnap.apply_state === 'pending') {
        if (nextSnap.mobile_hints?.enabled || nextSnap.effective_policy?.enabled) {
          await syncMobileVpnService({ preferredInstanceId: LOCAL_PROXY_INSTANCE_ID }).catch(() => {});
        } else {
          await syncMobileVpnService().catch(() => {});
        }
        await session.refreshVpnState();
      }
    };

    void syncOnce(true);

    void listen('managed_proxy_state_changed', () => {
      void syncOnce(false);
    })
      .then(fn => {
        if (!alive) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    const scheduleFallbackPoll = () => {
      if (!alive) return;
      pollTimer = setTimeout(() => {
        if (!alive) return;
        if (!document.hidden && !busyRef.current) {
          void syncOnce(false).finally(scheduleFallbackPoll);
        } else {
          scheduleFallbackPoll();
        }
      }, 5000);
    };
    scheduleFallbackPoll();

    return () => {
      alive = false;
      unlisten?.();
      if (pollTimer) clearTimeout(pollTimer);
    };
  }, [
    canManageConfigs,
    configurationScope,
    localAndroid,
    snapshot.connected,
    snapshot.clientPaused,
    session,
    refreshHostProxySyncState,
  ]);

  const refreshProxyState = useCallback(async (rows: NetworkRow[], includeConnections = false) => {
    const target = rows.find(item => isProxyPlaneRow(item) && item.running);
    const targetId = target?.id ?? (effectiveProxyPolicyEnabled ? LOCAL_PROXY_INSTANCE_ID : undefined);
    if (!targetId) {
      setProxyRuntime(undefined);
      return;
    }
    const snap = await queryProxyRuntime(targetId, includeConnections);
    setProxyRuntime(snap);
  }, [effectiveProxyPolicyEnabled]);

  const queryLiveRunningIds = useCallback(async (): Promise<string[] | null> => {
    try {
      const res = await listNetworkInstanceIds();
      return (res.running_inst_ids ?? []).map(Utils.UuidToStr);
    } catch {
      return null;
    }
  }, []);

  const applyLocalProxyToCore = useCallback(
    async (
      nextConfig: LocalProxyConfig,
      currentRows: NetworkRow[],
      options?: { resumeIfPaused?: boolean },
    ) => {
      const baseline = buildLocalProxyBaseline(nextConfig, {
        enableAndroidSystemHttpProxy: localAndroid,
      });

      if (localAndroid && options?.resumeIfPaused && nextConfig.enabled && snapshot.clientPaused) {
        await session.ensureLocalClientResumed();
      }

      // Host/Core (DeviceProxyManager) owns LOCAL_PROXY_INSTANCE_ID lifecycle on Desktop & Android;
      // GUI submits LocalProxyBaseline without duplicating run_network_instance + sync_proxy_policy.
      await saveLocalProxyBaseline(baseline);
      saveLocalProxyConfig(nextConfig);
      setLocalProxyConfig(nextConfig);
      const updatedSnap = await refreshHostProxySyncState(false);

      if (!nextConfig.enabled) {
        saveEnabledNetworks(loadEnabledNetworks().filter(id => id !== LOCAL_PROXY_INSTANCE_ID));
      }

      if (localAndroid && !session.getSnapshot().clientPaused) {
        const liveRunningIds = await queryLiveRunningIds();
        const hasRunningMesh = liveRunningIds
          ? liveRunningIds.some(id => id !== LOCAL_PROXY_INSTANCE_ID && id !== activeProxyInstanceId)
          : currentRows.some(item => !isProxyPlaneRow(item) && item.running);
        const effectiveEnabled = updatedSnap ? updatedSnap.effective_policy.enabled : nextConfig.enabled;
        if (effectiveEnabled) {
          await syncMobileVpnService({ preferredInstanceId: LOCAL_PROXY_INSTANCE_ID }).catch(() => {});
          await session.refreshVpnState();
        } else if (!hasRunningMesh && !meshRequested) {
          await session.stopLocalClient();
        } else {
          await syncMobileVpnService().catch(() => {});
          await session.refreshVpnState();
        }
      }

      const snap = await queryProxyRuntime(LOCAL_PROXY_INSTANCE_ID, false);
      if (snap) setProxyRuntime(snap);
    },
    [
      activeProxyInstanceId,
      localAndroid,
      meshRequested,
      queryLiveRunningIds,
      refreshHostProxySyncState,
      session,
      snapshot.clientPaused,
    ],
  );

  useEffect(() => {
    if (rpcContextRef.current !== configurationScope) {
      setNetworks([]);
      setRuntimes({});
      setInfo(undefined);
      setProxyRuntime(undefined);
      setHostProxySnapshot(undefined);
      setLatestHostProxySnapshot(null);
      hostProxyGenerationRef.current = 0;
      baselineMigratedRef.current = false;
      setEditor(undefined);
      setRemoving(undefined);
      setExported(undefined);
      setImporting(false);
      setImportText('');
      setImportError(false);
      setMeshRequested(false);
      prevMeshRunningCountRef.current = 0;
      rpcContextRef.current = configurationScope;
    }
    if (!canManageConfigs) {
      setNetworks([]);
      setRuntimes({});
      setInfo(undefined);
      setProxyRuntime(undefined);
      setMeshRequested(false);
      prevMeshRunningCountRef.current = 0;
      return;
    }
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const refreshList = async () => {
      if (!busyRef.current && !document.hidden) {
        try {
          const ids = await client.list_network_instance_ids();
          const running = new Set((ids.running_inst_ids ?? []).map(Utils.UuidToStr));
          const all = [...new Set([...running, ...(ids.disabled_inst_ids ?? []).map(Utils.UuidToStr)])];
          const metas = await client.get_network_metas(all);
          const currentRuntimes = running.size ? await client.get_network_infos() : {};
          if (!alive) return;
          const rows = all.map(id => ({
            id,
            running: running.has(id),
            meta: metas.metas[id] ?? {
              network_name: id,
              config_permission: Api.ConfigFilePermission.READ_ONLY | Api.ConfigFilePermission.NO_DELETE,
            },
          }));
          setNetworks(rows);
          setRuntimes(currentRuntimes);
          setLoadingError(false);
          const meshIds = rows.filter(item => !isProxyPlaneRow(item)).map(item => item.id);
          const nextId = meshIds.includes(selectedRef.current) ? selectedRef.current : (meshIds[0] ?? '');
          if (nextId !== selectedRef.current) {
            selectedRef.current = nextId;
            setSelected(nextId);
          }
          if (nextId && running.has(nextId)) {
            const runtime = currentRuntimes[nextId];
            if (alive && selectedRef.current === nextId) setInfo(runtime);
          } else if (alive) {
            setInfo(undefined);
          }
          void refreshProxyState(rows);
        } catch {
          if (alive) {
            setLoadingError(true);
            setRuntimes({});
            setInfo(undefined);
          }
        }
      }
      if (alive) timer = setTimeout(refreshList, 3000);
    };
    void refreshList();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [canManageConfigs, configurationScope, snapshot.connected, snapshot.revision, refreshKey, client, refreshProxyState]);

  const refresh = () => setRefreshKey(key => key + 1);

  const runMutation = async (operation: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    try {
      await operation();
      refresh();
      return true;
    } catch {
      notice(t('nativeError'), 'error');
      return false;
    } finally {
      setBusy(false);
    }
  };

  const handleToggleMeshPlane = async () => {
    const nextRunning = !meshEnabled;
    if (nextRunning && controllableMesh.length === 0 && !snapshot.mode.config_server_url) {
      setPage('networks');
      notice(t('vpnNoNetwork'), 'info');
      return;
    }
    await runMutation(async () => {
      if (nextRunning) {
        const keepProxyDisabled =
          !effectiveProxyPolicyEnabled || (localAndroid && snapshot.clientPaused && !proxyPlaneRow?.running);
        if (keepProxyDisabled && (localProxyConfig.enabled || effectiveProxyPolicyEnabled) && !remoteProxyManaged) {
          const disabledProxy = { ...localProxyConfig, enabled: false };
          const baselineSaved = await saveLocalProxyBaseline(
            buildLocalProxyBaseline(disabledProxy, {
              enableAndroidSystemHttpProxy: localAndroid,
            }),
          ).then(
            () => true,
            () => false,
          );
          if (baselineSaved) {
            saveLocalProxyConfig(disabledProxy);
            setLocalProxyConfig(disabledProxy);
          }
        }
        if (keepProxyDisabled) {
          saveEnabledNetworks(loadEnabledNetworks().filter(id => id !== activeProxyInstanceId));
        }
        await setManagedMeshPaused(false);
        if (localAndroid && snapshot.clientPaused) {
          await session.startLocalClient({
            excludeInstanceIds: keepProxyDisabled ? [activeProxyInstanceId] : undefined,
          });
          setMeshRequested(true);
          return;
        }
        for (const item of controllableMesh) {
          if (!item.running) {
            await client.update_network_instance_state(item.id, false);
          }
        }
        setMeshRequested(true);
        if (localAndroid) {
          await syncMobileVpnService().catch(() => {});
          await session.refreshVpnState();
        }
      } else {
        setMeshRequested(false);
        await setManagedMeshPaused(true);
        const [liveRunningIds, freshProxySnap] = await Promise.all([
          queryLiveRunningIds(),
          refreshHostProxySyncState(false),
        ]);
        const liveProxyPolicyEnabled = freshProxySnap
          ? freshProxySnap.effective_policy.enabled
          : effectiveProxyPolicyEnabled;
        const liveProxyRunning = liveRunningIds
          ? liveRunningIds.includes(LOCAL_PROXY_INSTANCE_ID) || liveRunningIds.includes(activeProxyInstanceId)
          : Boolean(proxyPlaneRow?.running);
        const keepProxyId =
          liveProxyPolicyEnabled && liveProxyRunning
            ? liveRunningIds?.includes(LOCAL_PROXY_INSTANCE_ID)
              ? LOCAL_PROXY_INSTANCE_ID
              : activeProxyInstanceId
            : undefined;
        if (localAndroid && !keepProxyId) {
          await session.stopLocalClient();
          return;
        }
        for (const item of controllableMesh) {
          const isRunning = liveRunningIds ? liveRunningIds.includes(item.id) : item.running;
          if (isRunning) {
            await client.update_network_instance_state(item.id, true);
          }
        }
        const hasManagedRunning = meshNetworks.some(
          item => (liveRunningIds ? liveRunningIds.includes(item.id) : item.running) && Api.isManagedNetwork(item.meta),
        );
        if (hasManagedRunning || snapshot.mode.config_server_url) {
          await stopLocalMeshInstances(keepProxyId).catch(() => {});
        }
        if (localAndroid) {
          await syncMobileVpnService(keepProxyId ? { preferredInstanceId: keepProxyId } : {}).catch(() => {});
          await session.refreshVpnState();
        }
      }
    });
  };

  const handleLocalProxyConfigChange = async (nextConfig: LocalProxyConfig): Promise<boolean> =>
    runMutation(async () => {
      await applyLocalProxyToCore(nextConfig, networks, { resumeIfPaused: false });
    });

  const handleToggleProxyPlane = async (forcedNext?: boolean) => {
    const nextEnabled = forcedNext ?? !proxyEnabled;
    await runMutation(async () => {
      await applyLocalProxyToCore(
        { ...localProxyConfig, enabled: nextEnabled },
        networks,
        { resumeIfPaused: nextEnabled },
      );
    });
  };

  const row = meshNetworks.find(item => item.id === selected);
  const permission = row?.meta.config_permission ?? 3;
  const canEdit =
    !!row && !loadingError && !Api.isManagedNetwork(row.meta) && Api.ConfigFilePermission.isEditable(permission);
  const canDelete =
    !!row && !loadingError && !Api.isManagedNetwork(row.meta) && Api.ConfigFilePermission.isDeletable(permission);
  const canControl = !!row && !Api.isManagedNetwork(row.meta);

  const renderNetworkStatus = (item: NetworkRow) => {
    const status = networkConnectionStatus(
      loadingError ? 'unknown' : networkConnectionState(item.running, runtimes[item.id]),
    );
    return <Status state={status.state} label={t(status.label)} />;
  };

  const openEditor = async (id?: string) => {
    if (!id) {
      setEditor(NetworkTypes.DEFAULT_NETWORK_CONFIG());
      return;
    }
    await runMutation(async () => {
      const config = await client.get_network_config(id);
      setEditor(config);
    });
  };

  const handleExport = async () =>
    runMutation(async () => {
      if (!selected) return;
      const config = await client.get_network_config(selected);
      const result = await client.generate_config(config);
      if (result.error || !result.toml_config) throw new Error('config_generation_failed');
      setExported({ name: config.network_name ?? 'network', text: result.toml_config });
    });

  const handleParseImport = async () => {
    setBusy(true);
    setImportError(false);
    try {
      const parsed = await client.parse_config(importText);
      if (!parsed.config || parsed.error) throw new Error('config_parse_failed');
      const config = { ...parsed.config, instance_id: crypto.randomUUID() };
      setImporting(false);
      setImportText('');
      setEditor(config);
    } catch {
      setImportError(true);
    } finally {
      setBusy(false);
    }
  };

  const errorBannerKey =
    snapshot.errorCode === 'config_server_credentials_required'
      ? 'legacyCredentials'
      : snapshot.errorCode === 'client_stop_failed'
        ? 'clientStopFailed'
        : snapshot.errorCode === 'client_start_failed' || !snapshot.errorCode
          ? 'clientStartFailed'
          : snapshot.errorCode === 'vpn_no_network'
            ? 'vpnNoNetwork'
            : snapshot.errorCode === 'vpn_permission_revoked'
              ? 'vpnPermissionRevoked'
              : snapshot.errorCode === 'vpn_connection_timeout'
                ? 'vpnConnectionTimeout'
                : 'nativeError';

  return (
    <div className="client-shell">
      <header className="client-topbar">
        <a
          className="client-brand"
          href="#"
          onClick={event => {
            event.preventDefault();
            setPage('networks');
          }}
        >
          <span className="brand-mark">
            <BrandMark size={24} />
          </span>
          Vela
        </a>
        <span className="desktop-version">{snapshot.version}</span>
        <div className="client-topbar-actions">
          <Status state={connectionStatus.state} label={t(connectionStatus.label)} />
          <ThemeSwitch />
          <LanguageSwitch />
        </div>
      </header>

      <nav className="client-navigation" aria-label="Vela">
        <div className="client-nav-tabs">
          <Button icon="network" tone={page === 'networks' ? 'primary' : 'ghost'} onClick={() => setPage('networks')}>
            {t('networks')}
          </Button>
          <Button icon="globe" tone={page === 'proxy' ? 'primary' : 'ghost'} onClick={() => setPage('proxy')}>
            {t('proxy')}
          </Button>
          <Button icon="settings" tone={page === 'settings' ? 'primary' : 'ghost'} onClick={() => setPage('settings')}>
            {t('settings')}
          </Button>
        </div>
      </nav>

      <main className="client-workspace">
        {(snapshot.errorCode || vpnFailureCode) && (
          <Alert tone="error">
            <span>{t(errorBannerKey)}</span>
            {vpnFailureCode && (
              <div className="entity-secondary" data-testid="vpn-failure-detail">
                {t('vpnFailureStage')}: {t(`vpnFailureStages.${vpnFailureCode}`)} · <code>{vpnFailureCode}</code> ·
                Core <code>{snapshot.version || t('resourceUnavailable')}</code>
              </div>
            )}
          </Alert>
        )}

        {page === 'settings' ? (
          <Suspense fallback={<div className="loading">{t('common:busy')}</div>}>
            <SettingsPanel
              session={session}
              snapshot={snapshot}
              localProxyConfig={localProxyConfig}
              proxyBusy={busy || snapshot.busy}
              remoteManaged={remoteProxyManaged}
              onProxyConfigChange={handleLocalProxyConfigChange}
              initialSection={settingsSection}
            />
          </Suspense>
        ) : page === 'proxy' ? (
          <>
            <div className="page-heading page-heading-inline">
              <h1>{t('proxy')}</h1>
            </div>
            <ProxyWorkspace
              instanceId={activeProxyInstanceId}
              config={localProxyConfig}
              enabled={proxyEnabled}
              runtime={proxyRuntime}
              hostSnapshot={hostProxySnapshot}
              busy={busy || snapshot.busy}
              onConfigChange={handleLocalProxyConfigChange}
              onRefreshRuntime={includeConnections => refreshProxyState(networks, includeConnections)}
            />
          </>
        ) : (
          <>
            <div className="page-heading page-heading-networks">
              <h1>{t('networks')}</h1>
              <div className="actions">
                <Button
                  icon="download"
                  tone="ghost"
                  disabled={!canManageConfigs || busy || snapshot.busy}
                  onClick={() => {
                    setImporting(true);
                    setImportError(false);
                  }}
                >
                  {t('import')}
                </Button>
                <Button
                  icon="plus"
                  tone="primary"
                  disabled={!canManageConfigs || busy || snapshot.busy}
                  onClick={() => void openEditor()}
                >
                  {t('newNetwork')}
                </Button>
              </div>
            </div>

            {!canManageConfigs ? (
              <Panel>
                <Empty
                  title={t(snapshot.clientPaused ? 'clientPaused' : 'disconnected')}
                  action={
                    snapshot.clientPaused ? (
                      snapshot.errorCode === 'client_stop_failed' ? (
                        <Button
                          busy={snapshot.busy}
                          onClick={() => void session.stopLocalClient().catch(() => {})}
                        >
                          {t('retryStopClient')}
                        </Button>
                      ) : undefined
                    ) : (
                      <Button
                        busy={snapshot.busy}
                        onClick={() => void session.reconnect().catch(() => notice(t('nativeError'), 'error'))}
                      >
                        {t('retry')}
                      </Button>
                    )
                  }
                />
              </Panel>
            ) : (
              <div className={`client-network-layout ${meshNetworks.length === 0 ? 'empty-only' : ''}`}>
                <Panel className="network-list-panel">
                  {loadingError && <Alert tone="error">{t('refreshError')}</Alert>}
                  {meshNetworks.length ? (
                    <div className="client-network-list">
                      {meshNetworks.map(item => (
                        <button
                          type="button"
                          className={`client-network-item ${selected === item.id ? 'selected' : ''}`}
                          key={item.id}
                          onClick={() => {
                            setInfo(undefined);
                            setSelected(item.id);
                            selectedRef.current = item.id;
                            refresh();
                          }}
                        >
                          <Icon name="network" />
                          <span>
                            <strong>{item.meta.network_name}</strong>
                            {!Api.ConfigFilePermission.isEditable(item.meta.config_permission) && (
                              <small>{t('readOnly')}</small>
                            )}
                          </span>
                          {renderNetworkStatus(item)}
                        </button>
                      ))}
                    </div>
                  ) : (
                    <Empty title={t('noNetworks')} />
                  )}
                </Panel>
                {meshNetworks.length > 0 && (
                <Panel
                  title={row?.meta.network_name ?? t('noSelection')}
                  action={
                    row && (
                      <>
                        {canControl && (
                          <Button
                            icon={row.running ? 'pause' : 'play'}
                            tone={row.running ? 'ghost' : 'primary'}
                            disabled={!snapshot.connected || loadingError || busy || snapshot.busy || (localAndroid && snapshot.clientPaused)}
                            onClick={() =>
                              void runMutation(async () => {
                                if (!row.running) {
                                  if (localAndroid && snapshot.clientPaused) {
                                    if ((localProxyConfig.enabled || effectiveProxyPolicyEnabled) && !remoteProxyManaged && !proxyPlaneRow?.running) {
                                      const disabledProxy = { ...localProxyConfig, enabled: false };
                                      const baselineSaved = await saveLocalProxyBaseline(
                                        buildLocalProxyBaseline(disabledProxy, {
                                          enableAndroidSystemHttpProxy: localAndroid,
                                        }),
                                      ).then(
                                        () => true,
                                        () => false,
                                      );
                                      if (baselineSaved) {
                                        saveLocalProxyConfig(disabledProxy);
                                        setLocalProxyConfig(disabledProxy);
                                      }
                                    }
                                    await session.ensureLocalClientResumed();
                                  }
                                  await client.update_network_instance_state(row.id, false);
                                  if (localAndroid) {
                                    await syncMobileVpnService().catch(() => {});
                                    await session.refreshVpnState();
                                  }
                                } else {
                                  await client.update_network_instance_state(row.id, true);
                                  if (localAndroid) {
                                    const [liveRunningIds, freshProxySnap] = await Promise.all([
                                      queryLiveRunningIds(),
                                      refreshHostProxySyncState(false),
                                    ]);
                                    const otherRunningIds = liveRunningIds
                                      ? liveRunningIds.filter(id => id !== row.id)
                                      : networks.filter(item => item.id !== row.id && item.running).map(item => item.id);
                                    const hasOtherRunningMesh = otherRunningIds.some(
                                      id => id !== LOCAL_PROXY_INSTANCE_ID && id !== activeProxyInstanceId,
                                    );
                                    if (!hasOtherRunningMesh) {
                                      setMeshRequested(false);
                                    }
                                    const liveProxyPolicyEnabled = freshProxySnap
                                      ? freshProxySnap.effective_policy.enabled
                                      : effectiveProxyPolicyEnabled;
                                    const keepProxyId =
                                      liveProxyPolicyEnabled &&
                                      (otherRunningIds.includes(LOCAL_PROXY_INSTANCE_ID) ||
                                        otherRunningIds.includes(activeProxyInstanceId))
                                        ? otherRunningIds.includes(LOCAL_PROXY_INSTANCE_ID)
                                          ? LOCAL_PROXY_INSTANCE_ID
                                          : activeProxyInstanceId
                                        : undefined;
                                    if (otherRunningIds.length === 0 && !keepProxyId) {
                                      await session.stopLocalClient();
                                    } else {
                                      await syncMobileVpnService(
                                        keepProxyId ? { preferredInstanceId: keepProxyId } : {},
                                      ).catch(() => {});
                                      await session.refreshVpnState();
                                    }
                                  } else if (!meshNetworks.some(item => item.id !== row.id && item.running)) {
                                    setMeshRequested(false);
                                  }
                                }
                              })
                            }
                          >
                            {t(row.running ? 'stop' : 'start')}
                          </Button>
                        )}
                        <Button icon="edit" tone="ghost" disabled={!canEdit || busy} onClick={() => void openEditor(row.id)}>
                          {t('editNetwork')}
                        </Button>
                        <Button icon="download" tone="ghost" disabled={busy || loadingError} onClick={() => void handleExport()}>
                          {t('export')}
                        </Button>
                        <Button
                          icon="trash"
                          tone="danger"
                          disabled={!canDelete || busy}
                          aria-label={t('delete')}
                          onClick={() => setRemoving(row.id)}
                        />
                      </>
                    )
                  }
                >
                  {row ? (
                    <RuntimePanel
                      key={row.id}
                      id={row.id}
                      info={info}
                      running={row.running}
                    />
                  ) : (
                    <Empty title={t('noSelection')} />
                  )}
                </Panel>
                )}
              </div>
            )}
          </>
        )}
      </main>

      {editor && (
        <Suspense fallback={<div className="loading">{t('common:busy')}</div>}>
          <NetworkEditor
            initial={editor}
            client={client}
            platform={snapshot.platform}
            canStart={
              snapshot.connected &&
              !(localAndroid && snapshot.clientPaused) &&
              !Api.isManagedNetwork(networks.find(item => item.id === editor.instance_id)?.meta)
            }
            supportsUplinkSelection={supportsUplinkSelectionForTarget(snapshot.platform, snapshot.mode)}
            allowRemoteSave={Api.ConfigFilePermission.isRemoveSaveable(
              networks.find(item => item.id === editor.instance_id)?.meta.config_permission ?? 0,
            )}
            onClose={() => setEditor(undefined)}
            onSaved={() => {
              setSelected(editor.instance_id);
              setEditor(undefined);
              refresh();
              notice(t('saved'));
            }}
          />
        </Suspense>
      )}

      <Dialog
        open={!!exported}
        title={t('export')}
        onClose={() => setExported(undefined)}
        wide
        footer={
          <>
            <Button
              icon="copy"
              onClick={() => {
                if (exported) {
                  void copyText(exported.text)
                    .then(() => notice(t('copied')))
                    .catch(() => notice(t('nativeError'), 'error'));
                }
              }}
            >
              {t('copy')}
            </Button>
            {snapshot.platform !== 'android' && (
              <Button
                icon="download"
                onClick={() => {
                  if (!exported) return;
                  const url = URL.createObjectURL(new Blob([exported.text], { type: 'application/toml' }));
                  const anchor = document.createElement('a');
                  anchor.href = url;
                  anchor.download = `${exported.name.replace(/[^a-zA-Z0-9_-]/g, '_') || 'network'}.toml`;
                  anchor.click();
                  setTimeout(() => URL.revokeObjectURL(url), 5000);
                }}
              >
                {t('export')}
              </Button>
            )}
          </>
        }
      >
        <pre className="code-block">{exported?.text}</pre>
      </Dialog>

      <Dialog
        open={importing}
        title={t('importConfig')}
        onClose={() => {
          if (!busy) {
            setImporting(false);
            setImportText('');
            setImportError(false);
          }
        }}
        wide
        footer={
          <>
            <Button
              tone="ghost"
              disabled={busy}
              onClick={() => {
                setImporting(false);
                setImportText('');
              }}
            >
              {t('cancel')}
            </Button>
            <Button disabled={!importText.trim()} busy={busy} onClick={() => void handleParseImport()}>
              {t('confirm')}
            </Button>
          </>
        }
      >
        {importError && <Alert tone="error">{t('configError')}</Alert>}
        <input
          type="file"
          accept=".toml,.conf,.txt"
          aria-label={t('importConfig')}
          disabled={busy}
          onChange={event => {
            const file = event.target.files?.[0];
            if (file) {
              void file
                .text()
                .then(text => {
                  if (JSON.stringify(session.getSnapshot().mode) === configurationScope) setImportText(text);
                })
                .catch(() => {
                  if (JSON.stringify(session.getSnapshot().mode) === configurationScope) setImportError(true);
                });
            }
          }}
        />
        <Field label="TOML">
          <textarea
            className="code-editor"
            value={importText}
            onChange={event => setImportText(event.target.value)}
            disabled={busy}
          />
        </Field>
      </Dialog>

      <Dialog
        open={!!removing}
        title={t('delete')}
        onClose={() => {
          if (!busy) setRemoving(undefined);
        }}
        footer={
          <>
            <Button tone="ghost" disabled={busy} onClick={() => setRemoving(undefined)}>
              {t('cancel')}
            </Button>
            <Button
              tone="danger"
              busy={busy}
              onClick={() =>
                void runMutation(async () => {
                  if (removing) {
                    const removingRow = networks.find(item => item.id === removing);
                    const preDeleteRunning = await queryLiveRunningIds();
                    const wasRunning = preDeleteRunning ? preDeleteRunning.includes(removing) : Boolean(removingRow?.running);
                    await client.delete_network(removing);
                    await purgeMeshNetworkProxyCache(removing).catch(() => {});
                    if (removingRow?.meta.network_name) {
                      const extraSourceIds = new Set(
                        (hostProxySnapshot?.visible_native_endpoints ?? [])
                          .filter(
                            ep =>
                              ep.source_network_name === removingRow.meta.network_name &&
                              ep.source_network_id &&
                              ep.source_network_id !== removing,
                          )
                          .map(ep => ep.source_network_id as string),
                      );
                      for (const sourceId of extraSourceIds) {
                        await purgeMeshNetworkProxyCache(sourceId).catch(() => {});
                      }
                    }
                    const freshProxySnap = await refreshHostProxySyncState(false);
                    if (wasRunning && !meshNetworks.some(item => item.id !== removing && item.running)) {
                      setMeshRequested(false);
                    }
                    if (localAndroid && wasRunning && !session.getSnapshot().clientPaused) {
                      const liveRunningIds = await queryLiveRunningIds();
                      const otherRunningIds = liveRunningIds
                        ? liveRunningIds.filter(id => id !== removing)
                        : networks.filter(item => item.id !== removing && item.running).map(item => item.id);
                      const liveProxyPolicyEnabled = freshProxySnap
                        ? freshProxySnap.effective_policy.enabled
                        : effectiveProxyPolicyEnabled;
                      const keepProxyId =
                        liveProxyPolicyEnabled &&
                        (otherRunningIds.includes(LOCAL_PROXY_INSTANCE_ID) ||
                          otherRunningIds.includes(activeProxyInstanceId))
                          ? otherRunningIds.includes(LOCAL_PROXY_INSTANCE_ID)
                            ? LOCAL_PROXY_INSTANCE_ID
                            : activeProxyInstanceId
                          : undefined;
                      if (otherRunningIds.length === 0 && !keepProxyId) {
                        await session.stopLocalClient();
                      } else {
                        await syncMobileVpnService(keepProxyId ? { preferredInstanceId: keepProxyId } : {}).catch(() => {});
                        await session.refreshVpnState();
                      }
                    }
                  }
                  setRemoving(undefined);
                  notice(t('deleted'));
                })
              }
            >
              {t('delete')}
            </Button>
          </>
        }
      >
        <p>{t('confirmDelete')}</p>
      </Dialog>
      {page === 'networks' && (
        <div className="plane-fab-anchor">
          {localAndroid && retryDisconnect ? (
            <Button
              className="plane-fab"
              icon="pause"
              tone="danger"
              busy={busy || snapshot.busy}
              onClick={() => void session.stopLocalClient().catch(() => {})}
            >
              {t('retryStopClient')}
            </Button>
          ) : (
            <Button
              className={`plane-fab ${meshEnabled ? 'active' : ''}`}
              icon={meshEnabled ? 'pause' : 'play'}
              tone={meshEnabled ? 'ghost' : 'primary'}
              disabled={!canManageConfigs || busy || snapshot.busy}
              busy={busy || snapshot.busy}
              onClick={() => void handleToggleMeshPlane()}
            >
              {t(meshEnabled ? 'stopClient' : 'startClient')}
            </Button>
          )}
        </div>
      )}

      {page === 'proxy' && (
        <div className="plane-fab-anchor">
          <Button
            className={`plane-fab ${proxyEnabled ? 'active' : ''}`}
            icon={proxyEnabled ? 'pause' : 'play'}
            tone={proxyEnabled ? 'ghost' : 'primary'}
            disabled={!canManageConfigs || busy || snapshot.busy || remoteProxyManaged}
            busy={busy || snapshot.busy}
            onClick={() => void handleToggleProxyPlane()}
          >
            {t(proxyEnabled ? 'disableProxy' : 'enableProxy')}
          </Button>
        </div>
      )}

      <nav className="mobile-bottom-dock" aria-label="Vela Mobile">
        <button
          type="button"
          className={`mobile-dock-btn ${page === 'networks' ? 'active' : ''}`}
          onClick={() => setPage('networks')}
        >
          <Icon name="network" size={18} />
          <span>{t('networks')}</span>
        </button>
        <button
          type="button"
          className={`mobile-dock-btn ${page === 'proxy' ? 'active' : ''}`}
          onClick={() => setPage('proxy')}
        >
          <Icon name="globe" size={18} />
          <span>{t('proxy')}</span>
        </button>
        <button
          type="button"
          className={`mobile-dock-btn ${page === 'settings' ? 'active' : ''}`}
          onClick={() => setPage('settings')}
        >
          <Icon name="settings" size={18} />
          <span>{t('settings')}</span>
        </button>
      </nav>
    </div>
  );
}
