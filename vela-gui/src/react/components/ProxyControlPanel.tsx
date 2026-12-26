import { useState } from 'react';
import {
  selectProxyGroupTarget,
  triggerProxyProbe,
  type GuiProxyRuntimeSnapshot,
} from '../../native/backend';
import { RuntimeDisplay } from '../lib/shared';
import { Button, Empty, Panel, Status } from './ui';

const MODES = [
  { id: 'smart_rule', label: '智能分流' },
  { id: 'mesh_only', label: '仅组网' },
  { id: 'global_proxy', label: '全局代理' },
] as const;

function formatLatency(rtt?: number | null): string {
  if (rtt == null || !Number.isFinite(rtt)) return '—';
  if (rtt >= 1000) return `${(rtt / 1000).toFixed(2)} s`;
  return `${Math.round(rtt)} ms`;
}

export function ProxyControlPanel({
  id,
  runtime,
  onChanged,
}: {
  id: string;
  runtime: GuiProxyRuntimeSnapshot;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [probing, setProbing] = useState(false);

  const endpointById = new Map(runtime.endpoints.map(ep => [ep.id, ep]));

  const handleMode = async (mode: string) => {
    setBusy(true);
    try {
      await selectProxyGroupTarget(id, '', '', mode);
      onChanged();
    } finally {
      setBusy(false);
    }
  };

  const handleSelect = async (groupName: string, targetId: string) => {
    setBusy(true);
    try {
      await selectProxyGroupTarget(id, groupName, targetId);
      onChanged();
    } finally {
      setBusy(false);
    }
  };

  const handleProbe = async () => {
    setProbing(true);
    try {
      await triggerProxyProbe(id);
      onChanged();
    } finally {
      setProbing(false);
    }
  };

  return (
    <div className="form-stack">
      <div className="actions">
        {MODES.map(mode => (
          <Button
            key={mode.id}
            tone={runtime.mode === mode.id ? 'primary' : 'ghost'}
            disabled={busy}
            onClick={() => void handleMode(mode.id)}
          >
            {mode.label}
          </Button>
        ))}
        <Button tone="ghost" icon="refresh" busy={probing} onClick={() => void handleProbe()}>
          测速
        </Button>
      </div>

      {runtime.groups.length === 0 ? (
        <Empty title="暂无可用策略组" />
      ) : (
        runtime.groups.map(group => (
          <Panel key={group.name} title={group.name}>
            <div className="entity-list">
              {group.candidates.map(cid => {
                const ep = endpointById.get(cid);
                const active = group.active_target === cid;
                const totalBytes = (ep?.tx_bytes ?? 0) + (ep?.rx_bytes ?? 0);
                return (
                  <article className="entity-row" key={cid}>
                    <div className="entity-name">
                      <span
                        className={`connection-dot ${ep?.alive !== false ? 'online' : ''}`}
                        aria-hidden="true"
                      />
                      <span>
                        <strong>{ep?.name ?? cid}</strong>
                        <small>
                          {ep?.kind === 'vela_native' ? '原生出口' : '外部节点'}
                          {ep?.region ? ` · ${ep.region}` : ''}
                          {totalBytes > 0 ? ` · ${RuntimeDisplay.formatQuantity(totalBytes, true)}` : ''}
                        </small>
                      </span>
                    </div>
                    <div className="actions">
                      <span className="mono muted">{formatLatency(ep?.rtt_ms)}</span>
                      {active ? (
                        <Status state="online" label="当前" />
                      ) : (
                        <Button
                          tone="ghost"
                          disabled={busy}
                          onClick={() => void handleSelect(group.name, cid)}
                        >
                          切换
                        </Button>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>
          </Panel>
        ))
      )}
    </div>
  );
}
