import { invoke } from '@tauri-apps/api/core'

export async function ping(value: string): Promise<string | null> {
  return await invoke<{ value?: string }>('plugin:vpnservice|ping', {
    payload: {
      value,
    },
  }).then((r) => (r.value ? r.value : null));
}

export interface InvokeResponse {
  errorMsg?: string;
  granted?: boolean;
  restoredPreviousInterface?: boolean;
}

export interface ReconfigureVpnResponse {
  stage: 'established' | 'establish_failed';
  fd?: number;
  requestId?: string;
  errorMsg?: string;
}

export interface FinalizeReconfigureVpnRequest {
  requestId: string;
}

export interface RollbackReconfigureVpnRequest {
  requestId: string;
}

export interface RollbackReconfigureVpnResponse {
  stage: 'restored' | 'rollback_failed';
  fd?: number;
  requestId?: string;
  errorMsg?: string;
}

export interface StartVpnRequest {
  requestId?: string;
  instanceId?: string;
  ipv4Addr?: string;
  ipv4Addrs?: string[];
  routes?: string[];
  excludedRoutes?: string[];
  legacyRoutes?: string[];
  dns?: string;
  disallowedApplications?: string[];
  mtu?: number;
  httpProxyHost?: string;
  httpProxyPort?: number;
  httpProxyBypassList?: string[];
}

export interface VpnStatusResponse {
  running: boolean;
  state?: 'starting' | 'established' | 'stopping' | 'stopped';
  requestId?: string;
  instanceId?: string;
  established?: boolean;
  fd?: number;
  pendingFd?: number;
  pendingRequestId?: string;
  errorMsg?: string;
  stopReason?: 'system_revoked';
  ipv4Addr?: string;
  ipv4Addrs?: string[];
  routes?: string[];
  excludedRoutes?: string[];
  legacyRoutes?: string[];
  dns?: string;
  disallowedApplications?: string[];
  mtu?: number;
  httpProxyHost?: string;
  httpProxyPort?: number;
  httpProxyBypassList?: string[];
  physicalSubnets?: string[];
}

export type VpnTileAction = 'start' | 'stop';

export interface VpnTileActionResponse {
  action?: VpnTileAction;
}

export async function prepare_vpn(): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|prepare_vpn', {})
}

export async function start_vpn(request: StartVpnRequest): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|start_vpn', {
    ...request,
  })
}

export async function reconfigure_vpn(request: StartVpnRequest): Promise<ReconfigureVpnResponse> {
  return await invoke<ReconfigureVpnResponse>('plugin:vpnservice|reconfigure_vpn', {
    ...request,
  })
}

export async function finalize_reconfigure_vpn(
  request: FinalizeReconfigureVpnRequest,
): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|finalize_reconfigure_vpn', {
    ...request,
  })
}

export async function rollback_reconfigure_vpn(
  request: RollbackReconfigureVpnRequest,
): Promise<RollbackReconfigureVpnResponse> {
  return await invoke<RollbackReconfigureVpnResponse>('plugin:vpnservice|rollback_reconfigure_vpn', {
    ...request,
  })
}

export async function stop_vpn(): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|stop_vpn', {})
}

export async function set_client_enabled(enabled: boolean): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|set_client_enabled', { enabled })
}

export async function get_vpn_status(): Promise<VpnStatusResponse | null> {
  return await invoke<VpnStatusResponse>('plugin:vpnservice|get_vpn_status', {})
}

export async function consume_vpn_tile_action(): Promise<VpnTileActionResponse> {
  return await invoke<VpnTileActionResponse>('plugin:vpnservice|consume_vpn_tile_action', {})
}
