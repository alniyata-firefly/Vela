import { supportsUplinkSelectionForOs } from '../../../../vela-web/frontend-lib/src/modules/uplinkCapabilities';

export { normalizeUplinkForTarget } from '../../../../vela-web/frontend-lib/src/modules/uplinkCapabilities';

export function supportsUplinkSelectionForTarget(platform: string, mode: { mode: string }): boolean {
    return mode.mode === 'remote' || supportsUplinkSelectionForOs(platform);
}
