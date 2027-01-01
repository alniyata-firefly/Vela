import {
  fetchVelaInfoAPI,
  fetchVelaPolicyAPI,
  fetchVelaRuleSetCacheAPI,
  normalizeVelaPolicy,
  saveVelaPolicyAPI,
  setVelaModeAPI,
  type VelaNodeInfo,
  type VelaOutboundEndpointSpec,
  type VelaProxyPolicyBundle,
  type VelaRoutingMode,
  type VelaRuleSetCacheStatus,
} from '@/api/vela'
import { fetchConfigs } from '@/assembly/config'
import { fetchProxies } from '@/assembly/proxies'
import { fetchRules } from '@/assembly/rules'
import { activeBackend } from '@/store/setup'
import { ref } from 'vue'

export interface SaveVelaPolicyOptions {
  transformSelectedTargets?: (targets: Record<string, string>) => Record<string, string>
}

export const velaInfo = ref<VelaNodeInfo | null>(null)
export const velaPolicy = ref<VelaProxyPolicyBundle | null>(null)
export const velaNativeEndpoints = ref<VelaOutboundEndpointSpec[]>([])
export const velaSelectedTargets = ref<Record<string, string>>({})
export const velaModeOverride = ref<string | null>(null)
export const velaApplyState = ref<string>('applied')
export const velaRevision = ref<string>('')
export const velaCacheItems = ref<VelaRuleSetCacheStatus[]>([])
export const velaLoading = ref(false)
export const velaSaving = ref(false)

let sessionGen = 0
let loadGen = 0
let latestLoadSeq = 0
let latestSaveSeq = 0

const isSameJson = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

const mergePolicyOverFresh = (
  base: VelaProxyPolicyBundle | null,
  next: VelaProxyPolicyBundle,
  fresh: VelaProxyPolicyBundle,
): VelaProxyPolicyBundle => {
  if (!base) return next

  const merged: VelaProxyPolicyBundle = { ...next }
  const topKeys = Object.keys(fresh) as Array<keyof VelaProxyPolicyBundle>
  for (const key of topKeys) {
    if (key === 'local_inbound') continue
    if (isSameJson(next[key], base[key])) {
      ;(merged as unknown as Record<string, unknown>)[key] = fresh[key]
    }
  }

  merged.local_inbound = {
    mixed_enabled:
      next.local_inbound?.mixed_enabled === base.local_inbound?.mixed_enabled
        ? (fresh.local_inbound?.mixed_enabled ?? false)
        : (next.local_inbound?.mixed_enabled ?? false),
    mixed_port:
      next.local_inbound?.mixed_port === base.local_inbound?.mixed_port
        ? (fresh.local_inbound?.mixed_port ?? 7890)
        : (next.local_inbound?.mixed_port ?? 7890),
    allow_lan:
      next.local_inbound?.allow_lan === base.local_inbound?.allow_lan
        ? (fresh.local_inbound?.allow_lan ?? false)
        : (next.local_inbound?.allow_lan ?? false),
    auth_username:
      next.local_inbound?.auth_username === base.local_inbound?.auth_username
        ? (fresh.local_inbound?.auth_username ?? '')
        : (next.local_inbound?.auth_username ?? ''),
    auth_password:
      next.local_inbound?.auth_password === base.local_inbound?.auth_password
        ? (fresh.local_inbound?.auth_password ?? '')
        : (next.local_inbound?.auth_password ?? ''),
  }

  if (
    merged.groups.length > 0 &&
    !merged.groups.some((group) => group.name === merged.default_group)
  ) {
    merged.default_group = next.default_group || merged.groups[0].name
  }

  return merged
}

export const resetVelaState = () => {
  sessionGen += 1
  loadGen += 1
  velaInfo.value = null
  velaPolicy.value = null
  velaNativeEndpoints.value = []
  velaSelectedTargets.value = {}
  velaModeOverride.value = null
  velaApplyState.value = 'applied'
  velaRevision.value = ''
  velaCacheItems.value = []
  velaLoading.value = false
  velaSaving.value = false
}

export const loadVelaState = async () => {
  const backendUuid = activeBackend.value?.uuid
  const mySessionGen = sessionGen
  const myLoadGen = ++loadGen
  const myLoadSeq = ++latestLoadSeq

  velaLoading.value = true
  try {
    const [infoRes, polRes, cacheRes] = await Promise.all([
      fetchVelaInfoAPI(),
      fetchVelaPolicyAPI(),
      fetchVelaRuleSetCacheAPI().catch(() => ({ data: { items: [] as VelaRuleSetCacheStatus[] } })),
    ])
    if (
      activeBackend.value?.uuid !== backendUuid ||
      mySessionGen !== sessionGen ||
      myLoadGen !== loadGen
    ) {
      return
    }
    velaInfo.value = infoRes.data
    velaPolicy.value = normalizeVelaPolicy(polRes.data.policy)
    velaNativeEndpoints.value = polRes.data.visible_native_endpoints ?? []
    velaSelectedTargets.value = polRes.data.selected_group_targets ?? {}
    velaModeOverride.value = polRes.data.mode_override ?? null
    velaApplyState.value = polRes.data.apply_state || 'applied'
    velaRevision.value = polRes.data.applied_effective_revision_sha256 || ''
    velaCacheItems.value = cacheRes.data.items ?? []
  } finally {
    if (mySessionGen === sessionGen && myLoadSeq === latestLoadSeq) {
      velaLoading.value = false
    }
  }
}

export const syncZashboardFromVela = () => {
  fetchConfigs().catch(() => {})
  fetchProxies().catch(() => {})
  fetchRules().catch(() => {})
}

export const saveVelaPolicyAndSync = async (
  nextPolicy: VelaProxyPolicyBundle,
  options?: SaveVelaPolicyOptions,
) => {
  const backendUuid = activeBackend.value?.uuid
  const mySessionGen = sessionGen
  const mySaveSeq = ++latestSaveSeq
  const basePolicy = velaPolicy.value
    ? normalizeVelaPolicy(JSON.parse(JSON.stringify(velaPolicy.value)))
    : null
  const normalizedNext = normalizeVelaPolicy(nextPolicy)

  velaSaving.value = true
  try {
    const freshRes = await fetchVelaPolicyAPI().catch(() => null)
    if (activeBackend.value?.uuid !== backendUuid || mySessionGen !== sessionGen) {
      return undefined
    }

    const freshPolicy = freshRes ? normalizeVelaPolicy(freshRes.data.policy) : null
    const policyToSave = freshPolicy
      ? mergePolicyOverFresh(basePolicy, normalizedNext, freshPolicy)
      : normalizedNext

    let selectedTargets: Record<string, string> = {
      ...(freshRes ? (freshRes.data.selected_group_targets ?? {}) : velaSelectedTargets.value),
    }
    if (options?.transformSelectedTargets) {
      selectedTargets = options.transformSelectedTargets(selectedTargets)
    }

    const modeChangedByCaller = basePolicy !== null && normalizedNext.mode !== basePolicy.mode
    const modeOverride = modeChangedByCaller
      ? null
      : freshRes
        ? (freshRes.data.mode_override ?? null)
        : velaModeOverride.value

    const res = await saveVelaPolicyAPI({
      policy: policyToSave,
      selected_group_targets: selectedTargets,
      mode_override: modeOverride,
    })
    if (activeBackend.value?.uuid !== backendUuid || mySessionGen !== sessionGen) {
      return res.data
    }

    loadGen += 1
    velaPolicy.value = normalizeVelaPolicy(res.data.policy)
    velaNativeEndpoints.value = res.data.visible_native_endpoints ?? []
    velaSelectedTargets.value = res.data.selected_group_targets ?? {}
    velaModeOverride.value = res.data.mode_override ?? null
    velaApplyState.value = res.data.apply_state || 'applied'
    velaRevision.value = res.data.applied_effective_revision_sha256 || ''

    const infoRes = await fetchVelaInfoAPI().catch(() => null)
    if (activeBackend.value?.uuid !== backendUuid || mySessionGen !== sessionGen) {
      return res.data
    }
    if (infoRes) velaInfo.value = infoRes.data
    syncZashboardFromVela()
    return res.data
  } finally {
    if (mySessionGen === sessionGen && mySaveSeq === latestSaveSeq) {
      velaSaving.value = false
    }
  }
}

export const updateVelaModeAndSync = async (payload: {
  enabled?: boolean
  mode?: VelaRoutingMode
}) => {
  const backendUuid = activeBackend.value?.uuid
  const mySessionGen = sessionGen
  const res = await setVelaModeAPI(payload)
  if (activeBackend.value?.uuid !== backendUuid || mySessionGen !== sessionGen) {
    return res.data
  }
  loadGen += 1
  if (payload.mode) {
    velaModeOverride.value = null
  }
  if (velaInfo.value) {
    velaInfo.value = { ...velaInfo.value, enabled: res.data.enabled, mode: res.data.mode }
  }
  if (velaPolicy.value) {
    velaPolicy.value = {
      ...velaPolicy.value,
      enabled: res.data.enabled,
      mode: res.data.mode as VelaRoutingMode,
    }
  }
  syncZashboardFromVela()
  return res.data
}
