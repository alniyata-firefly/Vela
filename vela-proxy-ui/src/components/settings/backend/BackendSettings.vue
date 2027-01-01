<template>
  <div
    v-if="hasVisibleItems"
    class="text-sm"
  >
    <template v-if="isVisibleBackendSwitch">
      <div class="settings-section-label">{{ $t('settingsSectionCurrentBackend') }}</div>
      <div class="settings-grid">
        <SettingItem
          :setting-key="k.backend"
          class="py-3"
        >
          <div class="flex w-full flex-col gap-3">
            <div class="flex items-center gap-2 px-1">
              <a
                class="flex cursor-pointer items-center gap-2 font-semibold"
                :href="coreBrand.url"
                target="_blank"
              >
                {{ $t('backend') }}
                <BackendVersion class="text-sm font-normal" />
              </a>
            </div>
            <BackendSwitch :show-actions="false" />
          </div>
        </SettingItem>
      </div>
    </template>

    <template v-if="hasVisibleActions">
      <div class="settings-section-label">{{ $t('settingsSectionCoreOperations') }}</div>
      <div class="settings-grid">
        <SettingItem
          v-for="action in backendActions"
          :key="action.key"
          :setting-key="action.key"
        >
          <div class="setting-item-label">{{ $t(action.label) }}</div>
          <button
            class="btn btn-sm min-w-11"
            :disabled="action.running"
            :aria-label="$t(action.label)"
            @click="action.run()"
          >
            <span
              v-if="action.running"
              class="loading loading-spinner h-4 w-4"
            ></span>
            <component
              :is="action.icon"
              v-else
              class="h-4 w-4"
            />
          </button>
        </SettingItem>
      </div>
    </template>

    <template v-if="hasVisibleNetworkSettings">
      <div class="settings-section-label">{{ $t('settingsSectionNetworkListening') }}</div>
      <div class="settings-grid">
        <SettingItem :setting-key="k.ports">
          <BackendPortsGrid class="w-full" />
        </SettingItem>
        <SettingItem
          :setting-key="k.allowLan"
          :when="!!configs"
        >
          <div class="setting-item-label">{{ $t('allowLan') }}</div>
          <input
            v-if="isVelaCore && velaPolicy"
            :checked="!!velaPolicy.local_inbound?.allow_lan"
            class="toggle"
            type="checkbox"
            :disabled="velaSaving"
            @change="handlerVelaAllowLanChange"
          />
          <input
            v-else
            v-model="configs!['allow-lan']"
            class="toggle"
            type="checkbox"
            @change="handlerAllowLanChange"
          />
        </SettingItem>
        <SettingItem
          :setting-key="k.tunMode"
          :when="!!configs?.tun && !activeBackend?.disableTunMode"
        >
          <div class="setting-item-label">
            {{ isVelaCore ? $t('velaTransparentProxy') : $t('tunMode') }}
          </div>
          <input
            v-if="isVelaCore && velaPolicy"
            :checked="!!velaPolicy.tun_enabled"
            class="toggle"
            type="checkbox"
            :disabled="velaSaving"
            @change="handlerVelaTransparentChange"
          />
          <input
            v-else
            v-model="configs!.tun.enable"
            class="toggle"
            type="checkbox"
            @change="hanlderTunModeChange"
          />
        </SettingItem>
      </div>
    </template>

    <template v-if="showVelaEngine">
      <div class="settings-section-label">{{ $t('settingsSectionVelaEngine') }}</div>
      <div class="settings-grid">
        <SettingItem :setting-key="k.velaEngine">
          <div class="setting-item-label">{{ $t('velaProxyEnabled') }}</div>
          <input
            :checked="velaPolicy!.enabled"
            class="toggle"
            type="checkbox"
            :disabled="velaSaving"
            @change="handlerVelaEnabledChange"
          />
        </SettingItem>
        <SettingItem :setting-key="k.velaEngine">
          <div class="setting-item-label">{{ $t('velaSnifferEnabled') }}</div>
          <input
            :checked="velaPolicy!.sniffer_enabled"
            class="toggle"
            type="checkbox"
            :disabled="velaSaving"
            @change="handlerVelaSnifferChange"
          />
        </SettingItem>
        <SettingItem :setting-key="k.velaEngine">
          <div class="setting-item-label">{{ $t('velaBypassLan') }}</div>
          <input
            :checked="velaPolicy!.bypass_lan !== false"
            class="toggle"
            type="checkbox"
            :disabled="velaSaving"
            @change="handlerVelaBypassLanChange"
          />
        </SettingItem>
        <SettingItem :setting-key="k.velaEngine">
          <div class="setting-item-label">{{ $t('velaDnsMode') }}</div>
          <SelectInput
            :model-value="velaPolicy!.dns.mode"
            class="select select-sm min-w-28"
            :disabled="velaSaving"
            :options="[
              { value: 'real_ip', label: 'Real IP' },
              { value: 'fake_ip', label: 'Fake IP' },
            ]"
            @update:model-value="handlerVelaDnsModeChange"
          />
        </SettingItem>
        <SettingItem :setting-key="k.velaEngine">
          <div class="setting-item-label">{{ $t('velaDnsBypassSettings') }}</div>
          <button
            type="button"
            class="btn btn-sm btn-outline gap-1.5"
            @click="showVelaDnsDialog = true"
          >
            <AdjustmentsHorizontalIcon class="h-4 w-4" />
            {{ $t('velaConfigure') }}
          </button>
        </SettingItem>
        <SettingItem
          v-if="velaInfo"
          :setting-key="k.velaEngine"
        >
          <div class="setting-item-label">{{ $t('velaNodeStatus') }}</div>
          <div class="text-base-content/70 flex flex-wrap items-center justify-end gap-1.5 text-xs font-mono">
            <span>{{ velaInfo.hostname }}</span>
            <span class="badge badge-xs badge-outline">{{ velaInfo.os }}/{{ velaInfo.arch }}</span>
            <span class="badge badge-xs badge-ghost">
              {{ velaInfo.controller_connected ? $t('velaControllerMode') : $t('velaStandaloneMode') }}
            </span>
            <span
              v-if="velaRevision"
              class="opacity-60"
            >
              {{ velaRevision.slice(0, 8) }}
            </span>
          </div>
        </SettingItem>
      </div>
      <VelaDnsDialog v-model="showVelaDnsDialog" />
    </template>

    <template v-if="showDaeRuntime">
      <div class="settings-section-label">{{ $t('daeRuntime') }}</div>
      <div class="settings-grid">
        <SettingItem
          :setting-key="k.daeRuntime"
          class="py-3"
        >
          <DaeRuntimePanel />
        </SettingItem>
      </div>
    </template>

    <template v-if="showDaeGeoData">
      <div class="settings-section-label">{{ $t('daeGeoData') }}</div>
      <div class="settings-grid">
        <SettingItem
          :setting-key="k.daeGeoData"
          class="py-3"
        >
          <DaeGeoDataPanel />
        </SettingItem>
      </div>
    </template>

    <template v-if="showDnsDiagnostics">
      <div class="settings-section-label">{{ $t('settingsSectionDiagnostics') }}</div>
      <div class="settings-grid">
        <SettingItem
          :setting-key="k.DNSQuery"
          class="py-3"
        >
          <DnsDiagnostics />
        </SettingItem>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import type { VelaProxyPolicyBundle } from '@/api/vela'
import { can, Core, core } from '@/assembly/backend'
import { daeCapabilities } from '@/assembly/capabilities'
import { configs, updateConfigs } from '@/assembly/config'
import { coreBrand } from '@/assembly/version'
import BackendVersion from '@/components/common/BackendVersion.vue'
import SelectInput from '@/components/common/SelectInput.vue'
import DaeGeoDataPanel from '@/components/dae/DaeGeoDataPanel.vue'
import DaeRuntimePanel from '@/components/dae/DaeRuntimePanel.vue'
import BackendPortsGrid from '@/components/settings/backend/BackendPortsGrid.vue'
import BackendSwitch from '@/components/settings/backend/BackendSwitch.vue'
import DnsDiagnostics from '@/components/settings/backend/DnsDiagnostics.vue'
import SettingItem from '@/components/settings/SettingItem.vue'
import VelaDnsDialog from '@/components/vela/VelaDnsDialog.vue'
import { useIsSettingVisible } from '@/composables/use-setting-visibility'
import { BACKEND_ITEM_KEYS } from '@/config/settings-items'
import { backendActions } from '@/helper/backend-actions'
import { notifyRequestError } from '@/helper/request-error'
import { isSettingVisible } from '@/helper/settings'
import { activeBackend } from '@/store/setup'
import {
  loadVelaState,
  saveVelaPolicyAndSync,
  updateVelaModeAndSync,
  velaInfo,
  velaPolicy,
  velaRevision,
  velaSaving,
} from '@/store/vela'
import { AdjustmentsHorizontalIcon } from '@heroicons/vue/24/outline'
import { computed, onMounted, ref } from 'vue'

const k = BACKEND_ITEM_KEYS
const showVelaDnsDialog = ref(false)

const isVisibleBackendSwitch = useIsSettingVisible(k.backend)
const isVisiblePorts = useIsSettingVisible(k.ports)
const isVisibleTunMode = useIsSettingVisible(k.tunMode)
const isVisibleAllowLan = useIsSettingVisible(k.allowLan)
const isVisibleVelaEngine = useIsSettingVisible(k.velaEngine)
const isVisibleDnsQuery = useIsSettingVisible(k.DNSQuery)
const isVisibleDaeRuntime = useIsSettingVisible(k.daeRuntime)
const isVisibleDaeGeoData = useIsSettingVisible(k.daeGeoData)
const canShowTunMode = computed(
  () => isVisibleTunMode.value && !activeBackend.value?.disableTunMode,
)

const isVelaCore = computed(() => core.value === Core.Vela)
const showVelaEngine = computed(
  () => isVelaCore.value && isVisibleVelaEngine.value && !!velaPolicy.value,
)

onMounted(() => {
  if (isVelaCore.value && !velaPolicy.value) {
    loadVelaState().catch(() => {})
  }
})

const hasVisibleActions = computed(() =>
  backendActions.value.some((action) => isSettingVisible(action.key)),
)
const showDaeRuntime = computed(
  () =>
    isVisibleDaeRuntime.value &&
    activeBackend.value?.type === 'dae' &&
    (can('runtimeSettings') || can('lifecycleControl') || can('datapath')),
)
const showDaeGeoData = computed(
  () =>
    isVisibleDaeGeoData.value &&
    activeBackend.value?.type === 'dae' &&
    daeCapabilities.value?.resources.geodata?.available === true,
)
const showDnsDiagnostics = computed(
  () =>
    isVisibleDnsQuery.value &&
    (can('dnsQuery') || can('dnsCache') || can('dnsLog') || can('dnsRules')),
)
const hasVisibleNetworkSettings = computed(
  () =>
    can('configPatch') &&
    !!configs.value &&
    (isVisiblePorts.value || (!!configs.value.tun && canShowTunMode.value) || isVisibleAllowLan.value),
)
const hasVisibleItems = computed(
  () =>
    isVisibleBackendSwitch.value ||
    hasVisibleActions.value ||
    hasVisibleNetworkSettings.value ||
    showVelaEngine.value ||
    showDaeRuntime.value ||
    showDaeGeoData.value ||
    showDnsDiagnostics.value,
)

const cloneVelaPolicy = (): VelaProxyPolicyBundle => JSON.parse(JSON.stringify(velaPolicy.value))

const hanlderTunModeChange = async () => {
  try {
    await updateConfigs({ tun: { enable: configs.value?.tun.enable } })
  } catch (error) {
    notifyRequestError(error)
  }
}

const handlerAllowLanChange = async () => {
  try {
    await updateConfigs({ ['allow-lan']: configs.value?.['allow-lan'] })
  } catch (error) {
    notifyRequestError(error)
  }
}

const handlerVelaAllowLanChange = async (event: Event) => {
  if (!velaPolicy.value) return
  try {
    const next = cloneVelaPolicy()
    next.local_inbound = {
      mixed_enabled: next.local_inbound?.mixed_enabled ?? false,
      mixed_port: next.local_inbound?.mixed_port || 7890,
      allow_lan: (event.target as HTMLInputElement).checked,
      auth_username: next.local_inbound?.auth_username ?? '',
      auth_password: next.local_inbound?.auth_password ?? '',
    }
    await saveVelaPolicyAndSync(next)
  } catch (error) {
    notifyRequestError(error)
  }
}

const handlerVelaTransparentChange = async (event: Event) => {
  if (!velaPolicy.value) return
  const enabled = (event.target as HTMLInputElement).checked
  try {
    const next = cloneVelaPolicy()
    next.tun_enabled = enabled
    if (enabled) {
      next.enabled = true
    }
    await saveVelaPolicyAndSync(next)
  } catch (error) {
    notifyRequestError(error)
  }
}

const handlerVelaEnabledChange = async (event: Event) => {
  const enabled = (event.target as HTMLInputElement).checked
  try {
    await updateVelaModeAndSync({ enabled })
  } catch (error) {
    notifyRequestError(error)
  }
}

const handlerVelaSnifferChange = async (event: Event) => {
  if (!velaPolicy.value) return
  try {
    const next = cloneVelaPolicy()
    next.sniffer_enabled = (event.target as HTMLInputElement).checked
    await saveVelaPolicyAndSync(next)
  } catch (error) {
    notifyRequestError(error)
  }
}

const handlerVelaBypassLanChange = async (event: Event) => {
  if (!velaPolicy.value) return
  try {
    const next = cloneVelaPolicy()
    next.bypass_lan = (event.target as HTMLInputElement).checked
    await saveVelaPolicyAndSync(next)
  } catch (error) {
    notifyRequestError(error)
  }
}

const handlerVelaDnsModeChange = async (mode: string) => {
  if (!velaPolicy.value) return
  try {
    const next = cloneVelaPolicy()
    next.dns.mode = mode === 'fake_ip' ? 'fake_ip' : 'real_ip'
    await saveVelaPolicyAndSync(next)
  } catch (error) {
    notifyRequestError(error)
  }
}
</script>
