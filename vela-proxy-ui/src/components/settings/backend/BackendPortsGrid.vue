<template>
  <div
    v-if="isVelaCore && velaPolicy"
    class="flex items-center justify-between gap-3"
  >
    <div class="setting-item-label">
      {{ $t('velaHttpSocksInbound') }}
    </div>
    <div class="flex items-center gap-2">
      <input
        id="port-http-socks5"
        :value="velaPolicy.local_inbound?.mixed_port ?? 7890"
        class="input input-sm w-24 text-center tabular-nums"
        type="number"
        inputmode="numeric"
        min="1"
        max="65535"
        :disabled="velaSaving"
        @change="handleVelaPortChange($event)"
      />
      <input
        :checked="!!velaPolicy.local_inbound?.mixed_enabled"
        class="toggle"
        type="checkbox"
        :disabled="velaSaving"
        @change="handleVelaMixedToggle($event)"
      />
    </div>
  </div>
  <div
    v-else
    class="flex items-center justify-between gap-3"
  >
    <div class="setting-item-label">
      {{ $t('velaHttpSocksInbound') }}
    </div>
    <input
      id="port-mixed-port"
      :value="configs?.['mixed-port'] ?? 0"
      class="input input-sm w-28 text-center tabular-nums"
      type="number"
      inputmode="numeric"
      min="0"
      max="65535"
      @change="handleClashPortChange($event)"
    />
  </div>
</template>

<script setup lang="ts">
import type { VelaProxyPolicyBundle } from '@/api/vela'
import { Core, core } from '@/assembly/backend'
import { configs, updateConfigs } from '@/assembly/config'
import { notifyRequestError } from '@/helper/request-error'
import { saveVelaPolicyAndSync, velaPolicy, velaSaving } from '@/store/vela'
import { computed } from 'vue'

const isVelaCore = computed(() => core.value === Core.Vela)

const clonePolicy = (): VelaProxyPolicyBundle => JSON.parse(JSON.stringify(velaPolicy.value))

const handleVelaMixedToggle = async (event: Event) => {
  if (!velaPolicy.value) return
  const checked = (event.target as HTMLInputElement).checked
  try {
    const next = clonePolicy()
    next.local_inbound = {
      mixed_enabled: checked,
      mixed_port: next.local_inbound?.mixed_port || 7890,
      allow_lan: next.local_inbound?.allow_lan ?? false,
      auth_username: next.local_inbound?.auth_username ?? '',
      auth_password: next.local_inbound?.auth_password ?? '',
    }
    if (checked) {
      next.enabled = true
    }
    await saveVelaPolicyAndSync(next)
  } catch (e) {
    notifyRequestError(e)
  }
}

const handleVelaPortChange = async (event: Event) => {
  if (!velaPolicy.value) return
  const raw = Number((event.target as HTMLInputElement).value)
  const port = Number.isFinite(raw) && raw >= 1 && raw <= 65535 ? Math.round(raw) : 7890
  try {
    const next = clonePolicy()
    next.local_inbound = {
      mixed_enabled: next.local_inbound?.mixed_enabled ?? false,
      mixed_port: port,
      allow_lan: next.local_inbound?.allow_lan ?? false,
      auth_username: next.local_inbound?.auth_username ?? '',
      auth_password: next.local_inbound?.auth_password ?? '',
    }
    await saveVelaPolicyAndSync(next)
  } catch (e) {
    notifyRequestError(e)
  }
}

const handleClashPortChange = async (event: Event) => {
  const value = Number((event.target as HTMLInputElement).value)
  try {
    await updateConfigs({ 'mixed-port': Number.isNaN(value) ? 0 : value })
  } catch (e) {
    notifyRequestError(e)
  }
}
</script>
