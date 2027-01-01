<template>
  <DialogWrapper
    v-model="isOpen"
    :title="$t('velaDnsBypassSettings')"
    box-class="max-w-3xl w-full"
  >
    <div
      v-if="!draft"
      class="flex items-center justify-center py-10"
    >
      <span class="loading loading-spinner loading-md"></span>
    </div>

    <div
      v-else
      class="flex flex-col gap-4 text-sm"
    >
      <!-- DNS Core -->
      <div>
        <div class="settings-section-label mt-0">{{ $t('velaDnsCoreSection') }}</div>
        <div class="settings-grid">
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaDnsEnabled') }}</div>
            <input
              v-model="draft.dns.enabled"
              type="checkbox"
              class="toggle"
            />
          </div>
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaDnsMode') }}</div>
            <SelectInput
              v-model="draft.dns.mode"
              class="select select-sm min-w-32"
              :options="[
                { value: 'real_ip', label: 'Real IP' },
                { value: 'fake_ip', label: 'Fake IP' },
              ]"
            />
          </div>
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaDnsHijack53') }}</div>
            <input
              v-model="draft.dns.hijack_port_53"
              type="checkbox"
              class="toggle"
            />
          </div>
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaDnsReverseMapping') }}</div>
            <input
              v-model="draft.dns.reverse_mapping"
              type="checkbox"
              class="toggle"
            />
          </div>
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaDnsStoreFakeIp') }}</div>
            <input
              v-model="draft.dns.store_fakeip"
              type="checkbox"
              class="toggle"
            />
          </div>
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaDnsFinalServer') }}</div>
            <SelectInput
              v-model="draft.dns.final_server"
              class="select select-sm min-w-32"
              :options="dnsServerTagOptions"
            />
          </div>
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaDnsDefaultResolver') }}</div>
            <SelectInput
              v-model="draft.dns.default_domain_resolver"
              class="select select-sm min-w-32"
              :options="dnsServerTagOptions"
            />
          </div>
        </div>
      </div>

      <!-- DNS Servers -->
      <div>
        <div class="mb-2 flex items-center justify-between">
          <div class="settings-section-label my-0">
            {{ $t('velaDnsServers') }} ({{ draft.dns.servers.length }})
          </div>
          <button
            type="button"
            class="btn btn-xs btn-outline gap-1"
            @click="showAddServer = !showAddServer"
          >
            <PlusIcon class="h-3.5 w-3.5" />
            {{ $t('velaAddDnsServer') }}
          </button>
        </div>

        <div
          v-if="showAddServer"
          class="border-base-content/15 bg-base-200/50 mb-2 grid grid-cols-1 gap-2 rounded-xl border p-3 sm:grid-cols-2"
        >
          <input
            v-model="newServer.tag"
            type="text"
            class="input input-sm font-mono"
            placeholder="tag (e.g. ali-doh)"
          />
          <SelectInput
            v-model="newServer.type"
            class="select select-sm"
            :options="dnsServerTypeOptions"
          />
          <input
            v-model="newServer.server"
            type="text"
            class="input input-sm font-mono"
            placeholder="223.5.5.5 / dns.alidns.com"
          />
          <input
            v-model.number="newServer.server_port"
            type="number"
            min="1"
            max="65535"
            class="input input-sm font-mono"
            placeholder="53 / 443"
          />
          <input
            v-model="newServer.path"
            type="text"
            class="input input-sm font-mono"
            placeholder="/dns-query"
          />
          <input
            v-model="newServer.detour"
            type="text"
            class="input input-sm font-mono"
            placeholder="detour (DIRECT / PROXY)"
          />
          <div class="flex items-center justify-end gap-2 sm:col-span-2">
            <button
              type="button"
              class="btn btn-xs btn-ghost"
              @click="showAddServer = false"
            >
              {{ $t('cancel') }}
            </button>
            <button
              type="button"
              class="btn btn-xs btn-primary btn-outline"
              :disabled="!newServer.tag.trim()"
              @click="handleAddServer"
            >
              {{ $t('velaAdd') }}
            </button>
          </div>
        </div>

        <div class="settings-grid">
          <div
            v-for="(srv, idx) in draft.dns.servers"
            :key="srv.tag + idx"
            class="setting-item gap-2"
          >
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-1.5">
                <span class="font-mono text-xs font-semibold">{{ srv.tag }}</span>
                <span class="badge badge-xs badge-outline">{{ srv.type }}</span>
                <span
                  v-if="srv.detour"
                  class="badge badge-xs badge-ghost font-mono"
                >
                  {{ srv.detour }}
                </span>
              </div>
              <div class="text-base-content/50 truncate font-mono text-[11px]">
                {{ formatServerEndpoint(srv) }}
              </div>
            </div>
            <button
              type="button"
              class="btn btn-ghost btn-xs btn-square text-error"
              @click="draft.dns.servers.splice(idx, 1)"
            >
              <TrashIcon class="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      <!-- DNS Rules -->
      <div>
        <div class="mb-2 flex items-center justify-between">
          <div class="settings-section-label my-0">
            {{ $t('velaDnsRules') }} ({{ draft.dns.rules.length }})
          </div>
          <button
            type="button"
            class="btn btn-xs btn-outline gap-1"
            @click="showAddDnsRule = !showAddDnsRule"
          >
            <PlusIcon class="h-3.5 w-3.5" />
            {{ $t('velaAddRule') }}
          </button>
        </div>

        <div
          v-if="showAddDnsRule"
          class="border-base-content/15 bg-base-200/50 mb-2 grid grid-cols-1 gap-2 rounded-xl border p-3 sm:grid-cols-3"
        >
          <SelectInput
            v-model="newDnsRule.matchType"
            class="select select-sm"
            :options="[
              { value: 'rule_sets', label: 'RULE-SET' },
              { value: 'domain_suffixes', label: 'DOMAIN-SUFFIX' },
              { value: 'domains', label: 'DOMAIN' },
              { value: 'domain_keywords', label: 'DOMAIN-KEYWORD' },
              { value: 'query_types', label: 'QUERY-TYPE' },
            ]"
          />
          <input
            v-model="newDnsRule.matchValue"
            type="text"
            class="input input-sm font-mono"
            placeholder="geosite-cn / example.com"
          />
          <SelectInput
            v-model="newDnsRule.server"
            class="select select-sm"
            :options="dnsServerTagOptions"
          />
          <div class="flex items-center justify-end gap-2 sm:col-span-3">
            <button
              type="button"
              class="btn btn-xs btn-ghost"
              @click="showAddDnsRule = false"
            >
              {{ $t('cancel') }}
            </button>
            <button
              type="button"
              class="btn btn-xs btn-primary btn-outline"
              :disabled="!newDnsRule.matchValue.trim() || !newDnsRule.server"
              @click="handleAddDnsRule"
            >
              {{ $t('velaAdd') }}
            </button>
          </div>
        </div>

        <div class="settings-grid">
          <div
            v-for="(r, idx) in draft.dns.rules"
            :key="r.id || idx"
            class="setting-item gap-2"
          >
            <div class="min-w-0 flex-1 truncate font-mono text-xs">
              {{ formatDnsRuleSummary(r) }}
            </div>
            <span class="badge badge-xs badge-outline shrink-0 font-mono">
              {{ r.server || r.action || '-' }}
            </span>
            <button
              type="button"
              class="btn btn-ghost btn-xs btn-square text-error"
              @click="draft.dns.rules.splice(idx, 1)"
            >
              <TrashIcon class="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      <!-- FakeIP Filter & Bypass -->
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div class="flex flex-col gap-1.5">
          <div class="flex items-center justify-between">
            <span class="text-xs font-medium opacity-75">{{ $t('velaFakeIpFilter') }}</span>
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              @click="fakeIpFilterText = DEFAULT_FAKE_IP_FILTER.join('\n')"
            >
              {{ $t('daeGeoReset') }}
            </button>
          </div>
          <textarea
            v-model="fakeIpFilterText"
            rows="5"
            class="textarea w-full font-mono text-xs"
            placeholder="*.lan&#10;*.local"
          ></textarea>
        </div>

        <div class="flex flex-col gap-1.5">
          <span class="text-xs font-medium opacity-75">{{ $t('velaDirectBypassCidrs') }}</span>
          <textarea
            v-model="bypassCidrsText"
            rows="5"
            class="textarea w-full font-mono text-xs"
            placeholder="10.0.0.0/8&#10;fd00::/8"
          ></textarea>
        </div>
      </div>

      <div class="settings-grid">
        <div class="setting-item">
          <div class="setting-item-label">TUN MTU</div>
          <input
            v-model="tunMtuInput"
            type="number"
            min="576"
            max="65535"
            class="input input-sm w-28 text-center font-mono"
            placeholder="auto"
          />
        </div>
      </div>

      <div class="flex items-center justify-end gap-2 pt-1">
        <button
          type="button"
          class="btn btn-sm btn-ghost"
          @click="isOpen = false"
        >
          {{ $t('cancel') }}
        </button>
        <button
          type="button"
          class="btn btn-sm btn-primary btn-outline"
          :disabled="velaSaving"
          @click="handleSave"
        >
          <span
            v-if="velaSaving"
            class="loading loading-spinner loading-xs"
          ></span>
          {{ $t('save') }}
        </button>
      </div>
    </div>
  </DialogWrapper>
</template>

<script setup lang="ts">
import {
  DEFAULT_FAKE_IP_FILTER,
  type VelaDnsRuleSpec,
  type VelaDnsServerSpec,
  type VelaProxyPolicyBundle,
} from '@/api/vela'
import DialogWrapper from '@/components/common/DialogWrapper.vue'
import SelectInput, { type SelectOption } from '@/components/common/SelectInput.vue'
import { showNotification } from '@/helper/notification'
import { notifyRequestError } from '@/helper/request-error'
import { loadVelaState, saveVelaPolicyAndSync, velaPolicy, velaSaving } from '@/store/vela'
import { PlusIcon, TrashIcon } from '@heroicons/vue/24/outline'
import { computed, ref, watch } from 'vue'

const isOpen = defineModel<boolean>()
const draft = ref<VelaProxyPolicyBundle | null>(null)
const fakeIpFilterText = ref('')
const bypassCidrsText = ref('')
const tunMtuInput = ref<string>('')

const showAddServer = ref(false)
const newServer = ref({
  tag: '',
  type: 'https',
  server: '',
  server_port: 443,
  path: '/dns-query',
  detour: '',
})

const showAddDnsRule = ref(false)
const newDnsRule = ref<{
  matchType: 'rule_sets' | 'domain_suffixes' | 'domains' | 'domain_keywords' | 'query_types'
  matchValue: string
  server: string
}>({
  matchType: 'rule_sets',
  matchValue: '',
  server: '',
})

const dnsServerTypeOptions: SelectOption<string>[] = [
  { value: 'udp', label: 'UDP' },
  { value: 'tls', label: 'DoT (TLS)' },
  { value: 'https', label: 'DoH (HTTPS)' },
  { value: 'local', label: 'Local' },
  { value: 'fake_ip', label: 'FakeIP' },
  { value: 'reject', label: 'Reject' },
]

const dnsServerTagOptions = computed<SelectOption<string>[]>(() => {
  const tags = new Set<string>()
  for (const s of draft.value?.dns.servers ?? []) tags.add(s.tag)
  if (draft.value?.dns.final_server) tags.add(draft.value.dns.final_server)
  if (draft.value?.dns.default_domain_resolver) tags.add(draft.value.dns.default_domain_resolver)
  return Array.from(tags).map((tag) => ({ value: tag, label: tag }))
})

watch(isOpen, async (open) => {
  if (!open) return
  if (!velaPolicy.value) {
    await loadVelaState().catch((err) => notifyRequestError(err))
  }
  if (!velaPolicy.value) return
  draft.value = JSON.parse(JSON.stringify(velaPolicy.value))
  fakeIpFilterText.value = (draft.value?.dns.fake_ip_filter ?? []).join('\n')
  bypassCidrsText.value = (draft.value?.direct_bypass_cidrs ?? []).join('\n')
  tunMtuInput.value = draft.value?.tun_mtu ? String(draft.value.tun_mtu) : ''
  newDnsRule.value.server = draft.value?.dns.servers[0]?.tag || ''
})

const formatServerEndpoint = (srv: VelaDnsServerSpec) => {
  if (srv.type === 'fake_ip') {
    return `${srv.inet4_range || '198.18.0.0/15'} · ${srv.inet6_range || 'fc00:f853:ccd:e793::/64'}`
  }
  if (srv.type === 'group' && srv.servers?.length) {
    return `${srv.strategy || 'race'}: ${srv.servers.join(', ')}`
  }
  if (!srv.server) return srv.type
  const port = srv.server_port ? `:${srv.server_port}` : ''
  const path = srv.path || ''
  return `${srv.server}${port}${path}`
}

const formatDnsRuleSummary = (r: VelaDnsRuleSpec) => {
  const parts: string[] = []
  if (r.rule_sets?.length) parts.push(`RULE-SET:${r.rule_sets.join(',')}`)
  if (r.domain_suffixes?.length) parts.push(`SUFFIX:${r.domain_suffixes.join(',')}`)
  if (r.domains?.length) parts.push(`DOMAIN:${r.domains.join(',')}`)
  if (r.domain_keywords?.length) parts.push(`KW:${r.domain_keywords.join(',')}`)
  if (r.domain_regexes?.length) parts.push(`REGEX:${r.domain_regexes.join(',')}`)
  if (r.query_types?.length) parts.push(`QTYPE:${r.query_types.join(',')}`)
  return parts.join(' & ') || r.id || 'MATCH'
}

const handleAddServer = () => {
  if (!draft.value || !newServer.value.tag.trim()) return
  const tag = newServer.value.tag.trim()
  let spec: VelaDnsServerSpec
  if (newServer.value.type === 'local' || newServer.value.type === 'reject') {
    spec = { tag, type: newServer.value.type }
  } else if (newServer.value.type === 'fake_ip') {
    spec = {
      tag,
      type: 'fake_ip',
      inet4_range: '198.18.0.0/15',
      inet6_range: 'fc00:f853:ccd:e793::/64',
      ttl_secs: 5,
    }
  } else if (newServer.value.type === 'udp') {
    spec = {
      tag,
      type: 'udp',
      server: newServer.value.server.trim() || '223.5.5.5',
      server_port: newServer.value.server_port || 53,
      detour: newServer.value.detour.trim() || null,
    }
  } else if (newServer.value.type === 'tls') {
    spec = {
      tag,
      type: 'tls',
      server: newServer.value.server.trim() || 'dns.alidns.com',
      server_port: newServer.value.server_port || 853,
      detour: newServer.value.detour.trim() || null,
    }
  } else {
    spec = {
      tag,
      type: 'https',
      server: newServer.value.server.trim() || 'dns.google',
      server_port: newServer.value.server_port || 443,
      path: newServer.value.path.trim() || '/dns-query',
      detour: newServer.value.detour.trim() || null,
    }
  }
  draft.value.dns.servers.push(spec)
  newServer.value = { tag: '', type: 'https', server: '', server_port: 443, path: '/dns-query', detour: '' }
  showAddServer.value = false
}

const handleAddDnsRule = () => {
  if (!draft.value || !newDnsRule.value.matchValue.trim() || !newDnsRule.value.server) return
  const vals = newDnsRule.value.matchValue
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  const rule: VelaDnsRuleSpec = {
    id: `dns-${Date.now()}`,
    domains: [],
    domain_suffixes: [],
    domain_keywords: [],
    rule_sets: [],
    query_types: [],
    action: newDnsRule.value.server === 'reject' ? 'reject' : 'route',
    server: newDnsRule.value.server === 'reject' ? null : newDnsRule.value.server,
    expect_response_cidrs: [],
    expect_response_rule_sets: [],
    [newDnsRule.value.matchType]: vals,
  }
  draft.value.dns.rules.push(rule)
  newDnsRule.value.matchValue = ''
  showAddDnsRule.value = false
}

const handleSave = async () => {
  if (!draft.value) return
  try {
    const next: VelaProxyPolicyBundle = JSON.parse(JSON.stringify(draft.value))
    next.dns.fake_ip_filter = fakeIpFilterText.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    next.direct_bypass_cidrs = bypassCidrsText.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    const mtu = Number(tunMtuInput.value)
    next.tun_mtu = Number.isFinite(mtu) && mtu >= 576 ? mtu : null

    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
    isOpen.value = false
  } catch (err) {
    notifyRequestError(err)
  }
}
</script>
