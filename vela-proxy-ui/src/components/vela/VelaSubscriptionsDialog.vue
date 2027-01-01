<template>
  <DialogWrapper
    v-model="isOpen"
    :title="$t('velaSubscriptionsManager')"
    box-class="max-w-3xl w-full"
  >
    <div class="flex flex-col gap-4 text-sm">
      <SegmentedControl
        v-model="activeTab"
        :options="tabOptions"
        block
      />

      <div
        v-if="!velaPolicy"
        class="flex items-center justify-center py-10"
      >
        <span class="loading loading-spinner loading-md"></span>
      </div>

      <!-- Tab 1: Subscriptions -->
      <template v-else-if="activeTab === 'subs'">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            class="btn btn-xs btn-outline gap-1"
            @click="openNewSubscription"
          >
            <PlusIcon class="h-3.5 w-3.5" />
            {{ $t('velaAddSubscription') }}
          </button>
          <button
            type="button"
            class="btn btn-xs btn-outline gap-1"
            :disabled="refreshingSubs"
            @click="handleRefreshAllSubs"
          >
            <ArrowPathIcon :class="['h-3.5 w-3.5', refreshingSubs && 'animate-spin']" />
            {{ $t('velaRefreshAll') }}
          </button>
        </div>

        <div
          v-if="editingSub"
          class="border-base-content/15 bg-base-200/50 flex flex-col gap-3 rounded-xl border p-3"
        >
          <div class="flex items-center justify-between">
            <span class="font-medium">
              {{ editingSubIndex === null ? $t('velaAddSubscription') : $t('velaEditSubscription') }}
            </span>
            <button
              type="button"
              class="btn btn-ghost btn-xs btn-circle"
              @click="editingSub = null"
            >
              <XMarkIcon class="h-4 w-4" />
            </button>
          </div>

          <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('name') }}</span>
              <input
                v-model="editingSub.name"
                type="text"
                class="input input-sm w-full"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaSubFormat') }}</span>
              <SelectInput
                v-model="editingSub.format"
                class="select select-sm w-full"
                :options="subFormatOptions"
              />
            </label>
            <label class="flex flex-col gap-1 sm:col-span-2">
              <span class="text-xs opacity-70">URL</span>
              <input
                v-model="editingSub.url"
                type="url"
                class="input input-sm w-full font-mono"
                placeholder="https://..."
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaSubRuleMode') }}</span>
              <SelectInput
                v-model="editingSub.rule_mode"
                class="select select-sm w-full"
                :options="ruleModeOptions"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaUpdateIntervalHours') }}</span>
              <input
                v-model.number="editingSubIntervalHours"
                type="number"
                min="1"
                max="720"
                class="input input-sm w-full"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaIncludeRegex') }}</span>
              <input
                v-model="editingSub.include_regex"
                type="text"
                class="input input-sm w-full font-mono"
                :placeholder="$t('velaOptional')"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaExcludeRegex') }}</span>
              <input
                v-model="editingSub.exclude_regex"
                type="text"
                class="input input-sm w-full font-mono"
                :placeholder="$t('velaOptional')"
              />
            </label>
          </div>

          <div class="flex items-center justify-end gap-2">
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              @click="editingSub = null"
            >
              {{ $t('cancel') }}
            </button>
            <button
              type="button"
              class="btn btn-sm btn-primary btn-outline"
              :disabled="!editingSub.name.trim() || !editingSub.url.trim() || velaSaving"
              @click="handleSaveSubscription"
            >
              {{ $t('save') }}
            </button>
          </div>
        </div>

        <div
          v-if="subscriptions.length === 0"
          class="border-base-content/10 text-base-content/50 rounded-xl border border-dashed px-3 py-6 text-center text-xs"
        >
          {{ $t('velaEmptySubscriptions') }}
        </div>

        <div
          v-else
          class="settings-grid"
        >
          <div
            v-for="(sub, idx) in subscriptions"
            :key="sub.id"
            class="setting-item gap-2 py-2.5"
          >
            <input
              type="checkbox"
              class="toggle toggle-xs shrink-0"
              :checked="sub.enabled"
              @change="handleToggleSubscription(idx)"
            />
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-1.5">
                <span class="font-medium">{{ sub.name }}</span>
                <span class="badge badge-xs badge-outline">{{ sub.format }}</span>
                <span class="badge badge-xs badge-ghost">
                  {{ sub.rule_mode === 'full_profile' ? $t('velaRuleModeFull') : $t('velaRuleModeNodesOnly') }}
                </span>
              </div>
              <div class="text-base-content/50 truncate font-mono text-[11px]">{{ sub.url }}</div>
              <div
                v-if="sub.last_error"
                class="text-error truncate text-[11px]"
              >
                {{ sub.last_error }}
              </div>
              <div
                v-else-if="sub.last_updated_unix_ms"
                class="text-base-content/50 text-[11px] tabular-nums"
              >
                {{ dayjs(sub.last_updated_unix_ms).format('YYYY-MM-DD HH:mm') }}
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-0.5">
              <button
                type="button"
                class="btn btn-ghost btn-xs btn-square"
                :disabled="refreshingSubId === sub.id"
                @click="handleRefreshOneSub(sub.id)"
              >
                <ArrowPathIcon
                  :class="['h-3.5 w-3.5', refreshingSubId === sub.id && 'animate-spin']"
                />
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-xs btn-square"
                @click="openEditSubscription(idx, sub)"
              >
                <PencilIcon class="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-xs btn-square text-error"
                :disabled="velaSaving"
                @click="handleDeleteSubscription(idx)"
              >
                <TrashIcon class="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      </template>

      <!-- Tab 2: One-Time Import -->
      <template v-else-if="activeTab === 'import'">
        <div class="flex flex-col gap-3">
          <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label class="flex flex-col gap-1 sm:col-span-2">
              <span class="text-xs opacity-70">{{ $t('velaImportUrl') }}</span>
              <input
                v-model="importUrl"
                type="url"
                class="input input-sm w-full font-mono"
                placeholder="https://..."
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaSubFormat') }}</span>
              <SelectInput
                v-model="importFormat"
                class="select select-sm w-full"
                :options="subFormatOptions"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaSubRuleMode') }}</span>
              <SelectInput
                v-model="importRuleMode"
                class="select select-sm w-full"
                :options="ruleModeOptions"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaIncludeRegex') }}</span>
              <input
                v-model="importIncludeRegex"
                type="text"
                class="input input-sm w-full font-mono"
                :placeholder="$t('velaOptional')"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaExcludeRegex') }}</span>
              <input
                v-model="importExcludeRegex"
                type="text"
                class="input input-sm w-full font-mono"
                :placeholder="$t('velaOptional')"
              />
            </label>
          </div>

          <label class="flex flex-col gap-1">
            <span class="text-xs opacity-70">{{ $t('velaImportContent') }}</span>
            <textarea
              v-model="importContent"
              rows="6"
              class="textarea w-full font-mono text-xs"
              placeholder="Clash YAML / sing-box JSON / vless:// / vmess:// / trojan:// / ss:// / Base64"
            ></textarea>
          </label>

          <div class="flex items-center justify-end gap-2">
            <button
              type="button"
              class="btn btn-sm btn-outline"
              :disabled="(!importUrl.trim() && !importContent.trim()) || importing"
              @click="handlePreviewImport"
            >
              <span
                v-if="importing"
                class="loading loading-spinner loading-xs"
              ></span>
              {{ $t('velaPreviewImport') }}
            </button>
            <button
              type="button"
              class="btn btn-sm btn-primary btn-outline"
              :disabled="(!importPreview && !importUrl.trim() && !importContent.trim()) || importing || velaSaving"
              @click="handleApplyImport"
            >
              {{ $t('velaApplyImport') }}
            </button>
          </div>

          <div
            v-if="importPreview"
            class="border-base-content/15 bg-base-200/40 flex flex-col gap-2 rounded-xl border p-3 text-xs"
          >
            <div class="flex flex-wrap items-center gap-2 font-mono">
              <span class="badge badge-sm badge-outline">{{ importPreview.detected_format }}</span>
              <span>{{ importPreview.endpoints.length }} {{ $t('velaEndpointsCount') }}</span>
              <span>{{ importPreview.groups.length }} {{ $t('velaTabGroups') }}</span>
              <span>{{ importPreview.rules.length }} {{ $t('velaTabRules') }}</span>
              <span>{{ importPreview.rule_sets.length }} {{ $t('velaTabRuleSets') }}</span>
            </div>
            <div
              v-if="importPreview.warnings.length"
              class="text-warning flex flex-col gap-1"
            >
              <div
                v-for="(w, i) in importPreview.warnings"
                :key="i"
              >
                {{ w }}
              </div>
            </div>
          </div>
        </div>
      </template>

      <!-- Tab 3: Policy Groups -->
      <template v-else-if="activeTab === 'groups'">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs opacity-70">
            {{ $t('velaDefaultGroup') }}:
            <span class="font-mono font-semibold">{{ velaPolicy.default_group || '-' }}</span>
          </span>
          <button
            type="button"
            class="btn btn-xs btn-outline gap-1"
            @click="openNewGroup"
          >
            <PlusIcon class="h-3.5 w-3.5" />
            {{ $t('velaAddGroup') }}
          </button>
        </div>

        <div
          v-if="editingGroup"
          class="border-base-content/15 bg-base-200/50 flex flex-col gap-3 rounded-xl border p-3"
        >
          <div class="flex items-center justify-between">
            <span class="font-medium">
              {{ editingGroupIndex === null ? $t('velaAddGroup') : $t('velaEditGroup') }}
            </span>
            <button
              type="button"
              class="btn btn-ghost btn-xs btn-circle"
              @click="editingGroup = null"
            >
              <XMarkIcon class="h-4 w-4" />
            </button>
          </div>

          <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('name') }}</span>
              <input
                v-model="editingGroup.name"
                type="text"
                class="input input-sm w-full font-mono"
              />
            </label>
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaGroupKind') }}</span>
              <SelectInput
                v-model="editingGroup.kind"
                class="select select-sm w-full"
                :options="groupKindOptions"
              />
            </label>

            <template v-if="editingGroup.kind !== 'select'">
              <label class="flex flex-col gap-1 sm:col-span-2">
                <span class="text-xs opacity-70">{{ $t('velaProbeUrl') }}</span>
                <input
                  v-model="editingGroup.probe_url"
                  type="url"
                  class="input input-sm w-full font-mono"
                />
              </label>
              <label class="flex flex-col gap-1">
                <span class="text-xs opacity-70">{{ $t('velaProbeIntervalSec') }}</span>
                <input
                  v-model.number="editingGroup.probe_interval_secs"
                  type="number"
                  min="10"
                  class="input input-sm w-full"
                />
              </label>
              <label class="flex flex-col gap-1">
                <span class="text-xs opacity-70">{{ $t('velaLatencyThresholdMs') }}</span>
                <input
                  v-model.number="editingGroup.latency_threshold_ms"
                  type="number"
                  min="0"
                  class="input input-sm w-full"
                />
              </label>
              <label class="flex flex-col gap-1">
                <span class="text-xs opacity-70">{{ $t('daeTolerance') }}</span>
                <input
                  v-model.number="editingGroup.tolerance_ms"
                  type="number"
                  min="0"
                  class="input input-sm w-full"
                />
              </label>
              <label class="flex flex-col gap-1">
                <span class="text-xs opacity-70">{{ $t('velaRegionPriority') }}</span>
                <input
                  v-model="editingGroupRegions"
                  type="text"
                  class="input input-sm w-full font-mono"
                  placeholder="HK, TW, JP"
                />
              </label>
            </template>
          </div>

          <div class="flex flex-col gap-2">
            <div class="flex items-center justify-between">
              <span class="text-xs opacity-70">
                {{ $t('velaGroupCandidates') }} ({{ editingGroup.candidates.length }})
              </span>
              <div class="flex items-center gap-1">
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  @click="selectAllCandidates"
                >
                  {{ $t('velaSelectAll') }}
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  @click="editingGroup.candidates = []"
                >
                  {{ $t('reset') }}
                </button>
              </div>
            </div>

            <div class="border-base-content/10 bg-base-100 max-h-48 overflow-y-auto rounded-lg border p-2">
              <div
                v-for="section in candidateSections"
                :key="section.title"
                class="mb-2 last:mb-0"
              >
                <div class="text-base-content/50 mb-1 text-[11px] font-medium">
                  {{ section.title }}
                </div>
                <div class="flex flex-wrap gap-1.5">
                  <label
                    v-for="cand in section.items"
                    :key="cand.id"
                    class="border-base-content/15 flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs"
                    :class="editingGroup.candidates.includes(cand.id) && 'border-primary bg-primary/10'"
                  >
                    <input
                      type="checkbox"
                      class="checkbox checkbox-xs"
                      :checked="editingGroup.candidates.includes(cand.id)"
                      @change="toggleCandidate(cand.id)"
                    />
                    <span class="truncate">{{ cand.label }}</span>
                  </label>
                </div>
              </div>
            </div>
          </div>

          <div class="flex items-center justify-end gap-2">
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              @click="editingGroup = null"
            >
              {{ $t('cancel') }}
            </button>
            <button
              type="button"
              class="btn btn-sm btn-primary btn-outline"
              :disabled="!editingGroup.name.trim() || velaSaving"
              @click="handleSaveGroup"
            >
              {{ $t('save') }}
            </button>
          </div>
        </div>

        <div class="settings-grid">
          <div
            v-for="(group, idx) in velaPolicy.groups"
            :key="group.name"
            class="setting-item gap-2 py-2.5"
          >
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-1.5">
                <span class="font-mono font-semibold">{{ group.name }}</span>
                <span class="badge badge-xs badge-outline">{{ group.kind }}</span>
                <span
                  v-if="velaPolicy.default_group === group.name"
                  class="badge badge-xs badge-primary badge-outline"
                >
                  {{ $t('velaDefaultGroup') }}
                </span>
              </div>
              <div class="text-base-content/50 text-xs tabular-nums">
                {{ group.candidates.length }} {{ $t('velaGroupCandidates') }}
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-0.5">
              <button
                v-if="velaPolicy.default_group !== group.name"
                type="button"
                class="btn btn-ghost btn-xs"
                :disabled="velaSaving"
                @click="handleSetDefaultGroup(group.name)"
              >
                {{ $t('velaSetDefault') }}
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-xs btn-square"
                @click="openEditGroup(idx, group)"
              >
                <PencilIcon class="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-xs btn-square text-error"
                :disabled="velaSaving || velaPolicy.groups.length <= 1"
                @click="handleDeleteGroup(idx)"
              >
                <TrashIcon class="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      </template>
    </div>
  </DialogWrapper>
</template>

<script setup lang="ts">
import {
  applyImportToPolicy,
  importVelaSubscriptionAPI,
  refreshVelaSourcesAPI,
  type VelaGroupKind,
  type VelaImportResponse,
  type VelaPolicyGroupSpec,
  type VelaProxyPolicyBundle,
  type VelaSubscriptionRuleMode,
  type VelaSubscriptionSourceSpec,
} from '@/api/vela'
import DialogWrapper from '@/components/common/DialogWrapper.vue'
import SegmentedControl, { type SegmentOption } from '@/components/common/SegmentedControl.vue'
import SelectInput, { type SelectOption } from '@/components/common/SelectInput.vue'
import { showNotification } from '@/helper/notification'
import { notifyRequestError } from '@/helper/request-error'
import {
  loadVelaState,
  saveVelaPolicyAndSync,
  syncZashboardFromVela,
  velaNativeEndpoints,
  velaPolicy,
  velaSaving,
} from '@/store/vela'
import {
  ArrowPathIcon,
  PencilIcon,
  PlusIcon,
  TrashIcon,
  XMarkIcon,
} from '@heroicons/vue/24/outline'
import dayjs from 'dayjs'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

type SubsTab = 'subs' | 'import' | 'groups'

const isOpen = defineModel<boolean>()
const props = withDefaults(
  defineProps<{
    initialTab?: SubsTab
  }>(),
  { initialTab: 'subs' },
)

const { t } = useI18n()
const activeTab = ref<SubsTab>(props.initialTab)

const refreshingSubs = ref(false)
const refreshingSubId = ref<string | null>(null)
const editingSub = ref<VelaSubscriptionSourceSpec | null>(null)
const editingSubIndex = ref<number | null>(null)
const editingSubIntervalHours = ref(12)

const importUrl = ref('')
const importContent = ref('')
const importFormat = ref('auto')
const importRuleMode = ref<VelaSubscriptionRuleMode>('nodes_only')
const importIncludeRegex = ref('')
const importExcludeRegex = ref('')
const importing = ref(false)
const importPreview = ref<VelaImportResponse | null>(null)

const editingGroup = ref<VelaPolicyGroupSpec | null>(null)
const editingGroupIndex = ref<number | null>(null)
const editingGroupRegions = ref('')

watch(isOpen, async (open) => {
  if (!open) return
  activeTab.value = props.initialTab
  if (!velaPolicy.value) {
    await loadVelaState().catch((err) => notifyRequestError(err))
  }
})

watch(
  [importUrl, importContent, importFormat, importRuleMode, importIncludeRegex, importExcludeRegex],
  () => {
    importPreview.value = null
  },
)

const clonePolicy = (): VelaProxyPolicyBundle => JSON.parse(JSON.stringify(velaPolicy.value))
const subscriptions = computed(() => velaPolicy.value?.subscriptions ?? [])

const tabOptions = computed<SegmentOption[]>(() => [
  { value: 'subs', label: t('velaTabSubscriptions'), count: subscriptions.value.length },
  { value: 'import', label: t('velaTabImport') },
  { value: 'groups', label: t('velaTabGroups'), count: velaPolicy.value?.groups.length ?? 0 },
])

const subFormatOptions: SelectOption<string>[] = [
  { value: 'auto', label: 'Auto' },
  { value: 'clash', label: 'Clash YAML' },
  { value: 'singbox', label: 'sing-box JSON' },
  { value: 'uri_list', label: 'URI List' },
  { value: 'base64', label: 'Base64' },
]

const ruleModeOptions = computed<SelectOption<VelaSubscriptionRuleMode>[]>(() => [
  { value: 'nodes_only', label: t('velaRuleModeNodesOnly') },
  { value: 'full_profile', label: t('velaRuleModeFull') },
])

const groupKindOptions: SelectOption<VelaGroupKind>[] = [
  { value: 'select', label: 'select' },
  { value: 'url_test', label: 'url_test' },
  { value: 'fallback', label: 'fallback' },
  { value: 'load_balance', label: 'load_balance' },
]

const candidateSections = computed(() => {
  const sections: Array<{ title: string; items: Array<{ id: string; label: string }> }> = []

  if (velaNativeEndpoints.value.length) {
    sections.push({
      title: t('velaNativeExits'),
      items: velaNativeEndpoints.value.map((ep) => ({
        id: ep.id,
        label: ep.region ? `${ep.name} (${ep.region})` : ep.name,
      })),
    })
  }

  const externals = (velaPolicy.value?.endpoints ?? []).filter((e) => e.kind === 'external')
  if (externals.length) {
    sections.push({
      title: t('velaExternalEndpoints'),
      items: externals.map((ep) => ({ id: ep.id, label: ep.name })),
    })
  }

  const otherGroups = (velaPolicy.value?.groups ?? []).filter(
    (g) => g.name !== editingGroup.value?.name,
  )
  if (otherGroups.length) {
    sections.push({
      title: t('velaTabGroups'),
      items: otherGroups.map((g) => ({ id: g.name, label: g.name })),
    })
  }

  sections.push({
    title: t('velaBuiltinTargets'),
    items: [
      { id: 'DIRECT', label: 'DIRECT' },
      { id: 'REJECT', label: 'REJECT' },
      { id: 'MESH', label: 'MESH' },
    ],
  })

  return sections
})

const openNewSubscription = () => {
  editingSubIndex.value = null
  editingSubIntervalHours.value = 12
  editingSub.value = {
    id: `sub-${Date.now()}`,
    name: '',
    url: '',
    format: 'auto',
    rule_mode: 'nodes_only',
    update_interval_secs: 43200,
    include_regex: '',
    exclude_regex: '',
    enabled: true,
  }
}

const openEditSubscription = (idx: number, sub: VelaSubscriptionSourceSpec) => {
  editingSubIndex.value = idx
  editingSubIntervalHours.value = Math.max(1, Math.round((sub.update_interval_secs || 43200) / 3600))
  editingSub.value = {
    ...sub,
    include_regex: sub.include_regex || '',
    exclude_regex: sub.exclude_regex || '',
  }
}

const handleSaveSubscription = async () => {
  if (!velaPolicy.value || !editingSub.value) return
  try {
    const next = clonePolicy()
    const list = next.subscriptions ? [...next.subscriptions] : []
    const spec: VelaSubscriptionSourceSpec = {
      ...editingSub.value,
      name: editingSub.value.name.trim(),
      url: editingSub.value.url.trim(),
      update_interval_secs: Math.max(300, Math.round((editingSubIntervalHours.value || 12) * 3600)),
      include_regex: editingSub.value.include_regex?.trim() || null,
      exclude_regex: editingSub.value.exclude_regex?.trim() || null,
    }
    if (editingSubIndex.value === null) list.push(spec)
    else list.splice(editingSubIndex.value, 1, spec)
    next.subscriptions = list
    await saveVelaPolicyAndSync(next)
    editingSub.value = null
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleToggleSubscription = async (idx: number) => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    const list = next.subscriptions ? [...next.subscriptions] : []
    if (!list[idx]) return
    list[idx].enabled = !list[idx].enabled
    next.subscriptions = list
    await saveVelaPolicyAndSync(next)
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleDeleteSubscription = async (idx: number) => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    const list = next.subscriptions ? [...next.subscriptions] : []
    list.splice(idx, 1)
    next.subscriptions = list
    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleRefreshAllSubs = async () => {
  refreshingSubs.value = true
  try {
    await refreshVelaSourcesAPI({})
    await loadVelaState()
    syncZashboardFromVela()
    showNotification({ content: 'velaRefreshSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  } finally {
    refreshingSubs.value = false
  }
}

const handleRefreshOneSub = async (id: string) => {
  refreshingSubId.value = id
  try {
    await refreshVelaSourcesAPI({ subscription_id: id })
    await loadVelaState()
    syncZashboardFromVela()
    showNotification({ content: 'velaRefreshSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  } finally {
    refreshingSubId.value = null
  }
}

const runImportRequest = async (): Promise<VelaImportResponse> => {
  const { data } = await importVelaSubscriptionAPI({
    url: importUrl.value.trim() || null,
    content: importContent.value.trim() || null,
    format: importFormat.value === 'auto' ? null : importFormat.value,
    include_regex: importIncludeRegex.value.trim() || null,
    exclude_regex: importExcludeRegex.value.trim() || null,
    rule_mode: importRuleMode.value,
  })
  return data
}

const handlePreviewImport = async () => {
  importing.value = true
  try {
    importPreview.value = await runImportRequest()
  } catch (err) {
    notifyRequestError(err)
  } finally {
    importing.value = false
  }
}

const handleApplyImport = async () => {
  if (!velaPolicy.value) return
  importing.value = true
  try {
    const imported = importPreview.value ?? (await runImportRequest())
    const next = applyImportToPolicy(clonePolicy(), imported, importRuleMode.value)
    await saveVelaPolicyAndSync(next)
    importPreview.value = null
    importUrl.value = ''
    importContent.value = ''
    showNotification({ content: 'velaImportApplied', type: 'alert-success' })
    activeTab.value = 'groups'
  } catch (err) {
    notifyRequestError(err)
  } finally {
    importing.value = false
  }
}

const openNewGroup = () => {
  editingGroupIndex.value = null
  editingGroupRegions.value = ''
  editingGroup.value = {
    name: '',
    kind: 'select',
    candidates: [],
    default_target: null,
    probe_url: 'https://www.google.com/generate_204',
    probe_interval_secs: 300,
    latency_threshold_ms: 200,
    tolerance_ms: 0,
    region_priority: [],
  }
}

const openEditGroup = (idx: number, group: VelaPolicyGroupSpec) => {
  editingGroupIndex.value = idx
  editingGroupRegions.value = (group.region_priority || []).join(', ')
  editingGroup.value = JSON.parse(JSON.stringify(group))
}

const toggleCandidate = (id: string) => {
  if (!editingGroup.value) return
  const idx = editingGroup.value.candidates.indexOf(id)
  if (idx >= 0) editingGroup.value.candidates.splice(idx, 1)
  else editingGroup.value.candidates.push(id)
}

const selectAllCandidates = () => {
  if (!editingGroup.value) return
  const all = new Set<string>()
  for (const sec of candidateSections.value) {
    if (sec.title === t('velaBuiltinTargets')) continue
    for (const item of sec.items) all.add(item.id)
  }
  editingGroup.value.candidates = Array.from(all)
}

const cascadeGroupRename = (
  policy: VelaProxyPolicyBundle,
  oldName: string,
  newName: string,
) => {
  if (policy.default_group === oldName) {
    policy.default_group = newName
  }
  if (policy.final_target === oldName) {
    policy.final_target = newName
  }
  const rewriteRules = (rules?: VelaProxyPolicyBundle['rules']) => {
    if (!rules) return
    for (const rule of rules) {
      if (rule.target === oldName) rule.target = newName
    }
  }
  rewriteRules(policy.rules)
  rewriteRules(policy.override_rules)
  if (policy.sub_rules) {
    for (const subList of Object.values(policy.sub_rules)) {
      rewriteRules(subList)
    }
  }
  for (const group of policy.groups) {
    group.candidates = Array.from(
      new Set(group.candidates.map((c) => (c === oldName ? newName : c))),
    )
    if (group.default_target === oldName) {
      group.default_target = newName
    }
  }
  for (const rs of policy.rule_sets) {
    if (rs.download_detour === oldName) rs.download_detour = newName
  }
  for (const sub of policy.subscriptions ?? []) {
    if (sub.download_detour === oldName) sub.download_detour = newName
    if (sub.inject_native_exits_to_groups?.length) {
      sub.inject_native_exits_to_groups = Array.from(
        new Set(sub.inject_native_exits_to_groups.map((g) => (g === oldName ? newName : g))),
      )
    }
  }
  for (const srv of policy.dns.servers) {
    if (srv.detour === oldName) srv.detour = newName
  }
}

const cascadeGroupDelete = (
  policy: VelaProxyPolicyBundle,
  removedName: string,
  fallbackGroup: string,
) => {
  if (policy.default_group === removedName) {
    policy.default_group = fallbackGroup
  }
  if (policy.final_target === removedName) {
    policy.final_target = fallbackGroup
  }
  const rewriteRules = (rules?: VelaProxyPolicyBundle['rules']) => {
    if (!rules) return
    for (const rule of rules) {
      if (rule.target === removedName) rule.target = fallbackGroup
    }
  }
  rewriteRules(policy.rules)
  rewriteRules(policy.override_rules)
  if (policy.sub_rules) {
    for (const subList of Object.values(policy.sub_rules)) {
      rewriteRules(subList)
    }
  }
  for (const group of policy.groups) {
    group.candidates = group.candidates.filter((c) => c !== removedName)
    if (group.default_target === removedName) {
      group.default_target = group.candidates[0] ?? null
    }
  }
  for (const rs of policy.rule_sets) {
    if (rs.download_detour === removedName) rs.download_detour = fallbackGroup
  }
  for (const sub of policy.subscriptions ?? []) {
    if (sub.download_detour === removedName) sub.download_detour = fallbackGroup
    if (sub.inject_native_exits_to_groups?.length) {
      sub.inject_native_exits_to_groups = sub.inject_native_exits_to_groups.filter(
        (g) => g !== removedName,
      )
    }
  }
  for (const srv of policy.dns.servers) {
    if (srv.detour === removedName) srv.detour = fallbackGroup
  }
}

const handleSaveGroup = async () => {
  if (!velaPolicy.value || !editingGroup.value) return
  try {
    const next = clonePolicy()
    const spec: VelaPolicyGroupSpec = {
      ...editingGroup.value,
      name: editingGroup.value.name.trim(),
      region_priority: editingGroupRegions.value
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    }
    if (!spec.name) return

    let renamedFrom: string | null = null
    if (editingGroupIndex.value === null) {
      next.groups.push(spec)
    } else {
      const oldName = next.groups[editingGroupIndex.value]?.name
      next.groups.splice(editingGroupIndex.value, 1, spec)
      if (oldName && oldName !== spec.name) {
        renamedFrom = oldName
        cascadeGroupRename(next, oldName, spec.name)
      }
    }

    await saveVelaPolicyAndSync(
      next,
      renamedFrom
        ? {
            transformSelectedTargets: (targets) => {
              const updated: Record<string, string> = {}
              for (const [key, val] of Object.entries(targets)) {
                const nextKey = key === renamedFrom ? spec.name : key
                const nextVal = val === renamedFrom ? spec.name : val
                updated[nextKey] = nextVal
              }
              return updated
            },
          }
        : undefined,
    )
    editingGroup.value = null
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleSetDefaultGroup = async (name: string) => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    next.default_group = name
    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleDeleteGroup = async (idx: number) => {
  if (!velaPolicy.value || velaPolicy.value.groups.length <= 1) return
  try {
    const next = clonePolicy()
    const [removed] = next.groups.splice(idx, 1)
    if (removed) {
      if (next.default_group === removed.name) {
        next.default_group = next.groups[0]?.name || 'PROXY'
      }
      const fallbackGroup = next.default_group || next.groups[0]?.name || 'PROXY'
      cascadeGroupDelete(next, removed.name, fallbackGroup)
    }
    await saveVelaPolicyAndSync(
      next,
      removed
        ? {
            transformSelectedTargets: (targets) => {
              const updated: Record<string, string> = {}
              for (const [key, val] of Object.entries(targets)) {
                if (key === removed.name || val === removed.name) continue
                updated[key] = val
              }
              return updated
            },
          }
        : undefined,
    )
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}
</script>
