<template>
  <DialogWrapper
    v-model="isOpen"
    :title="$t('velaRulesManager')"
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

      <!-- Tab 1: Rules & Presets -->
      <template v-else-if="activeTab === 'rules'">
        <div class="settings-grid">
          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaPresetMode') }}</div>
            <div class="flex items-center gap-2">
              <SelectInput
                v-model="selectedPreset"
                class="select select-sm min-w-36"
                :options="presetOptions"
              />
              <button
                type="button"
                class="btn btn-sm btn-outline"
                :disabled="velaSaving"
                @click="handleApplyPreset"
              >
                {{ $t('velaApplyPreset') }}
              </button>
            </div>
          </div>

          <div class="setting-item">
            <div class="setting-item-label">{{ $t('velaFinalTarget') }}</div>
            <SelectInput
              :model-value="velaPolicy.final_target || velaPolicy.default_group || 'DIRECT'"
              class="select select-sm min-w-36"
              :options="targetOptions"
              @update:model-value="handleFinalTargetChange"
            />
          </div>
        </div>

        <!-- Inline Rule Editor -->
        <div
          v-if="editingRule"
          class="border-base-content/15 bg-base-200/50 flex flex-col gap-3 rounded-xl border p-3"
        >
          <div class="flex items-center justify-between">
            <span class="font-medium">
              {{ editingRule.index === null ? $t('velaAddRule') : $t('velaEditRule') }}
            </span>
            <button
              type="button"
              class="btn btn-ghost btn-xs btn-circle"
              @click="editingRule = null"
            >
              <XMarkIcon class="h-4 w-4" />
            </button>
          </div>

          <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaRuleLayer') }}</span>
              <SelectInput
                v-model="editingRule.layer"
                class="select select-sm w-full"
                :options="layerOptions"
              />
            </label>

            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaRuleMatchType') }}</span>
              <SelectInput
                v-model="editingRule.matchType"
                class="select select-sm w-full"
                :options="matchTypeOptions"
              />
            </label>

            <label
              v-if="editingRule.matchType !== 'ip_is_private'"
              class="flex flex-col gap-1 sm:col-span-2"
            >
              <span class="text-xs opacity-70">{{ $t('velaRuleMatchValue') }}</span>
              <textarea
                v-if="editingRule.matchType === 'domain_regex'"
                v-model="editingRule.matchValue"
                rows="2"
                class="textarea textarea-sm w-full font-mono"
                :placeholder="matchValuePlaceholder"
              ></textarea>
              <input
                v-else
                v-model="editingRule.matchValue"
                type="text"
                class="input input-sm w-full font-mono"
                :placeholder="matchValuePlaceholder"
              />
            </label>

            <label class="flex flex-col gap-1">
              <span class="text-xs opacity-70">{{ $t('velaRuleAction') }}</span>
              <SelectInput
                v-model="editingRule.action"
                class="select select-sm w-full"
                :options="actionOptions"
              />
            </label>

            <label
              v-if="editingRule.action === 'route'"
              class="flex flex-col gap-1"
            >
              <span class="text-xs opacity-70">{{ $t('velaRuleTarget') }}</span>
              <SelectInput
                v-model="editingRule.target"
                class="select select-sm w-full"
                :options="targetOptions"
              />
            </label>

            <label class="flex flex-col gap-1 sm:col-span-2">
              <span class="text-xs opacity-70">{{ $t('velaRuleName') }}</span>
              <input
                v-model="editingRule.name"
                type="text"
                class="input input-sm w-full"
                :placeholder="$t('velaOptional')"
              />
            </label>
          </div>

          <div class="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div class="flex items-center gap-4">
              <label class="flex cursor-pointer items-center gap-2 text-xs">
                <input
                  v-model="editingRule.noResolve"
                  type="checkbox"
                  class="checkbox checkbox-xs"
                />
                <span>no-resolve</span>
              </label>
              <label class="flex cursor-pointer items-center gap-2 text-xs">
                <input
                  v-model="editingRule.invert"
                  type="checkbox"
                  class="checkbox checkbox-xs"
                />
                <span>{{ $t('velaInvertMatch') }}</span>
              </label>
            </div>
            <div class="flex items-center gap-2">
              <button
                type="button"
                class="btn btn-sm btn-ghost"
                @click="editingRule = null"
              >
                {{ $t('cancel') }}
              </button>
              <button
                type="button"
                class="btn btn-sm btn-primary btn-outline"
                :disabled="velaSaving"
                @click="handleSaveRule"
              >
                {{ $t('save') }}
              </button>
            </div>
          </div>
        </div>

        <!-- Override Rules -->
        <div class="flex flex-col gap-2">
          <div class="flex items-center justify-between">
            <div class="settings-section-label my-0">
              {{ $t('velaOverrideRules') }} ({{ velaPolicy.override_rules.length }})
            </div>
            <button
              type="button"
              class="btn btn-xs btn-outline gap-1"
              @click="openNewRule('override')"
            >
              <PlusIcon class="h-3.5 w-3.5" />
              {{ $t('velaAddRule') }}
            </button>
          </div>

          <div
            v-if="velaPolicy.override_rules.length === 0"
            class="border-base-content/10 text-base-content/50 rounded-xl border border-dashed px-3 py-4 text-center text-xs"
          >
            {{ $t('velaEmptyOverrideRules') }}
          </div>
          <div
            v-else
            class="settings-grid"
          >
            <div
              v-for="(rule, idx) in velaPolicy.override_rules"
              :key="rule.id || `ov-${idx}`"
              class="setting-item gap-2"
            >
              <input
                type="checkbox"
                class="toggle toggle-xs shrink-0"
                :checked="rule.enabled"
                @change="toggleRuleEnabled('override', idx)"
              />
              <div class="min-w-0 flex-1">
                <div class="truncate font-mono text-xs">{{ describeVelaRule(rule) }}</div>
                <div
                  v-if="rule.name"
                  class="text-base-content/50 truncate text-[11px]"
                >
                  {{ rule.name }}
                </div>
              </div>
              <span class="badge badge-sm badge-outline shrink-0 font-mono">
                {{ formatRuleOutcome(rule) }}
              </span>
              <div class="flex shrink-0 items-center gap-0.5">
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square"
                  :disabled="idx === 0 || velaSaving"
                  @click="moveRule('override', idx, -1)"
                >
                  <ArrowUpIcon class="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square"
                  :disabled="idx === velaPolicy.override_rules.length - 1 || velaSaving"
                  @click="moveRule('override', idx, 1)"
                >
                  <ArrowDownIcon class="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square"
                  @click="openEditRule('override', idx, rule)"
                >
                  <PencilIcon class="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square text-error"
                  :disabled="velaSaving"
                  @click="deleteRule('override', idx)"
                >
                  <TrashIcon class="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- Main Rules -->
        <div class="flex flex-col gap-2">
          <div class="flex items-center justify-between">
            <div class="settings-section-label my-0">
              {{ $t('velaMainRules') }} ({{ velaPolicy.rules.length }})
            </div>
            <button
              type="button"
              class="btn btn-xs btn-outline gap-1"
              @click="openNewRule('main')"
            >
              <PlusIcon class="h-3.5 w-3.5" />
              {{ $t('velaAddRule') }}
            </button>
          </div>

          <div
            v-if="velaPolicy.rules.length === 0"
            class="border-base-content/10 text-base-content/50 rounded-xl border border-dashed px-3 py-4 text-center text-xs"
          >
            {{ $t('velaEmptyMainRules') }}
          </div>
          <div
            v-else
            class="settings-grid"
          >
            <div
              v-for="(rule, idx) in velaPolicy.rules"
              :key="rule.id || `rule-${idx}`"
              class="setting-item gap-2"
            >
              <input
                type="checkbox"
                class="toggle toggle-xs shrink-0"
                :checked="rule.enabled"
                @change="toggleRuleEnabled('main', idx)"
              />
              <div class="min-w-0 flex-1">
                <div class="truncate font-mono text-xs">{{ describeVelaRule(rule) }}</div>
                <div
                  v-if="rule.name"
                  class="text-base-content/50 truncate text-[11px]"
                >
                  {{ rule.name }}
                </div>
              </div>
              <span class="badge badge-sm badge-outline shrink-0 font-mono">
                {{ formatRuleOutcome(rule) }}
              </span>
              <div class="flex shrink-0 items-center gap-0.5">
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square"
                  :disabled="idx === 0 || velaSaving"
                  @click="moveRule('main', idx, -1)"
                >
                  <ArrowUpIcon class="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square"
                  :disabled="idx === velaPolicy.rules.length - 1 || velaSaving"
                  @click="moveRule('main', idx, 1)"
                >
                  <ArrowDownIcon class="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square"
                  @click="openEditRule('main', idx, rule)"
                >
                  <PencilIcon class="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square text-error"
                  :disabled="velaSaving"
                  @click="deleteRule('main', idx)"
                >
                  <TrashIcon class="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>
        </div>
      </template>

      <!-- Tab 2: Paste Rules -->
      <template v-else-if="activeTab === 'paste'">
        <div class="flex flex-col gap-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="text-xs opacity-70">{{ $t('velaPasteRulesHint') }}</span>
            <SelectInput
              v-model="pasteTargetLayer"
              class="select select-sm min-w-36"
              :options="layerOptions"
            />
          </div>
          <textarea
            v-model="pasteText"
            rows="10"
            class="textarea w-full font-mono text-xs"
            placeholder="DOMAIN-SUFFIX,google.com,PROXY&#10;IP-CIDR,10.0.0.0/8,DIRECT,no-resolve&#10;RULE-SET,geosite-cn,DIRECT"
          ></textarea>
          <div class="flex items-center justify-end gap-2">
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              :disabled="!pasteText.trim() || parsing"
              @click="pasteText = ''"
            >
              {{ $t('reset') }}
            </button>
            <button
              type="button"
              class="btn btn-sm btn-primary btn-outline"
              :disabled="!pasteText.trim() || parsing || velaSaving"
              @click="handleParseAndAppend"
            >
              <span
                v-if="parsing"
                class="loading loading-spinner loading-xs"
              ></span>
              {{ $t('velaParseAndAppend') }}
            </button>
          </div>
          <div
            v-if="pasteWarnings.length"
            class="bg-warning/10 text-warning rounded-lg p-3 text-xs"
          >
            <div
              v-for="(w, i) in pasteWarnings"
              :key="i"
            >
              {{ w }}
            </div>
          </div>
        </div>
      </template>

      <!-- Tab 3: Match Tester -->
      <template v-else-if="activeTab === 'test'">
        <div class="flex flex-col gap-3">
          <div class="grid grid-cols-1 gap-2 sm:grid-cols-6">
            <input
              v-model="testTargetInput"
              type="text"
              class="input input-sm sm:col-span-3 font-mono"
              :placeholder="$t('velaTestTargetPlaceholder')"
              @keydown.enter="handleRunTest"
            />
            <SelectInput
              v-model="testProto"
              class="select select-sm sm:col-span-1"
              :options="[
                { value: 'tcp', label: 'TCP' },
                { value: 'udp', label: 'UDP' },
              ]"
            />
            <input
              v-model="testPort"
              type="number"
              min="1"
              max="65535"
              class="input input-sm sm:col-span-1 font-mono"
              placeholder="443"
              @keydown.enter="handleRunTest"
            />
            <button
              type="button"
              class="btn btn-sm btn-primary btn-outline sm:col-span-1"
              :disabled="!testTargetInput.trim() || testing"
              @click="handleRunTest"
            >
              <span
                v-if="testing"
                class="loading loading-spinner loading-xs"
              ></span>
              <PlayIcon
                v-else
                class="h-4 w-4"
              />
              {{ $t('velaTestRun') }}
            </button>
          </div>

          <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              v-model="testSrcIp"
              type="text"
              class="input input-sm font-mono"
              :placeholder="$t('velaTestSrcIpPlaceholder')"
            />
            <input
              v-model="testProcess"
              type="text"
              class="input input-sm font-mono"
              :placeholder="$t('velaTestProcessPlaceholder')"
            />
          </div>

          <div
            v-if="testResult"
            class="border-base-content/15 bg-base-200/40 flex flex-col gap-2.5 rounded-xl border p-3.5"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span class="text-xs opacity-65">{{ $t('velaTestDecision') }}</span>
                <span class="badge badge-primary badge-outline font-mono">
                  {{ testResult.decision }}
                </span>
              </div>
              <span class="text-xs opacity-70 font-mono">
                {{ testResult.matched_rule }}
              </span>
            </div>

            <div
              v-if="testResult.group_chain.length"
              class="flex flex-wrap items-center gap-1.5 text-xs"
            >
              <span class="opacity-65">{{ $t('velaTestChain') }}:</span>
              <span
                v-for="(node, i) in testResult.group_chain"
                :key="i"
                class="badge badge-sm badge-ghost font-mono"
              >
                {{ node }}
              </span>
            </div>

            <div
              v-if="testResult.outbound_name"
              class="flex flex-wrap items-center gap-2 text-xs"
            >
              <span class="opacity-65">{{ $t('velaTestOutbound') }}:</span>
              <span class="font-mono font-medium">{{ testResult.outbound_name }}</span>
              <span
                v-if="testResult.outbound_kind"
                class="badge badge-xs badge-outline"
              >
                {{ testResult.outbound_kind }}
              </span>
            </div>

            <div
              v-if="testResult.missing_rulesets.length"
              class="bg-warning/10 flex flex-wrap items-center justify-between gap-2 rounded-lg p-2.5 text-xs"
            >
              <div class="flex flex-wrap items-center gap-1.5">
                <span class="text-warning font-medium">{{ $t('velaMissingRuleSets') }}:</span>
                <span
                  v-for="tag in testResult.missing_rulesets"
                  :key="tag"
                  class="badge badge-xs badge-warning badge-outline font-mono"
                >
                  {{ tag }}
                </span>
              </div>
              <button
                type="button"
                class="btn btn-xs btn-warning btn-outline"
                :disabled="fetchingMissing"
                @click="handleFetchMissingRuleSets"
              >
                <span
                  v-if="fetchingMissing"
                  class="loading loading-spinner loading-xs"
                ></span>
                {{ $t('velaFetchMissingRuleSets') }}
              </button>
            </div>
          </div>
        </div>
      </template>

      <!-- Tab 4: Rule Sets -->
      <template v-else-if="activeTab === 'rulesets'">
        <div class="flex flex-col gap-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <button
                type="button"
                class="btn btn-xs btn-outline gap-1"
                :disabled="velaSaving"
                @click="handleEnsureBuiltinRuleSets"
              >
                <PlusIcon class="h-3.5 w-3.5" />
                {{ $t('velaEnsureBuiltinRuleSets') }}
              </button>
              <button
                type="button"
                class="btn btn-xs btn-outline gap-1"
                :disabled="refreshingAll"
                @click="handleRefreshAllRuleSets"
              >
                <ArrowPathIcon :class="['h-3.5 w-3.5', refreshingAll && 'animate-spin']" />
                {{ $t('velaRefreshAll') }}
              </button>
            </div>
            <button
              type="button"
              class="btn btn-xs btn-outline gap-1"
              @click="showAddRuleSet = !showAddRuleSet"
            >
              <PlusIcon class="h-3.5 w-3.5" />
              {{ $t('velaAddRuleSet') }}
            </button>
          </div>

          <div
            v-if="showAddRuleSet"
            class="border-base-content/15 bg-base-200/50 grid grid-cols-1 gap-2 rounded-xl border p-3 sm:grid-cols-2"
          >
            <input
              v-model="newRuleSet.tag"
              type="text"
              class="input input-sm font-mono"
              placeholder="tag (e.g. geosite-cn)"
            />
            <SelectInput
              v-model="newRuleSet.format"
              class="select select-sm"
              :options="ruleSetFormatOptions"
            />
            <input
              v-model="newRuleSet.url"
              type="url"
              class="input input-sm sm:col-span-2 font-mono"
              placeholder="https://..."
            />
            <div class="flex items-center gap-2">
              <span class="text-xs opacity-70">{{ $t('velaUpdateIntervalHours') }}</span>
              <input
                v-model.number="newRuleSetIntervalHours"
                type="number"
                min="1"
                max="720"
                class="input input-sm w-24 text-center"
              />
            </div>
            <div class="flex items-center justify-end gap-2">
              <button
                type="button"
                class="btn btn-sm btn-ghost"
                @click="showAddRuleSet = false"
              >
                {{ $t('cancel') }}
              </button>
              <button
                type="button"
                class="btn btn-sm btn-primary btn-outline"
                :disabled="!newRuleSet.tag.trim() || velaSaving"
                @click="handleAddRuleSet"
              >
                {{ $t('save') }}
              </button>
            </div>
          </div>

          <div
            v-if="velaPolicy.rule_sets.length === 0"
            class="border-base-content/10 text-base-content/50 rounded-xl border border-dashed px-3 py-6 text-center text-xs"
          >
            {{ $t('velaEmptyRuleSets') }}
          </div>

          <div
            v-else
            class="settings-grid"
          >
            <div
              v-for="(rs, idx) in velaPolicy.rule_sets"
              :key="rs.tag"
              class="setting-item gap-2 py-2.5"
            >
              <div class="min-w-0 flex-1">
                <div class="flex flex-wrap items-center gap-1.5">
                  <span class="font-mono text-xs font-semibold">{{ rs.tag }}</span>
                  <span class="badge badge-xs badge-outline">{{ rs.format }}</span>
                  <span class="text-base-content/50 text-[11px]">
                    {{ formatDuration(rs.update_interval_secs) }}
                  </span>
                </div>
                <div
                  v-if="rs.url"
                  class="text-base-content/50 truncate font-mono text-[11px]"
                >
                  {{ rs.url }}
                </div>
                <div
                  v-if="cacheByTag.get(rs.tag)"
                  class="text-base-content/60 mt-0.5 flex flex-wrap items-center gap-2 text-[11px] tabular-nums"
                >
                  <span>{{ prettyBytes(cacheByTag.get(rs.tag)!.byte_len) }}</span>
                  <span>
                    {{ cacheByTag.get(rs.tag)!.domain_count }}D /
                    {{ cacheByTag.get(rs.tag)!.ip_cidr_count }}IP
                  </span>
                  <span>{{ formatTimestamp(cacheByTag.get(rs.tag)!.updated_unix_ms) }}</span>
                </div>
              </div>
              <div class="flex shrink-0 items-center gap-1">
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square"
                  :disabled="refreshingTag === rs.tag"
                  @click="handleRefreshOneRuleSet(rs)"
                >
                  <ArrowPathIcon
                    :class="['h-3.5 w-3.5', refreshingTag === rs.tag && 'animate-spin']"
                  />
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs btn-square text-error"
                  :disabled="velaSaving"
                  @click="handleDeleteRuleSet(idx)"
                >
                  <TrashIcon class="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>
        </div>
      </template>
    </div>
  </DialogWrapper>
</template>

<script setup lang="ts">
import {
  applyPresetToPolicy,
  BUILTIN_RULE_SETS,
  describeVelaRule,
  fetchVelaRuleSetCacheAPI,
  mergeRuleSets,
  parseTestTarget,
  parseVelaRulesAPI,
  refreshVelaRuleSetCacheAPI,
  refreshVelaSourcesAPI,
  testVelaRuleAPI,
  type VelaPresetMode,
  type VelaProxyPolicyBundle,
  type VelaRuleAction,
  type VelaRuleSetFormat,
  type VelaRuleSetSpec,
  type VelaRuleSpec,
  type VelaTestRuleResponse,
} from '@/api/vela'
import DialogWrapper from '@/components/common/DialogWrapper.vue'
import SegmentedControl, { type SegmentOption } from '@/components/common/SegmentedControl.vue'
import SelectInput, { type SelectOption } from '@/components/common/SelectInput.vue'
import { showNotification } from '@/helper/notification'
import { notifyRequestError } from '@/helper/request-error'
import {
  loadVelaState,
  saveVelaPolicyAndSync,
  velaCacheItems,
  velaNativeEndpoints,
  velaPolicy,
  velaSaving,
} from '@/store/vela'
import {
  ArrowDownIcon,
  ArrowPathIcon,
  ArrowUpIcon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  TrashIcon,
  XMarkIcon,
} from '@heroicons/vue/24/outline'
import dayjs from 'dayjs'
import prettyBytes from 'pretty-bytes'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

type RulesTab = 'rules' | 'paste' | 'test' | 'rulesets'
type RuleLayer = 'override' | 'main'
type RuleMatchType =
  | 'rule_set'
  | 'domain_suffix'
  | 'domain'
  | 'domain_keyword'
  | 'domain_regex'
  | 'ip_cidr'
  | 'src_ip_cidr'
  | 'dst_port'
  | 'ip_is_private'
  | 'process_name'
  | 'network'

interface RuleEditorState {
  layer: RuleLayer
  originalLayer: RuleLayer
  index: number | null
  originalRule: VelaRuleSpec | null
  initialMatchType: RuleMatchType | null
  hasOriginalMatcher: boolean
  id: string
  name: string
  enabled: boolean
  matchType: RuleMatchType
  matchValue: string
  action: VelaRuleAction
  target: string
  noResolve: boolean
  invert: boolean
}

const isOpen = defineModel<boolean>()
const props = withDefaults(
  defineProps<{
    initialTab?: RulesTab
  }>(),
  { initialTab: 'rules' },
)

const { t } = useI18n()
const activeTab = ref<RulesTab>(props.initialTab)
const selectedPreset = ref<VelaPresetMode>('bypass_cn')
const editingRule = ref<RuleEditorState | null>(null)

const pasteText = ref('')
const pasteTargetLayer = ref<RuleLayer>('override')
const pasteWarnings = ref<string[]>([])
const parsing = ref(false)

const testTargetInput = ref('')
const testProto = ref<'tcp' | 'udp'>('tcp')
const testPort = ref('443')
const testSrcIp = ref('')
const testProcess = ref('')
const testing = ref(false)
const fetchingMissing = ref(false)
const testResult = ref<VelaTestRuleResponse | null>(null)

const showAddRuleSet = ref(false)
const refreshingAll = ref(false)
const refreshingTag = ref<string | null>(null)
const newRuleSetIntervalHours = ref(24)
const newRuleSet = ref<{ tag: string; format: VelaRuleSetFormat; url: string }>({
  tag: '',
  format: 'srs_binary',
  url: '',
})

watch(isOpen, async (open) => {
  if (!open) return
  activeTab.value = props.initialTab
  if (!velaPolicy.value) {
    await loadVelaState().catch((err) => notifyRequestError(err))
  }
  if (velaPolicy.value?.preset_mode) {
    selectedPreset.value = velaPolicy.value.preset_mode
  }
})

const clonePolicy = (): VelaProxyPolicyBundle => JSON.parse(JSON.stringify(velaPolicy.value))

const tabOptions = computed<SegmentOption[]>(() => [
  {
    value: 'rules',
    label: t('velaTabRules'),
    count: (velaPolicy.value?.override_rules.length ?? 0) + (velaPolicy.value?.rules.length ?? 0),
  },
  { value: 'paste', label: t('velaTabPaste') },
  { value: 'test', label: t('velaTabMatchTest') },
  {
    value: 'rulesets',
    label: t('velaTabRuleSets'),
    count: velaPolicy.value?.rule_sets.length ?? 0,
  },
])

const presetOptions = computed<SelectOption<VelaPresetMode>[]>(() => [
  { value: 'bypass_cn', label: t('velaPresetBypassCn') },
  { value: 'gfw_list', label: t('velaPresetGfwList') },
  { value: 'global', label: t('velaPresetGlobal') },
  { value: 'mesh_only', label: t('velaPresetMeshOnly') },
  { value: 'custom', label: t('velaPresetCustom') },
])

const layerOptions = computed<SelectOption<RuleLayer>[]>(() => [
  { value: 'override', label: t('velaOverrideRules') },
  { value: 'main', label: t('velaMainRules') },
])

const matchTypeOptions: SelectOption<RuleMatchType>[] = [
  { value: 'rule_set', label: 'RULE-SET' },
  { value: 'domain_suffix', label: 'DOMAIN-SUFFIX' },
  { value: 'domain', label: 'DOMAIN' },
  { value: 'domain_keyword', label: 'DOMAIN-KEYWORD' },
  { value: 'domain_regex', label: 'DOMAIN-REGEX' },
  { value: 'ip_cidr', label: 'IP-CIDR' },
  { value: 'src_ip_cidr', label: 'SRC-IP-CIDR' },
  { value: 'dst_port', label: 'DST-PORT' },
  { value: 'ip_is_private', label: 'IP-IS-PRIVATE' },
  { value: 'process_name', label: 'PROCESS-NAME' },
  { value: 'network', label: 'NETWORK' },
]

const BASE_ACTION_OPTIONS: SelectOption<VelaRuleAction>[] = [
  { value: 'route', label: 'route' },
  { value: 'reject', label: 'reject' },
  { value: 'reject_drop', label: 'reject_drop' },
  { value: 'sniff', label: 'sniff' },
  { value: 'resolve', label: 'resolve' },
  { value: 'hijack_dns', label: 'hijack_dns' },
]

const actionOptions = computed<SelectOption<VelaRuleAction>[]>(() => {
  const opts = [...BASE_ACTION_OPTIONS]
  const currentAction = editingRule.value?.action
  const originalAction = editingRule.value?.originalRule?.action
  for (const extra of [originalAction, currentAction]) {
    if (extra && !opts.some((opt) => opt.value === extra)) {
      opts.push({ value: extra, label: extra })
    }
  }
  return opts
})

const ruleSetFormatOptions: SelectOption<VelaRuleSetFormat>[] = [
  { value: 'srs_binary', label: 'SRS Binary (.srs)' },
  { value: 'plain_domain', label: 'Plain Domain' },
  { value: 'plain_ip_cidr', label: 'Plain IP-CIDR' },
  { value: 'plain_classical', label: 'Plain Classical' },
  { value: 'clash_yaml_domain', label: 'Clash YAML Domain' },
  { value: 'clash_yaml_ip_cidr', label: 'Clash YAML IP-CIDR' },
  { value: 'clash_yaml_classical', label: 'Clash YAML Classical' },
]

const targetOptions = computed<SelectOption<string>[]>(() => {
  const opts: SelectOption<string>[] = [
    { value: 'DIRECT', label: 'DIRECT', group: t('velaBuiltinTargets') },
    { value: 'REJECT', label: 'REJECT', group: t('velaBuiltinTargets') },
    { value: 'MESH', label: 'MESH', group: t('velaBuiltinTargets') },
  ]
  for (const g of velaPolicy.value?.groups ?? []) {
    opts.push({ value: g.name, label: g.name, group: t('velaTabGroups') })
  }
  for (const ep of velaNativeEndpoints.value) {
    opts.push({
      value: ep.id,
      label: `${ep.name}${ep.region ? ` (${ep.region})` : ''}`,
      group: t('velaNativeExits'),
    })
  }
  for (const ep of velaPolicy.value?.endpoints ?? []) {
    if (ep.kind === 'external') {
      opts.push({ value: ep.id, label: ep.name, group: t('velaExternalEndpoints') })
    }
  }
  return opts
})

const matchValuePlaceholder = computed(() => {
  switch (editingRule.value?.matchType) {
    case 'rule_set':
      return 'geosite-cn, geoip-cn'
    case 'ip_cidr':
    case 'src_ip_cidr':
      return '10.0.0.0/8, fd00::/8'
    case 'dst_port':
      return '80, 443, 8000-8080'
    case 'network':
      return 'tcp, udp'
    case 'process_name':
      return 'curl, firefox'
    case 'domain_regex':
      return '^.*\\.example\\.com$'
    default:
      return 'example.com, google.com'
  }
})

const cacheByTag = computed(() => {
  const m = new Map<string, (typeof velaCacheItems.value)[number]>()
  for (const item of velaCacheItems.value) m.set(item.tag, item)
  return m
})

const formatRuleOutcome = (rule: VelaRuleSpec) => {
  if (rule.action && rule.action !== 'route') return rule.action.toUpperCase()
  return rule.target || 'DIRECT'
}

const formatDuration = (secs: number) => {
  if (!secs || secs <= 0) return '0s'
  if (secs % 86400 === 0) return `${secs / 86400}d`
  if (secs % 3600 === 0) return `${secs / 3600}h`
  if (secs % 60 === 0) return `${secs / 60}m`
  return `${secs}s`
}

const formatTimestamp = (ms: number) => {
  if (!ms) return '-'
  return dayjs(ms).format('MM-DD HH:mm')
}

const handleApplyPreset = async () => {
  if (!velaPolicy.value) return
  try {
    const next = applyPresetToPolicy(clonePolicy(), selectedPreset.value)
    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleFinalTargetChange = async (target: string) => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    next.final_target = target
    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const openNewRule = (layer: RuleLayer) => {
  const defaultTarget = velaPolicy.value?.default_group || velaPolicy.value?.groups[0]?.name || 'DIRECT'
  editingRule.value = {
    layer,
    originalLayer: layer,
    index: null,
    originalRule: null,
    initialMatchType: null,
    hasOriginalMatcher: false,
    id: `rule-${Date.now()}`,
    name: '',
    enabled: true,
    matchType: 'domain_suffix',
    matchValue: '',
    action: 'route',
    target: defaultTarget,
    noResolve: false,
    invert: false,
  }
}

const openEditRule = (layer: RuleLayer, index: number, rule: VelaRuleSpec) => {
  let matchType: RuleMatchType = 'domain_suffix'
  let matchValue = ''
  let initialMatchType: RuleMatchType | null = null
  if (rule.rule_set?.length) {
    matchType = 'rule_set'
    initialMatchType = 'rule_set'
    matchValue = rule.rule_set.join(', ')
  } else if (rule.domain_suffix?.length) {
    matchType = 'domain_suffix'
    initialMatchType = 'domain_suffix'
    matchValue = rule.domain_suffix.join(', ')
  } else if (rule.domain?.length) {
    matchType = 'domain'
    initialMatchType = 'domain'
    matchValue = rule.domain.join(', ')
  } else if (rule.domain_keyword?.length) {
    matchType = 'domain_keyword'
    initialMatchType = 'domain_keyword'
    matchValue = rule.domain_keyword.join(', ')
  } else if (rule.domain_regex?.length) {
    matchType = 'domain_regex'
    initialMatchType = 'domain_regex'
    matchValue = rule.domain_regex.join('\n')
  } else if (rule.ip_cidr?.length) {
    matchType = 'ip_cidr'
    initialMatchType = 'ip_cidr'
    matchValue = rule.ip_cidr.join(', ')
  } else if (rule.src_ip_cidr?.length) {
    matchType = 'src_ip_cidr'
    initialMatchType = 'src_ip_cidr'
    matchValue = rule.src_ip_cidr.join(', ')
  } else if (rule.dst_port?.length) {
    matchType = 'dst_port'
    initialMatchType = 'dst_port'
    matchValue = rule.dst_port.join(', ')
  } else if (rule.ip_is_private === true) {
    matchType = 'ip_is_private'
    initialMatchType = 'ip_is_private'
  } else if (rule.process_name?.length) {
    matchType = 'process_name'
    initialMatchType = 'process_name'
    matchValue = rule.process_name.join(', ')
  } else if (rule.network?.length) {
    matchType = 'network'
    initialMatchType = 'network'
    matchValue = rule.network.join(', ')
  }

  editingRule.value = {
    layer,
    originalLayer: layer,
    index,
    originalRule: JSON.parse(JSON.stringify(rule)),
    initialMatchType,
    hasOriginalMatcher: initialMatchType !== null,
    id: rule.id || `rule-${Date.now()}`,
    name: rule.name || '',
    enabled: rule.enabled,
    matchType,
    matchValue,
    action: rule.action || 'route',
    target: rule.target || 'DIRECT',
    noResolve: !!rule.no_resolve,
    invert: !!rule.invert,
  }
}

const buildRuleSpecFromEditor = (ed: RuleEditorState): VelaRuleSpec => {
  const vals =
    ed.matchType === 'domain_regex'
      ? ed.matchValue
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean)
      : ed.matchValue
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)

  const spec: VelaRuleSpec = ed.originalRule
    ? JSON.parse(JSON.stringify(ed.originalRule))
    : {
        id: ed.id,
        name: '',
        enabled: true,
        target: 'DIRECT',
      }

  spec.id = ed.id
  spec.name = ed.name.trim()
  spec.enabled = ed.enabled
  spec.action = ed.action

  if (ed.action === 'route') {
    spec.target = ed.target
  } else if (ed.action === 'reject' || ed.action === 'reject_drop') {
    spec.target = 'REJECT'
  } else if (ed.action === 'sub_rule' || ed.action === 'route_options') {
    spec.target = ed.originalRule?.target ?? ed.target ?? ''
  } else {
    spec.target = 'DIRECT'
  }

  if (ed.noResolve) spec.no_resolve = true
  else delete spec.no_resolve

  if (ed.invert) spec.invert = true
  else delete spec.invert

  if (ed.initialMatchType && ed.initialMatchType !== ed.matchType) {
    delete spec[ed.initialMatchType]
  }

  if (ed.matchType === 'ip_is_private') {
    spec.ip_is_private = true
  } else if (vals.length) {
    spec[ed.matchType] = vals
  } else if (ed.initialMatchType === ed.matchType) {
    delete spec[ed.matchType]
  }

  return spec
}

const handleSaveRule = async () => {
  if (!velaPolicy.value || !editingRule.value) return
  const ed = editingRule.value
  const hasPreservedOtherMatchers =
    !!ed.originalRule &&
    (!!ed.originalRule.condition ||
      !!ed.originalRule.inbound?.length ||
      !!ed.originalRule.app_package?.length)
  if (ed.matchType !== 'ip_is_private' && !ed.matchValue.trim() && !hasPreservedOtherMatchers) {
    showNotification({ content: 'velaRuleValueRequired', type: 'alert-warning' })
    return
  }
  try {
    const next = clonePolicy()
    const spec = buildRuleSpecFromEditor(ed)
    const oldList = ed.originalLayer === 'override' ? next.override_rules : next.rules
    const targetList = ed.layer === 'override' ? next.override_rules : next.rules

    if (ed.index === null) {
      targetList.push(spec)
    } else if (ed.originalLayer === ed.layer) {
      targetList.splice(ed.index, 1, spec)
    } else {
      oldList.splice(ed.index, 1)
      targetList.push(spec)
    }

    await saveVelaPolicyAndSync(next)
    editingRule.value = null
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const toggleRuleEnabled = async (layer: RuleLayer, idx: number) => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    const list = layer === 'override' ? next.override_rules : next.rules
    if (!list[idx]) return
    list[idx].enabled = !list[idx].enabled
    await saveVelaPolicyAndSync(next)
  } catch (err) {
    notifyRequestError(err)
  }
}

const moveRule = async (layer: RuleLayer, idx: number, delta: -1 | 1) => {
  if (!velaPolicy.value) return
  const next = clonePolicy()
  const list = layer === 'override' ? next.override_rules : next.rules
  const targetIdx = idx + delta
  if (targetIdx < 0 || targetIdx >= list.length) return
  const [item] = list.splice(idx, 1)
  list.splice(targetIdx, 0, item)
  try {
    await saveVelaPolicyAndSync(next)
  } catch (err) {
    notifyRequestError(err)
  }
}

const deleteRule = async (layer: RuleLayer, idx: number) => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    const list = layer === 'override' ? next.override_rules : next.rules
    list.splice(idx, 1)
    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleParseAndAppend = async () => {
  if (!velaPolicy.value || !pasteText.value.trim()) return
  parsing.value = true
  pasteWarnings.value = []
  try {
    const { data } = await parseVelaRulesAPI(pasteText.value)
    pasteWarnings.value = data.warnings || []
    if (!data.rules.length) {
      showNotification({ content: 'velaNoRulesParsed', type: 'alert-warning' })
      return
    }
    const next = clonePolicy()
    next.rule_sets = mergeRuleSets(next.rule_sets, data.rule_sets || [])
    if (pasteTargetLayer.value === 'override') {
      next.override_rules.push(...data.rules)
    } else {
      next.rules.push(...data.rules)
    }
    await saveVelaPolicyAndSync(next)
    pasteText.value = ''
    showNotification({
      content: 'velaRulesAppended',
      params: { count: String(data.rules.length) },
      type: 'alert-success',
    })
    activeTab.value = 'rules'
  } catch (err) {
    notifyRequestError(err)
  } finally {
    parsing.value = false
  }
}

const handleRunTest = async () => {
  if (!velaPolicy.value || !testTargetInput.value.trim()) return
  testing.value = true
  try {
    const parsed = parseTestTarget(testTargetInput.value, testPort.value)
    const { data } = await testVelaRuleAPI({
      policy: clonePolicy(),
      domain: parsed.domain,
      dst_ip: parsed.dst_ip,
      dst_port: parsed.dst_port,
      proto: testProto.value,
      src_ip: testSrcIp.value.trim() || null,
      process_name: testProcess.value.trim() || null,
    })
    testResult.value = data
  } catch (err) {
    notifyRequestError(err)
  } finally {
    testing.value = false
  }
}

const handleFetchMissingRuleSets = async () => {
  if (!velaPolicy.value || !testResult.value?.missing_rulesets.length) return
  fetchingMissing.value = true
  try {
    const missing = new Set(testResult.value.missing_rulesets)
    const specs = velaPolicy.value.rule_sets.filter((r) => missing.has(r.tag))
    await Promise.all(specs.map((spec) => refreshVelaRuleSetCacheAPI(spec)))
    const { data } = await fetchVelaRuleSetCacheAPI()
    velaCacheItems.value = data.items ?? []
    await handleRunTest()
  } catch (err) {
    notifyRequestError(err)
  } finally {
    fetchingMissing.value = false
  }
}

const handleEnsureBuiltinRuleSets = async () => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    next.rule_sets = mergeRuleSets(next.rule_sets, BUILTIN_RULE_SETS)
    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleRefreshAllRuleSets = async () => {
  refreshingAll.value = true
  try {
    await refreshVelaSourcesAPI({})
    await loadVelaState()
    showNotification({ content: 'velaRefreshSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  } finally {
    refreshingAll.value = false
  }
}

const handleRefreshOneRuleSet = async (spec: VelaRuleSetSpec) => {
  refreshingTag.value = spec.tag
  try {
    await refreshVelaRuleSetCacheAPI(spec)
    const { data } = await fetchVelaRuleSetCacheAPI()
    velaCacheItems.value = data.items ?? []
    showNotification({ content: 'velaRefreshSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  } finally {
    refreshingTag.value = null
  }
}

const handleAddRuleSet = async () => {
  if (!velaPolicy.value || !newRuleSet.value.tag.trim()) return
  try {
    const next = clonePolicy()
    const tag = newRuleSet.value.tag.trim()
    const spec: VelaRuleSetSpec = {
      tag,
      format: newRuleSet.value.format,
      url: newRuleSet.value.url.trim() || null,
      update_interval_secs: Math.max(60, Math.round((newRuleSetIntervalHours.value || 24) * 3600)),
      enabled: true,
    }
    const existingIdx = next.rule_sets.findIndex((r) => r.tag === tag)
    if (existingIdx >= 0) next.rule_sets.splice(existingIdx, 1, spec)
    else next.rule_sets.push(spec)
    await saveVelaPolicyAndSync(next)
    newRuleSet.value = { tag: '', format: 'srs_binary', url: '' }
    showAddRuleSet.value = false
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}

const handleDeleteRuleSet = async (idx: number) => {
  if (!velaPolicy.value) return
  try {
    const next = clonePolicy()
    next.rule_sets.splice(idx, 1)
    await saveVelaPolicyAndSync(next)
    showNotification({ content: 'velaSavedSuccess', type: 'alert-success' })
  } catch (err) {
    notifyRequestError(err)
  }
}
</script>
