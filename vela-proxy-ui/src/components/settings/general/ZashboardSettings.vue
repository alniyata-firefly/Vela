<template>
  <div class="relative flex flex-col text-sm">
    <div class="flex items-center gap-2 px-1">
      <div class="flex items-baseline gap-2">
        <span class="text-lg font-semibold">Vela</span>
        <span class="text-xs font-normal opacity-50">
          zashboard {{ zashboardVersion }}
          <span v-if="commitId">{{ commitId }}</span>
        </span>
      </div>
    </div>

    <StyleSettings />
    <GeneralSettings />
  </div>
</template>

<script setup lang="ts">
import { zashboardVersion } from '@/assembly/version'
import GeneralSettings from './GeneralSettings.vue'
import StyleSettings from './StyleSettings.vue'

const commitId = __COMMIT_ID__
</script>
