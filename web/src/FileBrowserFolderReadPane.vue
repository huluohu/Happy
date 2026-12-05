<script setup lang="ts">
import { computed } from "vue";
import { folderReadCopy } from "./file-browser-folders-locales.ts";
import type { FolderReadState } from "./file-browser-folders-model.ts";
import type { Locale } from "./preferences.ts";

const props = defineProps<{ state: FolderReadState; locale: Locale }>();
const copy = computed(() => folderReadCopy[props.locale]);
</script>

<template>
  <section v-if="state.status !== 'hidden'">
    <p role="status" aria-live="polite" aria-atomic="true">
      {{ copy[state.status] }}
    </p>
    <template v-if="state.status === 'ready'">
      <h3>
        <bdi class="technical-wrap">{{ state.view.folder.name }}</bdi>
      </h3>
      <p>
        {{ copy.revision }}:
        <span data-folder-revision>{{ state.view.folder.revision }}</span>
      </p>
      <p v-if="state.view.files.length === 0">{{ copy.empty }}</p>
      <div v-else class="table-scroll" tabindex="0" :aria-label="copy.name">
        <table>
          <thead>
            <tr>
              <th scope="col">{{ copy.name }}</th>
              <th scope="col">{{ copy.bytes }}</th>
              <th scope="col">{{ copy.revision }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="file in state.view.files" :key="file.id">
              <th scope="row">
                <bdi class="technical-wrap">{{ file.name }}</bdi>
              </th>
              <td>{{ file.bytes }}</td>
              <td>{{ file.revision }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </section>
</template>
