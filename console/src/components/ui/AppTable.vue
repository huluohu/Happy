<script setup lang="ts" generic="T extends object">
import { ref } from "vue";
import AppIcon from "./AppIcon.vue";
import { nextSorting, useSortedRows, type Sorting } from "./useSortedRows";

// A table that does not clip: columns have their widths fixed up front, only a
// column marked `truncate` ever shortens its text (with the whole of it on
// hover), and on a phone the text wraps and the columns marked `phone: false`
// step aside. A column named in `sortable` gets a header the reader can sort by.
export interface Column {
  key: string;
  label: string;
  /** A CSS width for the column; a column without one takes what is left. */
  width?: string;
  align?: "start" | "end";
  truncate?: boolean;
  /** false keeps the column off a phone. */
  phone?: boolean;
}

const props = withDefaults(
  defineProps<{
    label: string;
    columns: Column[];
    rows: readonly T[];
    rowKey?: (row: T, index: number) => string | number;
    /** The whole text of a shortened cell, by column. */
    titles?: Partial<Record<string, (row: T) => string>>;
    /** Keys of the columns a reader can sort by. */
    sortable?: string[];
  }>(),
  { rowKey: (_row, index) => index, titles: () => ({}), sortable: () => [] },
);

// The reader's sorting lives with the table; it starts over with each visit.
const sorting = ref<Sorting>([]);
const shown = useSortedRows<T>(
  props.columns.map((column) => column.key),
  () => props.rows,
  sorting,
);
const isSortable = (column: Column) => props.sortable.includes(column.key);
const sortOf = (column: Column): "ascending" | "descending" | "none" => {
  const entry = sorting.value.find((item) => item.id === column.key);
  return entry ? (entry.desc ? "descending" : "ascending") : "none";
};
const sortIcon = (column: Column) =>
  sortOf(column) === "ascending"
    ? "chevronUp"
    : sortOf(column) === "descending"
      ? "chevronDown"
      : "chevronsUpDown";

const keyOf = (row: T, index: number) =>
  props.rowKey ? props.rowKey(row, index) : index;
const text = (row: T, column: Column) =>
  (row as Record<string, unknown>)[column.key];
const title = (row: T, column: Column) =>
  column.truncate
    ? (props.titles[column.key]?.(row) ?? String(text(row, column) ?? ""))
    : undefined;
const cellClass = (column: Column) => [
  column.align === "end" && "text-right",
  column.truncate && "truncate",
  column.phone === false && "phone-hide",
];
</script>

<template>
  <div class="overflow-x-auto">
    <table class="tbl w-full border-collapse table-fixed" :aria-label="label">
      <thead>
        <tr>
          <th
            v-for="column in columns"
            :key="column.key"
            scope="col"
            :style="column.width ? { width: column.width } : undefined"
            :class="cellClass(column)"
            :aria-sort="isSortable(column) ? sortOf(column) : undefined"
          >
            <button
              v-if="isSortable(column)"
              type="button"
              class="sortbtn"
              @click="sorting = nextSorting(sorting, column.key)"
            >
              {{ column.label }}
              <AppIcon
                :name="sortIcon(column)"
                :class="sortOf(column) === 'none' && 'text-faint'"
              />
            </button>
            <template v-else>{{ column.label }}</template>
          </th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="(row, index) in shown" :key="keyOf(row, index)">
          <td
            v-for="column in columns"
            :key="column.key"
            :class="cellClass(column)"
            :title="title(row, column)"
          >
            <slot :name="`cell-${column.key}`" :row="row" :index="index">
              {{ text(row, column) }}
            </slot>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.tbl {
  min-width: 440px;
}
th {
  height: 36px;
  padding: 0 20px;
  text-align: left;
  font-size: 12px;
  font-weight: 500;
  color: var(--muted);
  white-space: nowrap;
}
td {
  height: 48px;
  padding: 0 20px;
  border-top: 1px solid var(--hair);
  vertical-align: middle;
  white-space: nowrap;
}
tr:focus-within td {
  background: color-mix(in srgb, var(--selected) 55%, transparent);
}
.sortbtn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  margin: 0 -6px;
  padding: 2px 6px;
  border-radius: 6px;
  cursor: pointer;
  color: inherit;
}
.sortbtn:hover {
  background: var(--raised);
  color: var(--ink);
}
@container page (max-width: 560px) {
  .tbl {
    min-width: 0;
  }
  th,
  td {
    padding: 0 12px;
    height: auto;
    padding-top: 10px;
    padding-bottom: 10px;
  }
  td {
    white-space: normal;
    overflow-wrap: anywhere;
  }
  td.truncate {
    overflow: visible;
    text-overflow: clip;
  }
  .phone-hide {
    display: none;
  }
}
</style>
