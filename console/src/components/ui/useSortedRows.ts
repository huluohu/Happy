import {
  createColumnHelper,
  getCoreRowModel,
  getSortedRowModel,
  useVueTable,
  type SortingState,
} from "@tanstack/vue-table";
import { computed, type Ref } from "vue";

/** Which column the reader sorted by; the first entry sorts, later ones break ties. */
export type Sorting = SortingState;

/**
 * The rows in the order the reader asked for, on TanStack Table's sorting.
 * The table itself is drawn elsewhere: this only decides which row comes next.
 */
export function useSortedRows<T extends object>(
  columnKeys: string[],
  rows: () => readonly T[],
  sorting: Ref<Sorting>,
) {
  const helper = createColumnHelper<Record<string, unknown>>();
  const table = useVueTable({
    get data() {
      return [...(rows() ?? [])] as Record<string, unknown>[];
    },
    columns: columnKeys.map((key) =>
      helper.accessor((row) => row[key], { id: key }),
    ),
    state: {
      get sorting() {
        return sorting.value;
      },
    },
    onSortingChange(change) {
      sorting.value =
        typeof change === "function" ? change(sorting.value) : change;
    },
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });
  // useVueTable answers with the table itself; its state is a ref it keeps, merged with ours.
  return computed<T[]>(() =>
    table.getRowModel().rows.map((row) => row.original as T),
  );
}

/** One press on a column: ascending, then descending, then the order the page gave. */
export function nextSorting(sorting: Sorting, key: string): Sorting {
  const current = sorting.find((entry) => entry.id === key);
  if (!current) return [{ id: key, desc: false }];
  return current.desc ? [] : [{ id: key, desc: true }];
}
