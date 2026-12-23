import { useQuery } from "@tanstack/vue-query";
import { fetchOverview } from "./model";

export const overviewKey = ["overview"] as const;

/**
 * The overview's data, shared by every place that shows it: the page and the
 * top bar ask once. Read again every half minute while a page stays open.
 */
export function useOverview() {
  return useQuery({
    queryKey: overviewKey,
    queryFn: fetchOverview,
    refetchInterval: 30_000,
    retry: false,
  });
}
