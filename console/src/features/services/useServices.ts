import { useQuery } from "@tanstack/vue-query";
import { fetchServices } from "./model";

/**
 * The configuration with how each service is doing. Pages that show a status
 * table read it again every half minute, so a listener that stopped is
 * noticed without a reload.
 */
export function useServices() {
  return useQuery({
    queryKey: ["services"],
    queryFn: fetchServices,
    refetchInterval: 30_000,
    retry: false,
  });
}
