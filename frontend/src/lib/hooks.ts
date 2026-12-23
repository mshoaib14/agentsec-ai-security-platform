"use client";

import { useMutation, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { api } from "./api";

type Method = "POST" | "PUT" | "PATCH" | "DELETE";

/** A GET that re-renders when the data changes. */
type Interval<T> = number | false | undefined | ((data: T | undefined) => number | false | undefined);

export function useApi<T>(path: string | null, query?: Record<string, string | number | undefined | null>, interval?: Interval<T>) {
  return useQuery({
    queryKey: [path, query] as QueryKey,
    queryFn: () => api<T>(path as string, { query }),
    enabled: path !== null,
    refetchInterval: typeof interval === "function" ? (q) => interval(q.state.data as T | undefined) : interval,
  });
}

/** A change that refreshes every listed query when it succeeds. */
export function useAction<In, Out = unknown>(method: Method, path: string, invalidate: string[] = []) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (body: In) => api<Out>(path, { method, body }),
    onSuccess: () =>
      Promise.all(invalidate.map((prefix) => client.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith(prefix) }))),
  });
}
