import { fetchJSON } from "./utils";

export async function search(params: SearchParams, signal?: AbortSignal) {
  const query = new URLSearchParams(params).toString();
  return fetchJSON<AuditPage>(`/api/audit?${query}`, { signal });
}
