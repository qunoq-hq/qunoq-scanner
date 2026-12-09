import type { ReportData } from "@/types"

/**
 * The CLI replaces the placeholder in index.html with the report JSON. During `npm run dev` the placeholder is
 * still there, so a sample from public/ is loaded instead (?sample=endpoints for the endpoint view).
 */
export async function loadReport(): Promise<ReportData> {
  const el = document.getElementById("qunoq-data")
  const raw = el?.textContent?.trim() ?? ""
  // The placeholder starts with "__"; real data is a JSON object.
  if (raw.startsWith("{")) {
    return JSON.parse(raw) as ReportData
  }
  if (import.meta.env.DEV) {
    // ?sample=endpoints, ?sample=clean, ... picks public/sample-<name>.json
    const which = (new URLSearchParams(location.search).get("sample") ?? "scan").replace(/[^a-z0-9-]/gi, "")
    const res = await fetch(`/sample-${which}.json`)
    return (await res.json()) as ReportData
  }
  throw new Error("This report has no data.")
}
