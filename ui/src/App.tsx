import { useEffect, useState } from "react"
import { TooltipProvider } from "@/components/ui/tooltip"
import { EndpointReport } from "@/components/endpoint-report"
import { ScanReport } from "@/components/scan-report"
import { loadReport } from "@/data"
import type { ReportData } from "@/types"

export default function App() {
  const [data, setData] = useState<ReportData | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    loadReport()
      .then((d) => {
        setData(d)
        document.title = d.type === "scan" ? `Qunoq report · ${d.target}` : "Qunoq endpoint check"
      })
      .catch((e: Error) => setError(e.message))
  }, [])
  if (error) return <p className="p-10 text-sm text-muted-foreground">{error}</p>
  if (!data) return null
  return <TooltipProvider>{data.type === "scan" ? <ScanReport data={data} /> : <EndpointReport data={data} />}</TooltipProvider>
}
