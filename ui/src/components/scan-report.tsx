import { Fragment, useMemo, useState } from "react"
import {
  ArrowRightIcon,
  BoxIcon,
  ChevronRightIcon,
  CircleCheckIcon,
  ClockIcon,
  FileCodeIcon,
  FolderIcon,
  KeyRoundIcon,
  SearchIcon,
  ShieldCheckIcon,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Separator } from "@/components/ui/separator"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { Footer, GradeRing, Header, MetaItem, SEVERITY_ORDER, SeverityDot, SeverityLabel, formatDate } from "@/components/common"
import { cn } from "@/lib/utils"
import type { Finding, ScanData } from "@/types"

const PAGE = 50
const n = (x: number) => x.toLocaleString()
const plural = (x: number, one: string, many = `${one}s`) => `${n(x)} ${x === 1 ? one : many}`

export function ScanReport({ data }: { data: ScanData }) {
  const kindIcon = data.targetKind === "container image" ? BoxIcon : data.targetKind === "file" ? FileCodeIcon : FolderIcon
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-8 px-5 py-8 sm:px-8 sm:py-10">
      <Header
        eyebrow="Post-quantum readiness report"
        title={data.image ? `${data.target} (${data.image})` : data.target}
        meta={
          <>
            <MetaItem icon={kindIcon}>
              <span className="capitalize">{data.targetKind}</span>
            </MetaItem>
            <MetaItem icon={FileCodeIcon}>{plural(data.filesScanned, "file")} scanned</MetaItem>
            <MetaItem icon={KeyRoundIcon}>{plural(data.assets, "crypto asset")}</MetaItem>
            <MetaItem icon={ClockIcon}>{formatDate(data.generatedAt)}</MetaItem>
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-5">
        <GradeCard data={data} />
        <BreakdownCard data={data} />
      </div>

      {data.topFixes.length > 0 && <WinsCard data={data} />}

      <Tabs defaultValue="findings" className="gap-4">
        <TabsList>
          <TabsTrigger value="findings" className="px-3">
            Findings <CountBadge value={data.findings.length} />
          </TabsTrigger>
          <TabsTrigger value="inventory" className="px-3">
            Inventory <CountBadge value={data.inventory.length} />
          </TabsTrigger>
          {data.suppressed.length > 0 && (
            <TabsTrigger value="accepted" className="px-3">
              Accepted <CountBadge value={data.suppressed.length} />
            </TabsTrigger>
          )}
        </TabsList>
        <TabsContent value="findings">
          <FindingsTable findings={data.findings} />
        </TabsContent>
        <TabsContent value="inventory">
          <InventoryTable data={data} />
        </TabsContent>
        {data.suppressed.length > 0 && (
          <TabsContent value="accepted">
            <AcceptedTable findings={data.suppressed} />
          </TabsContent>
        )}
      </Tabs>

      <Footer version={data.version} generatedAt={data.generatedAt} />
    </div>
  )
}

function CountBadge({ value }: { value: number }) {
  return (
    <Badge variant="secondary" className="ml-1 h-5 min-w-5 rounded-full px-1.5 tabular-nums">
      {value}
    </Badge>
  )
}

function GateBadge({ gate }: { gate: ScanData["gate"] }) {
  const policy =
    gate.failOn === "never"
      ? "No fail threshold is set. Use --fail-on or a qunoq.toml policy to gate builds."
      : `Fails on ${gate.failOn} or above${gate.allPaths ? "" : " in first-party code"}${gate.policy ? ` (${gate.policy})` : ""}.`
  const badge =
    gate.failOn === "never" ? (
      <Badge variant="outline">Report only</Badge>
    ) : gate.failed ? (
      <Badge variant="destructive">Policy failed · {n(gate.blocking)} blocking</Badge>
    ) : (
      <Badge variant="outline" className="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400">
        Policy passed
      </Badge>
    )
  return (
    <Tooltip>
      <TooltipTrigger render={<span className="cursor-default">{badge}</span>} />
      <TooltipContent className="max-w-xs">{policy}</TooltipContent>
    </Tooltip>
  )
}

function GradeCard({ data }: { data: ScanData }) {
  return (
    <Card className="lg:col-span-2">
      <CardContent className="flex h-full items-center gap-6">
        <GradeRing grade={data.grade} score={data.score} />
        <div className="flex flex-col gap-2">
          <div>
            <div className="text-3xl font-semibold tracking-tight tabular-nums">
              {data.score}
              <span className="text-base font-normal text-muted-foreground"> / 100</span>
            </div>
            <div className="text-sm text-muted-foreground">Quantum readiness</div>
          </div>
          <div>
            <GateBadge gate={data.gate} />
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

const POSTURE_SEGMENTS = [
  { key: "vulnerable", label: "Quantum-vulnerable", className: "bg-red-500" },
  { key: "investigate", label: "Review", className: "bg-amber-400" },
  { key: "pqc", label: "Post-quantum", className: "bg-sky-500" },
  { key: "safe", label: "Quantum-safe", className: "bg-emerald-500" },
] as const

function BreakdownCard({ data }: { data: ScanData }) {
  const total = POSTURE_SEGMENTS.reduce((s, p) => s + data.posture[p.key], 0)
  return (
    <Card className="lg:col-span-3">
      <CardContent className="flex flex-col gap-6">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          {SEVERITY_ORDER.map((s) => (
            <div key={s} className="flex flex-col gap-1">
              <span className="flex items-center gap-2 text-sm text-muted-foreground capitalize">
                <SeverityDot severity={s} />
                {s}
              </span>
              <span className={cn("text-2xl font-semibold tabular-nums", data.counts[s as keyof typeof data.counts] === 0 && "text-muted-foreground/60")}>
                {n(data.counts[s as keyof typeof data.counts])}
              </span>
            </div>
          ))}
        </div>
        <div className="flex flex-col gap-2.5">
          <div className="flex h-2 w-full overflow-hidden rounded-full bg-muted">
            {total > 0 &&
              POSTURE_SEGMENTS.map((p) =>
                data.posture[p.key] > 0 ? (
                  <div key={p.key} className={p.className} style={{ width: `${(data.posture[p.key] / total) * 100}%` }} />
                ) : null,
              )}
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {POSTURE_SEGMENTS.map((p) => (
              <span key={p.key} className="inline-flex items-center gap-1.5">
                <span className={cn("size-2 rounded-full", p.className)} />
                {p.label} <span className="text-foreground tabular-nums">{n(data.posture[p.key])}</span>
              </span>
            ))}
          </div>
          {data.nonSource > 0 && (
            <p className="text-xs text-muted-foreground">
              {plural(data.nonSource, "finding")} in tests, examples or vendored code count for a quarter in the grade.
            </p>
          )}
        </div>
      </CardContent>
    </Card>
  )
}

function WinsCard({ data }: { data: ScanData }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Biggest wins</CardTitle>
        <CardDescription>The score you would reach by replacing each algorithm everywhere.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {data.topFixes.map((f) => (
          <div key={f.algorithm} className="grid grid-cols-[minmax(0,10rem)_1fr_auto] items-center gap-4 text-sm sm:grid-cols-[14rem_1fr_auto]">
            <div className="truncate">
              Replace <span className="font-medium">{f.algorithm}</span>
              <div className="text-xs text-muted-foreground">{plural(f.findings, "finding")}</div>
            </div>
            <div className="relative h-2 rounded-full bg-muted">
              <div className="absolute inset-y-0 left-0 rounded-full bg-foreground/15" style={{ width: `${f.scoreAfter}%` }} />
              <div className="absolute inset-y-0 left-0 rounded-full bg-foreground" style={{ width: `${data.score}%` }} />
            </div>
            <div className="flex items-center gap-1.5 text-sm tabular-nums">
              <span className="text-muted-foreground">{data.score}</span>
              <ArrowRightIcon className="size-3.5 text-muted-foreground" />
              <span className="font-medium">{f.scoreAfter}</span>
              <span className="text-xs text-emerald-600 dark:text-emerald-400">+{f.lift}</span>
            </div>
          </div>
        ))}
      </CardContent>
    </Card>
  )
}

function postureText(p: string) {
  return p === "Investigate" ? "Broken today" : p === "Vulnerable" ? "Quantum-vulnerable" : p === "PQC" ? "Post-quantum" : p
}

function location(f: Finding) {
  return f.line ? `${f.path}:${f.line}` : f.path
}

function FindingsTable({ findings }: { findings: Finding[] }) {
  const [query, setQuery] = useState("")
  const present = SEVERITY_ORDER.filter((s) => findings.some((f) => f.severity === s))
  const [severities, setSeverities] = useState<string[]>(present)
  const [sourceOnly, setSourceOnly] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const [limit, setLimit] = useState(PAGE)

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return findings.filter(
      (f) =>
        severities.includes(f.severity === "info" ? "low" : f.severity) &&
        (!sourceOnly || f.pathKind === "source") &&
        (!q || `${f.algorithm} ${f.path} ${f.purpose} ${f.ruleId} ${f.recommendation}`.toLowerCase().includes(q)),
    )
  }, [findings, query, severities, sourceOnly])
  const shown = rows.slice(0, limit)

  if (findings.length === 0) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center gap-3 py-12 text-center">
          <ShieldCheckIcon className="size-8 text-emerald-500" />
          <div className="font-medium">No quantum-vulnerable or broken cryptography found</div>
          <p className="max-w-md text-sm text-muted-foreground">
            The inventory tab lists every crypto asset the scan saw, including quantum-safe and post-quantum ones.
          </p>
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="relative sm:max-w-xs sm:flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search algorithm, path, rule…" className="pl-8" aria-label="Search findings" />
        </div>
        <ToggleGroup multiple value={severities} onValueChange={(v) => setSeverities(v as string[])} variant="outline" size="sm" spacing={0}>
          {present.map((s) => (
            <ToggleGroupItem key={s} value={s} aria-label={`Show ${s}`} className="gap-1.5 capitalize">
              <SeverityDot severity={s} />
              {s}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <label className="flex items-center gap-2 text-sm text-muted-foreground select-none">
          <Checkbox checked={sourceOnly} onCheckedChange={(v) => setSourceOnly(v)} />
          First-party code only
        </label>
        <span className="text-sm text-muted-foreground sm:ml-auto">
          {rows.length === findings.length ? plural(findings.length, "finding") : `${n(rows.length)} of ${n(findings.length)}`}
        </span>
      </div>

      <div className="overflow-hidden rounded-xl border">
        <Table className="table-fixed">
          <TableHeader>
            <TableRow className="bg-muted/40 hover:bg-muted/40">
              <TableHead className="w-8" />
              <TableHead className="w-9 sm:w-28">
                <span className="sr-only sm:not-sr-only">Severity</span>
              </TableHead>
              <TableHead className="sm:w-[22%]">Algorithm</TableHead>
              <TableHead className="hidden w-[18%] md:table-cell">Use</TableHead>
              <TableHead className="hidden sm:table-cell">Location</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((f) => {
              const isOpen = open === f.id
              return (
                <Fragment key={f.id}>
                  <TableRow
                    className="cursor-pointer"
                    data-state={isOpen ? "selected" : undefined}
                    onClick={() => setOpen(isOpen ? null : f.id)}
                    aria-expanded={isOpen}
                  >
                    <TableCell className="pr-0">
                      <ChevronRightIcon className={cn("size-4 text-muted-foreground transition-transform", isOpen && "rotate-90")} />
                    </TableCell>
                    <TableCell>
                      <span className="hidden sm:inline">
                        <SeverityLabel severity={f.severity} />
                      </span>
                      <SeverityDot severity={f.severity} className="sm:hidden" />
                      <span className="sr-only sm:hidden">{f.severity}</span>
                    </TableCell>
                    <TableCell>
                      <div className="truncate font-medium">{f.algorithm}</div>
                      <div className="hidden truncate text-xs text-muted-foreground sm:block">{postureText(f.posture)}</div>
                      <div className="truncate font-mono text-xs text-muted-foreground sm:hidden">{location(f)}</div>
                    </TableCell>
                    <TableCell className="hidden truncate text-muted-foreground md:table-cell">{f.purpose}</TableCell>
                    <TableCell className="hidden sm:table-cell">
                      <div className="flex items-center gap-2">
                        <span className="truncate font-mono text-xs" title={location(f)}>
                          {location(f)}
                        </span>
                        {f.pathKind !== "source" && (
                          <Badge variant="outline" className="shrink-0 text-[10px] font-normal text-muted-foreground capitalize">
                            {f.pathKind}
                          </Badge>
                        )}
                        {f.blocking && (
                          <Badge variant="destructive" className="shrink-0 text-[10px]">
                            Blocks build
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                  {isOpen && (
                    <TableRow className="hover:bg-transparent">
                      <TableCell colSpan={5} className="bg-muted/20 p-0 whitespace-normal">
                        <FindingDetail f={f} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              )
            })}
            {rows.length === 0 && (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={5} className="py-10 text-center text-sm text-muted-foreground">
                  No findings match these filters.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      {rows.length > shown.length && (
        <div className="flex justify-center">
          <Button variant="outline" size="sm" onClick={() => setLimit(limit + PAGE)}>
            Show {n(Math.min(PAGE, rows.length - shown.length))} more
            <span className="text-muted-foreground">· {n(rows.length - shown.length)} hidden</span>
          </Button>
        </div>
      )}
    </div>
  )
}

function FindingDetail({ f }: { f: Finding }) {
  const lines = f.snippet ? f.snippet.replace(/\n$/, "").split("\n") : []
  return (
    <div className="flex flex-col gap-4 px-5 py-4 sm:pl-14">
      <div className="flex flex-col gap-1">
        <div className="text-xs font-medium tracking-wide text-muted-foreground uppercase">What to do</div>
        <p className="max-w-3xl text-sm leading-relaxed">{f.recommendation || "Review this use of cryptography."}</p>
      </div>
      {lines.length > 0 && (
        <pre className="max-w-full overflow-x-auto rounded-lg border bg-background p-3 font-mono text-xs leading-relaxed">
          {lines.map((l, i) => {
            const num = f.snippetStart + i
            return (
              <div key={i} className={cn("flex gap-4", num === f.line && "-mx-3 bg-amber-500/10 px-3")}>
                <span className="w-8 shrink-0 text-right text-muted-foreground select-none">{num}</span>
                <span className="whitespace-pre">{l}</span>
              </div>
            )
          })}
        </pre>
      )}
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <span>Rule</span>
        <Badge variant="secondary" className="font-mono text-[11px] font-normal">
          {f.ruleId}
        </Badge>
        <Separator orientation="vertical" className="h-3" />
        <span>{f.family}</span>
        {f.reason && (
          <>
            <Separator orientation="vertical" className="h-3" />
            <span>Accepted: {f.reason}</span>
          </>
        )}
      </div>
    </div>
  )
}

const POSTURE_BADGE: Record<string, { label: string; className: string }> = {
  Vulnerable: { label: "Quantum-vulnerable", className: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400" },
  Investigate: { label: "Review", className: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400" },
  PQC: { label: "Post-quantum", className: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400" },
  Safe: { label: "Quantum-safe", className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400" },
}

function InventoryTable({ data }: { data: ScanData }) {
  if (data.inventory.length === 0) {
    return <p className="py-10 text-center text-sm text-muted-foreground">No cryptography was found.</p>
  }
  return (
    <div className="overflow-hidden rounded-xl border">
      <Table>
        <TableHeader>
          <TableRow className="bg-muted/40 hover:bg-muted/40">
            <TableHead>Algorithm</TableHead>
            <TableHead className="hidden sm:table-cell">Family</TableHead>
            <TableHead>Posture</TableHead>
            <TableHead className="hidden md:table-cell">Typical use</TableHead>
            <TableHead className="text-right">Uses</TableHead>
            <TableHead className="text-right">Files</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {data.inventory.map((r) => {
            const p = POSTURE_BADGE[r.posture] ?? { label: r.posture, className: "" }
            return (
              <TableRow key={r.algorithm}>
                <TableCell className="font-medium">{r.algorithm}</TableCell>
                <TableCell className="hidden text-muted-foreground sm:table-cell">{r.family}</TableCell>
                <TableCell>
                  <Badge variant="outline" className={cn("font-normal", p.className)}>
                    {p.label}
                  </Badge>
                </TableCell>
                <TableCell className="hidden text-muted-foreground md:table-cell">{r.purpose}</TableCell>
                <TableCell className="text-right tabular-nums">{n(r.count)}</TableCell>
                <TableCell className="text-right tabular-nums">{n(r.files)}</TableCell>
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
    </div>
  )
}

function AcceptedTable({ findings }: { findings: Finding[] }) {
  return (
    <div className="flex flex-col gap-3">
      <p className="flex items-center gap-2 text-sm text-muted-foreground">
        <CircleCheckIcon className="size-4" />
        Accepted in the policy file. These do not count toward the grade or fail the build.
      </p>
      <div className="overflow-hidden rounded-xl border">
        <Table>
          <TableHeader>
            <TableRow className="bg-muted/40 hover:bg-muted/40">
              <TableHead className="w-28">Severity</TableHead>
              <TableHead>Algorithm</TableHead>
              <TableHead>Location</TableHead>
              <TableHead>Reason</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {findings.map((f) => (
              <TableRow key={f.id}>
                <TableCell>
                  <SeverityLabel severity={f.severity} />
                </TableCell>
                <TableCell className="font-medium">{f.algorithm}</TableCell>
                <TableCell className="font-mono text-xs">{location(f)}</TableCell>
                <TableCell className="whitespace-normal text-muted-foreground">{f.reason}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  )
}
