import { Fragment, useMemo, useRef, useState } from "react"
import {
  ArrowRightIcon,
  CheckIcon,
  CopyIcon,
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
import { Card, CardContent } from "@/components/ui/card"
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
  const [tab, setTab] = useState("findings")
  const [query, setQuery] = useState("")
  const findingsRef = useRef<HTMLDivElement>(null)

  // A "Fix first" row opens the findings for that algorithm.
  const showAlgorithm = (algorithm: string) => {
    setTab("findings")
    setQuery(algorithm)
    findingsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" })
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-5 py-8 sm:px-8 sm:py-10">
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

      <SummaryCard data={data} onPick={showAlgorithm} />

      <div ref={findingsRef} className="scroll-mt-6">
        <Tabs value={tab} onValueChange={(v) => setTab(v as string)} className="gap-4">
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
            <FindingsTable findings={data.findings} query={query} setQuery={setQuery} cryptoSeen={data.assets > 0} />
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
      </div>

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
  if (gate.failOn === "never") return null
  const policy = `Fails on ${gate.failOn} or above${gate.allPaths ? "" : " in first-party code"}${gate.policy ? ` (${gate.policy})` : ""}.`
  const badge = gate.failed ? (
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

const isShipped = (f: Finding) => f.pathKind !== "test"

/** Severity counts for the code that ships (tests are not graded). */
function shippedCounts(findings: Finding[]) {
  const c = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of findings) if (isShipped(f)) c[f.severity === "info" ? "low" : f.severity]++
  return c
}

/** One plain sentence that says what the grade means. Same wording as the terminal. */
function verdict(c: ReturnType<typeof shippedCounts>, score: number) {
  if (c.critical + c.high + c.medium + c.low === 0) return "Nothing to fix in the code you ship."
  if (c.critical + c.high > 0) return "Your code relies on cryptography a quantum computer can break."
  // An F made of many medium findings is not "some" cryptography to plan for.
  if (score < 40) return "Quantum-vulnerable or weak cryptography in many places."
  if (c.medium > 0) return "Some quantum-vulnerable or weak cryptography to plan for."
  return "Only minor issues to review."
}

function SummaryCard({ data, onPick }: { data: ScanData; onPick: (algorithm: string) => void }) {
  const c = shippedCounts(data.findings)
  const tests = data.findings.length - data.findings.filter(isShipped).length
  const counts = SEVERITY_ORDER.filter((s) => c[s as keyof typeof c] > 0)
  return (
    <Card className="gap-0 py-0">
      <div className="grid lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
        <div className="flex items-start gap-4 p-5 sm:items-center sm:gap-5 sm:p-6">
          <span className="sm:hidden">
            <GradeRing grade={data.grade} score={data.score} size={64} />
          </span>
          <span className="hidden sm:block">
            <GradeRing grade={data.grade} score={data.score} />
          </span>
          <div className="flex min-w-0 flex-col gap-2">
            <div className="flex items-baseline gap-2">
              <span className="text-3xl font-semibold tracking-tight tabular-nums">{data.score}</span>
              <span className="text-sm text-muted-foreground">/ 100 quantum readiness</span>
            </div>
            <p className="text-base font-medium text-balance">{verdict(c, data.score)}</p>
            {(counts.length > 0 || tests > 0) && (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
                {counts.map((s) => (
                  <span key={s} className="inline-flex items-center gap-1.5">
                    <SeverityDot severity={s} />
                    <span className="text-foreground tabular-nums">{n(c[s as keyof typeof c])}</span> {s}
                  </span>
                ))}
                {tests > 0 && (
                  <Tooltip>
                    <TooltipTrigger render={<span className="cursor-default underline decoration-dotted underline-offset-4" />}>
                      {n(tests)} in tests, not graded
                    </TooltipTrigger>
                    <TooltipContent className="max-w-xs">
                      Test keys and fixtures don't ship, so they don't affect the grade. Vendored code counts for a quarter.
                    </TooltipContent>
                  </Tooltip>
                )}
              </div>
            )}
            <div className="empty:hidden">
              <GateBadge gate={data.gate} />
            </div>
          </div>
        </div>

        {data.topFixes.length === 0 && <NextSteps />}
        {data.topFixes.length > 0 && (
          <div className="flex flex-col gap-1 border-t p-4 sm:p-5 lg:border-t-0 lg:border-l">
            <div className="px-2 pb-2">
              <div className="text-sm font-medium">Fix first</div>
              <div className="text-xs text-muted-foreground">The changes that raise your grade the most.</div>
            </div>
            {data.topFixes.map((f, i) => (
              <button
                key={f.algorithm}
                type="button"
                onClick={() => onPick(f.algorithm)}
                className="group grid grid-cols-[1.25rem_minmax(0,1fr)_auto] items-center gap-3 rounded-lg px-2 py-2 text-left text-sm transition-colors hover:bg-muted/60 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
              >
                <span className="text-xs text-muted-foreground tabular-nums">{i + 1}</span>
                <span className="min-w-0">
                  <span className="flex min-w-0 items-center gap-1.5">
                    <span className="truncate font-medium">{f.algorithm}</span>
                    {f.replaceWith && (
                      <>
                        <ArrowRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
                        <span className="truncate">{f.replaceWith}</span>
                      </>
                    )}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    {plural(f.findings, "place")} <span className="opacity-0 transition-opacity group-hover:opacity-100">· show them</span>
                  </span>
                </span>
                <span className="flex items-center gap-1.5 tabular-nums">
                  <span className="text-muted-foreground">{data.score}</span>
                  <ArrowRightIcon className="size-3.5 text-muted-foreground" />
                  <span className="font-semibold">{f.scoreAfter}</span>
                  <span className="w-8 text-xs text-emerald-600 dark:text-emerald-400">+{f.lift}</span>
                </span>
              </button>
            ))}
          </div>
        )}
      </div>
      <PostureBar data={data} />
    </Card>
  )
}

/** For a clean result: keep it that way. */
function NextSteps() {
  const steps = [
    { label: "Keep it this way: fail CI on new high findings", cmd: "qunoq ci --fail-on high" },
    { label: "Check your servers' TLS and SSH too", cmd: "qunoq tls example.com" },
  ]
  return (
    <div className="flex flex-col gap-3 border-t p-5 sm:p-6 lg:border-t-0 lg:border-l">
      <div>
        <div className="text-sm font-medium">Next</div>
        <div className="text-xs text-muted-foreground">Nothing to fix here. Two ways to stay ahead.</div>
      </div>
      {steps.map((s) => (
        <div key={s.cmd} className="flex flex-col gap-1.5">
          <span className="text-xs text-muted-foreground">{s.label}</span>
          <CopyCommand cmd={s.cmd} />
        </div>
      ))}
    </div>
  )
}

function CopyCommand({ cmd }: { cmd: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="flex items-center justify-between gap-2 rounded-md border bg-muted/40 py-1 pr-1 pl-3 font-mono text-xs">
      <span className="truncate">{cmd}</span>
      <Button
        variant="ghost"
        size="icon-xs"
        aria-label={copied ? "Copied" : `Copy ${cmd}`}
        onClick={() => {
          void navigator.clipboard?.writeText(cmd).then(() => {
            setCopied(true)
            setTimeout(() => setCopied(false), 1500)
          })
        }}
      >
        {copied ? <CheckIcon className="text-emerald-600" /> : <CopyIcon />}
      </Button>
    </div>
  )
}

const POSTURE_SEGMENTS = [
  { key: "vulnerable", label: "Quantum-vulnerable", className: "bg-red-500" },
  { key: "investigate", label: "Broken or review", className: "bg-amber-400" },
  { key: "pqc", label: "Post-quantum", className: "bg-sky-500" },
  { key: "safe", label: "Quantum-safe", className: "bg-emerald-500" },
] as const

/** Everything the scan saw, by posture: what is there, not only what is wrong. */
function PostureBar({ data }: { data: ScanData }) {
  const total = POSTURE_SEGMENTS.reduce((s, p) => s + data.posture[p.key], 0)
  if (total === 0) return null
  return (
    <div className="flex flex-col gap-2.5 border-t bg-muted/30 px-6 py-4">
      <div className="flex h-1.5 w-full gap-0.5 overflow-hidden rounded-full">
        {POSTURE_SEGMENTS.map((p) =>
          data.posture[p.key] > 0 ? (
            <div key={p.key} className={cn("min-w-1 first:rounded-l-full last:rounded-r-full", p.className)} style={{ flexGrow: data.posture[p.key] }} />
          ) : null,
        )}
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <span>{plural(total, "crypto asset")}</span>
        {POSTURE_SEGMENTS.filter((p) => data.posture[p.key] > 0).map((p) => (
          <span key={p.key} className="inline-flex items-center gap-1.5">
            <span className={cn("size-2 rounded-full", p.className)} />
            {p.label} <span className="text-foreground tabular-nums">{n(data.posture[p.key])}</span>
          </span>
        ))}
      </div>
    </div>
  )
}

function postureText(p: string) {
  return p === "Investigate" ? "Broken today" : p === "Vulnerable" ? "Quantum-vulnerable" : p === "PQC" ? "Post-quantum" : p
}

function location(f: Finding) {
  return f.line ? `${f.path}:${f.line}` : f.path
}

type Scope = "shipped" | "tests" | "all"
const sev = (f: Finding) => (f.severity === "info" ? "low" : f.severity)

function FindingsTable({
  findings,
  query,
  setQuery,
  cryptoSeen,
}: {
  findings: Finding[]
  query: string
  setQuery: (q: string) => void
  cryptoSeen: boolean
}) {
  const present = SEVERITY_ORDER.filter((s) => findings.some((f) => sev(f) === s))
  const [severities, setSeverities] = useState<string[]>(present)
  const shipped = findings.filter(isShipped).length
  const tests = findings.length - shipped
  // Start on the code that ships; a repo whose only findings are in tests starts on those.
  const [scope, setScope] = useState<Scope>(shipped > 0 ? "shipped" : "all")
  const [open, setOpen] = useState<string | null>(null)
  const [limit, setLimit] = useState(PAGE)

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return findings.filter(
      (f) =>
        severities.includes(sev(f)) &&
        (scope === "all" || (scope === "tests") !== isShipped(f)) &&
        (!q || `${f.algorithm} ${f.path} ${f.purpose} ${f.ruleId} ${f.recommendation}`.toLowerCase().includes(q)),
    )
  }, [findings, query, severities, scope])
  const shown = rows.slice(0, limit)

  if (findings.length === 0) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center gap-3 py-12 text-center">
          <ShieldCheckIcon className="size-8 text-emerald-500" />
          <div className="font-medium">No quantum-vulnerable or broken cryptography found</div>
          <p className="max-w-md text-sm text-muted-foreground">
            {cryptoSeen
              ? "The inventory tab lists every crypto asset the scan saw, including quantum-safe and post-quantum ones."
              : "The scan found no cryptography in use: no keys, certificates, crypto libraries or algorithm calls."}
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
        {tests > 0 && shipped > 0 && (
          <ToggleGroup value={[scope]} onValueChange={(v) => v[0] && setScope(v[0] as Scope)} variant="outline" size="sm" spacing={0}>
            <ToggleGroupItem value="shipped" className="px-2.5">
              Your code <span className="text-muted-foreground tabular-nums">{n(shipped)}</span>
            </ToggleGroupItem>
            <ToggleGroupItem value="tests" className="px-2.5">
              Tests <span className="text-muted-foreground tabular-nums">{n(tests)}</span>
            </ToggleGroupItem>
            <ToggleGroupItem value="all" className="px-2.5">
              All
            </ToggleGroupItem>
          </ToggleGroup>
        )}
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
                  No findings match these filters.{" "}
                  <Button
                    variant="link"
                    size="sm"
                    className="h-auto p-0"
                    onClick={() => {
                      setQuery("")
                      setSeverities(present)
                      setScope("all")
                    }}
                  >
                    Clear filters
                  </Button>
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
