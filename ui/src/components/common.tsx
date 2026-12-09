import { useEffect, useState } from "react"
import { MonitorIcon, MoonIcon, SunIcon } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"
import type { Severity } from "@/types"

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"]

const SEVERITY_DOT: Record<string, string> = {
  critical: "bg-fuchsia-500",
  high: "bg-red-500",
  medium: "bg-amber-500",
  low: "bg-zinc-400 dark:bg-zinc-500",
  info: "bg-zinc-300 dark:bg-zinc-600",
}

export function SeverityDot({ severity, className }: { severity: string; className?: string }) {
  return <span aria-hidden className={cn("inline-block size-2 shrink-0 rounded-full", SEVERITY_DOT[severity], className)} />
}

export function SeverityLabel({ severity }: { severity: string }) {
  return (
    <span className="inline-flex items-center gap-2 text-sm capitalize">
      <SeverityDot severity={severity} />
      {severity}
    </span>
  )
}

const GRADE_STROKE: Record<string, string> = {
  A: "stroke-emerald-500",
  B: "stroke-teal-500",
  C: "stroke-amber-500",
  D: "stroke-orange-500",
  F: "stroke-rose-500",
}

const GRADE_TEXT: Record<string, string> = {
  A: "text-emerald-600 dark:text-emerald-400",
  B: "text-teal-600 dark:text-teal-400",
  C: "text-amber-600 dark:text-amber-400",
  D: "text-orange-600 dark:text-orange-400",
  F: "text-rose-600 dark:text-rose-400",
}

/** The grade letter inside a ring that fills with the score. */
export function GradeRing({ grade, score, size = 112 }: { grade: string; score: number; size?: number }) {
  const stroke = size >= 96 ? 8 : 5
  const r = (size - stroke) / 2
  const c = 2 * Math.PI * r
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90" aria-hidden>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth={stroke} className="stroke-muted" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - Math.max(0, Math.min(100, score)) / 100)}
          className={cn("transition-[stroke-dashoffset] duration-700", GRADE_STROKE[grade] ?? "stroke-foreground")}
        />
      </svg>
      <div className="absolute inset-0 grid place-items-center">
        <span
          className={cn("font-semibold tracking-tight", GRADE_TEXT[grade])}
          style={{ fontSize: size * 0.4, lineHeight: 1 }}
          aria-label={`Grade ${grade}`}
        >
          {grade}
        </span>
      </div>
    </div>
  )
}

type Theme = "light" | "dark" | "system"

function applyTheme(t: Theme) {
  const dark = t === "dark" || (t === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches)
  document.documentElement.classList.toggle("dark", dark)
}

export function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      return (localStorage.getItem("qunoq-theme") as Theme) || "system"
    } catch {
      return "system"
    }
  })
  useEffect(() => {
    applyTheme(theme)
    try {
      localStorage.setItem("qunoq-theme", theme)
    } catch {
      /* storage can be unavailable for file:// pages */
    }
    if (theme !== "system") return
    const mq = window.matchMedia("(prefers-color-scheme: dark)")
    const on = () => applyTheme("system")
    mq.addEventListener("change", on)
    return () => mq.removeEventListener("change", on)
  }, [theme])
  const next: Record<Theme, Theme> = { system: "light", light: "dark", dark: "system" }
  const Icon = theme === "light" ? SunIcon : theme === "dark" ? MoonIcon : MonitorIcon
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Button variant="ghost" size="icon" onClick={() => setTheme(next[theme])} aria-label={`Theme: ${theme}`}>
            <Icon />
          </Button>
        }
      />
      <TooltipContent>Theme: {theme}</TooltipContent>
    </Tooltip>
  )
}

export function Header({ eyebrow, title, meta }: { eyebrow: string; title: string; meta: React.ReactNode }) {
  return (
    <header className="flex flex-col gap-6">
      <div className="flex items-center justify-between">
        <a
          href="https://github.com/qunoq-hq/qunoq-scanner"
          className="flex items-center gap-2 text-sm font-medium text-foreground/90 hover:text-foreground"
        >
          <Logo />
          qunoq
        </a>
        <ThemeToggle />
      </div>
      <div className="flex flex-col gap-1.5">
        <p className="text-sm text-muted-foreground">{eyebrow}</p>
        <h1 className="text-2xl font-semibold tracking-tight break-all sm:text-3xl">{title}</h1>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground">{meta}</div>
      </div>
    </header>
  )
}

function Logo() {
  return (
    <span className="grid size-6 place-items-center rounded-md bg-foreground text-background">
      <svg viewBox="0 0 24 24" className="size-3.5" fill="none" stroke="currentColor" strokeWidth={2.5} aria-hidden>
        <circle cx="11" cy="11" r="6" />
        <path d="m16 16 4 4" strokeLinecap="round" />
      </svg>
    </span>
  )
}

export function Footer({ version, generatedAt }: { version: string; generatedAt: string }) {
  return (
    <footer className="border-t pt-6 text-xs leading-relaxed text-muted-foreground">
      Generated by{" "}
      <a className="underline underline-offset-4 hover:text-foreground" href="https://github.com/qunoq-hq/qunoq-scanner">
        qunoq-scanner
      </a>{" "}
      {version} on {formatDate(generatedAt)}. This report was built on your machine; nothing was uploaded.
    </footer>
  )
}

export function formatDate(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
}

export function MetaItem({ icon: Icon, children }: { icon: React.ComponentType<{ className?: string }>; children: React.ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <Icon className="size-3.5" />
      {children}
    </span>
  )
}
