import { CircleAlertIcon, ClockIcon, GlobeIcon, LockIcon, ServerIcon, TerminalIcon } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Separator } from "@/components/ui/separator"
import { Footer, GradeRing, Header, MetaItem, SeverityDot, formatDate } from "@/components/common"
import type { EndpointData, Issue, SshReport, TlsReport } from "@/types"

export function EndpointReport({ data }: { data: EndpointData }) {
  const total = data.tls.length + data.ssh.length
  const pq = data.tls.filter((t) => t.pq_hybrid).length + data.ssh.filter((s) => s.pq_kex.length > 0).length
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-8 px-5 py-8 sm:px-8 sm:py-10">
      <Header
        eyebrow="Endpoint post-quantum check"
        title={total === 1 ? hostOf(data.tls[0] ?? data.ssh[0]) : `${total} endpoints`}
        meta={
          <>
            {data.tls.length > 0 && <MetaItem icon={LockIcon}>{data.tls.length} TLS</MetaItem>}
            {data.ssh.length > 0 && <MetaItem icon={TerminalIcon}>{data.ssh.length} SSH</MetaItem>}
            <MetaItem icon={ServerIcon}>
              {pq} of {total} with post-quantum key exchange
            </MetaItem>
            <MetaItem icon={ClockIcon}>{formatDate(data.generatedAt)}</MetaItem>
          </>
        }
      />

      <div className="grid gap-4 md:grid-cols-2">
        {data.tls.map((t) => (
          <TlsCard key={`tls-${t.host}:${t.port}`} t={t} />
        ))}
        {data.ssh.map((s) => (
          <SshCard key={`ssh-${s.host}:${s.port}`} s={s} />
        ))}
      </div>

      {data.errors.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <CircleAlertIcon className="size-4 text-destructive" />
              Could not check
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-sm">
            {data.errors.map((e) => (
              <div key={e.target}>
                <span className="font-mono">{e.target}</span>
                <span className="text-muted-foreground"> — {e.error}</span>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Footer version={data.version} generatedAt={data.generatedAt} />
    </div>
  )
}

function hostOf(r?: { host: string; port: number }) {
  return r ? `${r.host}:${r.port}` : "No endpoints"
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_1fr] gap-3 py-1.5 text-sm">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  )
}

function PqBadge({ ok, label }: { ok: boolean; label?: string }) {
  return ok ? (
    <Badge variant="outline" className="border-emerald-500/30 bg-emerald-500/10 font-normal text-emerald-700 dark:text-emerald-400">
      {label ?? "Post-quantum"}
    </Badge>
  ) : (
    <Badge variant="destructive" className="font-normal">
      Not post-quantum
    </Badge>
  )
}

function Issues({ issues }: { issues: Issue[] }) {
  const shown = issues.filter((i) => i.severity !== "info")
  if (shown.length === 0) {
    return <p className="text-sm text-muted-foreground">No issues found.</p>
  }
  return (
    <ul className="flex flex-col gap-3">
      {shown.map((i) => (
        <li key={i.id} className="flex gap-3">
          <SeverityDot severity={i.severity} className="mt-1.5" />
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="text-sm font-medium">{i.title}</span>
            <span className="text-sm text-muted-foreground">{i.fix}</span>
          </div>
        </li>
      ))}
    </ul>
  )
}

function TlsCard({ t }: { t: TlsReport }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="font-mono text-base">
          {t.host}:{t.port}
        </CardTitle>
        <CardDescription className="flex items-center gap-2">
          <GlobeIcon className="size-3.5" /> TLS · {t.address}
        </CardDescription>
        <CardAction>
          <GradeRing grade={t.grade} score={t.score} size={52} />
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <dl className="divide-y">
          <Row label="Key exchange">
            <span className="mr-2 font-mono text-xs">{t.key_exchange ?? "—"}</span>
            <PqBadge ok={t.pq_hybrid} label="Hybrid PQ supported" />
          </Row>
          <Row label="Protocols">
            <div className="flex flex-wrap gap-1.5">
              {t.versions.map((v) => (
                <Badge key={v} variant={v === "TLSv1" || v === "TLSv1.1" ? "destructive" : "secondary"} className="font-mono text-[11px] font-normal">
                  {v === "TLSv1" ? "TLS 1.0" : v.replace("TLSv", "TLS ")}
                </Badge>
              ))}
            </div>
          </Row>
          <Row label="Cipher">
            <span className="font-mono text-xs">{t.cipher ?? "—"}</span>
          </Row>
          {t.certificate && (
            <Row label="Certificate">
              {t.certificate.key} · {t.certificate.signature}
              <div className="text-xs text-muted-foreground">
                Expires in {t.certificate.days_to_expiry} days
                {t.certificate.publicly_trusted ? "" : " · not publicly trusted"}
              </div>
            </Row>
          )}
        </dl>
        <Separator />
        <Issues issues={t.issues} />
      </CardContent>
    </Card>
  )
}

function SshCard({ s }: { s: SshReport }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="font-mono text-base">
          {s.host}:{s.port}
        </CardTitle>
        <CardDescription className="flex items-center gap-2">
          <TerminalIcon className="size-3.5" /> SSH · {s.address}
        </CardDescription>
        <CardAction>
          <GradeRing grade={s.grade} score={s.score} size={52} />
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <dl className="divide-y">
          <Row label="Server">
            <span className="font-mono text-xs">{s.banner}</span>
          </Row>
          <Row label="PQ key exchange">
            {s.pq_kex.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {s.pq_kex.map((k) => (
                  <Badge key={k} variant="outline" className="border-emerald-500/30 bg-emerald-500/10 font-mono text-[11px] font-normal text-emerald-700 dark:text-emerald-400">
                    {k}
                  </Badge>
                ))}
              </div>
            ) : (
              <PqBadge ok={false} />
            )}
          </Row>
          <Row label="Host keys">
            <span className="font-mono text-xs text-muted-foreground">{s.host_keys.join(", ")}</span>
          </Row>
        </dl>
        <Separator />
        <Issues issues={s.issues} />
      </CardContent>
    </Card>
  )
}
