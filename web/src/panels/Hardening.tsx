// HARDENING (tab 06, `/api/security`) — posture summary (score + firewall /
// SSH / VPN / MAC / failed logins / exposed count), findings grouped by
// severity with plain-language labels (most important first), and the
// hardening and sensitive-files detail cards.
//
// Every rendered value comes from the /api/security payload; the panel only
// filters, groups and orders rows. The CVE / package audit lives in the
// Packages panel and the listening-socket / exposure view lives in the
// Network panel — both are intentionally not repeated here.

import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";

import { SectionTitle, SeverityBadge, Tag, TONE_BG, TONE_TEXT } from "@/components/Bits";
import type { Tone } from "@/components/Bits";
import { Gauge } from "@/components/dithercn/gauge";
import { Panel } from "@/components/Panel";
import { useApi } from "@/lib/api";
import { DASH } from "@/lib/format";
import type {
  Finding,
  HardeningCheck,
  HardeningData,
  MacData,
  SensitiveData,
  SecurityData,
  Severity,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const TH =
  "whitespace-nowrap px-2 py-1 text-left text-[9.5px] font-medium uppercase tracking-[0.14em] text-muted-foreground";
const TD = "px-2 py-[6px] align-top text-[11px] leading-snug";
const EXPLAIN = "border-b border-edge px-2.5 py-2 text-[10.5px] leading-snug text-muted-foreground";

const BTN =
  "inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-[3px] text-[9.5px] uppercase leading-none tracking-[0.14em] transition-colors disabled:cursor-not-allowed disabled:opacity-40";
const SEVERITIES: readonly Severity[] = ["crit", "warn", "info", "ok"];
const SEVERITY_RANK: Record<Severity, number> = { crit: 0, warn: 1, info: 2, ok: 3 };
const SEVERITY_HEADING: Record<Severity, string> = {
  crit: "fix first",
  warn: "review and fix",
  info: "for awareness",
  ok: "passing checks",
};

/** Dotted-underlined term that carries a plain-language hover tip. */
function Hint({ children, tip }: { children: ReactNode; tip: string }) {
  return (
    <span
      title={tip}
      className="cursor-help underline decoration-dotted decoration-muted-foreground/50 underline-offset-2"
    >
      {children}
    </span>
  );
}

const ISSUE_LABEL: Record<string, string> = {
  "net.exposed_port": "exposed port",
  "net.no_firewall": "no firewall",
  "net.vpn_off": "vpn down",
  "net.dns_leak": "dns leak",
  "hardening.mount_opts": "mount options",
  "hardening.sysctl": "kernel sysctl",
  "hardening.ld_preload": "ld.so.preload",
  "hardening.profile_d": "writable /etc/profile.d script",
  "hardening.suid_world_writable": "world-writable suid binary",
  "mac.lsm": "access control (lsm)",
  "sensitive.perms": "sensitive file permissions",
  "sensitive.owner": "sensitive file owner",
  "env.path_foreign": "PATH owned by another user",
  "env.path_writable": "writable PATH entry",
  "env.risky_var": "risky environment variable",
  "ssh.password_auth": "ssh password login enabled",
  "ssh.root_login": "ssh root login enabled",
  "ssh.perms": "ssh file permissions",
  "ssh.authorized_keys": "authorized_keys",
  "auth.failed_logins": "failed ssh logins",
  "updates.pending": "pending package updates",
  "pkg.foreign": "foreign packages",
  "cve.vulnerable_package": "vulnerable package",
};

function issueLabel(id: string): string {
  const known = ISSUE_LABEL[id];
  if (known) return known;
  const tail = id.includes(".") ? id.slice(id.lastIndexOf(".") + 1) : id;
  return tail.replace(/[_-]+/g, " ") || "issue";
}

const CATEGORY_LABEL: Record<string, string> = {
  network: "network",
  hardening: "hardening",
  mac: "access control",
  sensitive: "sensitive files",
  ssh: "ssh",
  packages: "packages",
  cve: "cve",
  auth: "logins",
  firewall: "firewall",
  updates: "updates",
};

function categoryLabel(raw: string): string {
  const known = CATEGORY_LABEL[raw];
  if (known) return known;
  return (raw || "other").replace(/[_-]+/g, " ");
}

interface FindingGroup {
  id: string;
  severity: Severity;
  counts: Record<Severity, number>;
  items: Finding[];
}

function groupFindings(findings: Finding[]): FindingGroup[] {
  const map = new Map<string, Finding[]>();
  for (const finding of findings) {
    const bucket = map.get(finding.id);
    if (bucket) bucket.push(finding);
    else map.set(finding.id, [finding]);
  }
  return Array.from(map.entries())
    .map(([id, items]) => {
      const sorted = items
        .slice()
        .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
      const counts: Record<Severity, number> = { crit: 0, warn: 0, info: 0, ok: 0 };
      for (const item of sorted) counts[item.severity] += 1;
      return { id, severity: sorted[0]?.severity ?? "info", counts, items: sorted };
    })
    .sort(
      (a, b) =>
        SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
        b.items.length - a.items.length ||
        a.id.localeCompare(b.id),
    );
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Clipboard API can be blocked without a user gesture / permission: fall through.
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-1000px";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

function CopyButton({ text, label = "copy" }: { text: string; label?: string }) {
  const [status, setStatus] = useState<"idle" | "ok" | "fail">("idle");
  const timer = useRef<number | null>(null);
  useEffect(
    () => () => {
      if (timer.current !== null) window.clearTimeout(timer.current);
    },
    [],
  );
  const onClick = async (): Promise<void> => {
    const ok = await copyText(text);
    setStatus(ok ? "ok" : "fail");
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setStatus("idle"), 1600);
  };
  return (
    <button
      type="button"
      onClick={() => void onClick()}
      disabled={!text}
      title={text ? `copy: ${text}` : "nothing to copy"}
      className={cn(
        BTN,
        status === "ok"
          ? "border-mint/40 bg-mint-soft text-mint"
          : status === "fail"
            ? "border-danger/40 bg-danger-soft text-danger"
            : "border-edge text-muted-foreground hover:border-cyan/40 hover:text-cyan",
      )}
    >
      {status === "ok" ? "copied" : status === "fail" ? "copy failed" : label}
    </button>
  );
}

function PanelNote({
  children,
  tone = "amber",
}: {
  children: ReactNode;
  tone?: "amber" | "danger" | "mint";
}) {
  const look =
    tone === "danger"
      ? "border-danger/35 bg-danger-soft text-danger"
      : tone === "mint"
        ? "border-mint/30 bg-mint-soft text-mint"
        : "border-amber/30 bg-amber-soft text-amber";
  return (
    <div
      role={tone === "danger" ? "alert" : undefined}
      className={cn(
        "flex items-start gap-1.5 rounded-[2px] border px-2 py-1.5 text-[10.5px] leading-snug",
        look,
      )}
    >
      <span aria-hidden className="font-semibold">
        !
      </span>
      <span className="min-w-0 break-words">{children}</span>
    </div>
  );
}

const FACT_LABEL = "text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground";

/** Compact posture fact cell for the summary card (same rhythm as CORE's summary facts). */
function PostureFact({
  label,
  tip,
  value,
  tone,
  tag,
  hint,
  title,
}: {
  label: string;
  tip: string;
  value: ReactNode;
  tone?: Tone;
  tag?: ReactNode;
  hint?: ReactNode;
  title?: string;
}) {
  const hover = [title, typeof hint === "string" ? hint : undefined].filter(Boolean).join("\n");
  return (
    <div className="min-w-0" title={hover || undefined}>
      <dt className={cn("flex items-center gap-1.5 whitespace-nowrap", FACT_LABEL)}>
        <Hint tip={tip}>{label}</Hint>
        <span aria-hidden className="h-px min-w-2 flex-1 bg-edge" />
        {tag}
      </dt>
      <dd
        className={cn(
          "mt-1 truncate text-[26px] font-medium leading-none tracking-tight tabular-nums text-fg",
          tone && TONE_TEXT[tone],
        )}
      >
        {value}
      </dd>
    </div>
  );
}


function Card({
  title,
  tone = "cyan",
  right,
  children,
  footer,
  className,
}: {
  title: string;
  tone?: Tone;
  right?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "min-w-0 overflow-hidden rounded-[2px] border border-edge bg-panel-2",
        className,
      )}
    >
      <div className="flex flex-wrap items-center gap-2 border-b border-edge px-2.5 py-1.5">
        <span aria-hidden className={cn("h-3 w-[3px] shrink-0", TONE_BG[tone])} />
        <span className="whitespace-nowrap text-[10px] uppercase tracking-[0.16em] text-fg/85">
          {title}
        </span>
        <span aria-hidden className="h-px min-w-3 flex-1 bg-edge" />
        {right ? (
          <div className="flex min-w-0 flex-wrap items-center justify-end gap-1.5 text-[10px]">
            {right}
          </div>
        ) : null}
      </div>
      {children}
      {footer ? (
        <div className="border-t border-edge px-2.5 py-1 text-[9.5px] leading-snug text-muted-foreground">
          {footer}
        </div>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------------ evidence

function evidenceText(value: unknown): string {
  if (value === null || value === undefined) return DASH;
  if (typeof value === "string") return value || DASH;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    return value.length ? value.map((item) => evidenceText(item)).join(" · ") : DASH;
  }
  if (typeof value === "object") {
    const parts = Object.entries(value as Record<string, unknown>).map(([key, inner]) => {
      const text = typeof inner === "object" && inner !== null ? JSON.stringify(inner) : String(inner);
      return `${key}: ${text}`;
    });
    return parts.join(" · ") || DASH;
  }
  return String(value);
}

/** Readable evidence: scalar key/value pairs, plus dedicated hardening/mount layouts. */
function EvidenceBlock({ evidence }: { evidence: Record<string, unknown> }) {
  const checks = Array.isArray(evidence.checks)
    ? (evidence.checks as Record<string, unknown>[])
    : null;
  const mounts = Array.isArray(evidence.mounts)
    ? (evidence.mounts as Record<string, unknown>[])
    : null;
  const rest = Object.keys(evidence).filter((key) => {
    if (checks && key === "checks") return false;
    if (mounts && key === "mounts") return false;
    return true;
  });
  if (rest.length === 0 && !checks && !mounts) {
    return <p className="mt-1 text-[10px] text-muted-foreground/70">none</p>;
  }
  return (
    <div className="mt-1 space-y-1.5">
      {rest.length > 0 ? (
        <dl className="grid grid-cols-[minmax(0,auto)_minmax(0,1fr)] gap-x-3 gap-y-[2px] rounded-[2px] border border-edge/70 bg-bg px-2 py-1 text-[10px] leading-snug">
          {rest.map((key) => (
            <div key={key} className="contents">
              <dt className="whitespace-nowrap text-muted-foreground">{key}</dt>
              <dd className="min-w-0 break-all font-mono text-fg/80">
                {evidenceText(evidence[key])}
              </dd>
            </div>
          ))}
        </dl>
      ) : null}
      {mounts ? (
        <div className="rounded-[2px] border border-edge/70 bg-bg px-2 py-1 text-[10px] leading-snug">
          {mounts.map((mount, index) => (
            <div key={index}>
              <span className="font-mono text-fg/85">{evidenceText(mount.mount)}</span>{" "}
              <span className="text-fg/80">
                missing {Array.isArray(mount.missing) ? mount.missing.join(", ") : evidenceText(mount.missing)}
              </span>{" "}
              <span className="break-all font-mono text-[9.5px] text-muted-foreground">
                {evidenceText(mount.options)}
              </span>
            </div>
          ))}
        </div>
      ) : null}
      {checks ? (
        <div className="space-y-[3px] rounded-[2px] border border-edge/70 bg-bg px-2 py-1.5">
          {checks.map((check, index) => (
            <div
              key={index}
              className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-[10px] leading-snug"
            >
              <span className="min-w-[210px] font-mono text-fg/85">{evidenceText(check.key)}</span>
              <span className="font-mono text-amber">{evidenceText(check.value)}</span>
              <span className="font-mono text-muted-foreground">
                expected {evidenceText(check.expected)}
              </span>
              {check.fix ? (
                <code className="font-mono text-[9.5px] text-mint/85">{evidenceText(check.fix)}</code>
              ) : null}
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function FindingRow({
  finding,
  open,
  onToggle,
}: {
  finding: Finding;
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <div className="border-t border-edge/60 first:border-t-0">
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex w-full items-start gap-2 px-2.5 py-1.5 text-left transition-colors hover:bg-fg/[0.03] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-danger/50"
      >
        <span
          aria-hidden
          className={cn(
            "mt-[2px] w-2 shrink-0 text-[10px]",
            open ? "text-danger" : "text-fg/55",
          )}
        >
          {open ? "▾" : "▸"}
        </span>
        <SeverityBadge severity={finding.severity} className="mt-[1px] shrink-0" />
        <span className="min-w-0 flex-1">
          <span className="block text-[11px] leading-snug text-fg/90">{finding.title}</span>
          {!open && finding.fix ? (
            <code className="mt-0.5 block break-all font-mono text-[10px] leading-snug text-mint/70">
              {finding.fix}
            </code>
          ) : null}
        </span>
      </button>
      {open ? (
        <div className="space-y-2 border-t border-edge/40 bg-bg px-4 py-2 text-[11px] leading-snug">
          <div>
            <div className="text-[9px] uppercase tracking-[0.16em] text-muted-foreground">detail</div>
            <p className="mt-0.5 break-words text-fg/85">{finding.detail || DASH}</p>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[9px] uppercase tracking-[0.16em] text-muted-foreground">fix</span>
              <CopyButton text={finding.fix} />
            </div>
            <code className="mt-1 block break-all rounded-[2px] border border-mint/20 bg-mint-soft px-2 py-1 font-mono text-[10.5px] text-mint">
              {finding.fix || DASH}
            </code>
          </div>
          <div>
            <div className="text-[9px] uppercase tracking-[0.16em] text-muted-foreground">evidence</div>
            <EvidenceBlock evidence={finding.evidence} />
          </div>
        </div>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------------ helpers

function yesNo(value: boolean | null | undefined): string {
  if (value == null) return DASH;
  return value ? "yes" : "no";
}

function describeMode(mode: string | null | undefined): string {
  if (!mode) return "";
  const match = /^0?([0-7])([0-7])([0-7])$/.exec(mode.trim());
  if (!match) return "";
  const bits = (digit: string): string => {
    const n = Number(digit);
    const parts: string[] = [];
    if (n & 4) parts.push("read");
    if (n & 2) parts.push("write");
    if (n & 1) parts.push("execute");
    return parts.length ? parts.join("/") : "none";
  };
  return `owner ${bits(match[1])} · group ${bits(match[2])} · others ${bits(match[3])}`;
}

function describeExpected(expected: string): string {
  const value = (expected || "").trim();
  if (/^0?[0-7]{3}$/.test(value)) return describeMode(value);
  if (/root-only/.test(value)) return "root only — 0600, owned by root";
  if (/not group\/world writable/.test(value)) return "must not be writable by group or others";
  if (/root:root/.test(value)) return `${value.split(" ")[0]} — owned by root`;
  return value;
}

function firewallHint(fw: SecurityData["firewall"] | undefined): string {
  if (!fw) return "firewall state unavailable";
  if (fw.active === true) return `${fw.backend ?? "the firewall"} is running and enabled at boot`;
  if (fw.active === false) return "no firewall is filtering inbound traffic";
  return "state unknown — needs root to inspect";
}

function macLines(mac: MacData | undefined): string[] {
  if (!mac) return [];
  const lines: string[] = [];
  if (mac.apparmor.available) {
    lines.push(
      mac.apparmor.enabled
        ? `apparmor · ${mac.apparmor.enforcing ?? "?"} enforcing / ${mac.apparmor.profiles ?? "?"} profiles${
            mac.apparmor.complain ? ` · ${mac.apparmor.complain} complain` : ""
          }`
        : "apparmor installed, not enabled",
    );
  }
  if (mac.selinux.available) lines.push(`selinux · ${mac.selinux.mode}`);
  if (lines.length === 0) lines.push("no LSM available");
  return lines;
}

// ------------------------------------------------------------- hardening

const CHECK_LABEL: Record<string, string> = {
  "kernel.kptr_restrict": "kernel pointer exposure",
  "kernel.dmesg_restrict": "dmesg access",
  "kernel.yama.ptrace_scope": "ptrace scope",
  "kernel.unprivileged_bpf_disabled": "unprivileged BPF",
  "kernel.perf_event_paranoid": "perf events",
  "kernel.randomize_va_space": "address randomization (ASLR)",
  "fs.protected_hardlinks": "protected hardlinks",
  "fs.protected_symlinks": "protected symlinks",
  "fs.protected_fifos": "protected FIFOs",
  "fs.suid_dumpable": "setuid core dumps",
  "dev.tty.ldisc_autoload": "tty line-discipline autoload",
  "net.core.bpf_jit_harden": "BPF JIT hardening",
  "kernel.kexec_load_disabled": "kexec loading",
  "kernel.sysrq": "SysRq key",
  "net.ipv4.ip_forward": "IP forwarding",
  "kernel.core_pattern": "core dump handler",
  "kernel.unprivileged_userns_clone": "user namespaces",
  "etc.ld_so_preload": "ld.so.preload",
  "etc.profile_d": "/etc/profile.d startup scripts",
  "suid.world_writable": "world-writable SUID binaries",
  "mount./tmp": "/tmp mount options",
  "mount./var/tmp": "/var/tmp mount options",
};

const CHECK_WHY: Record<string, string> = {
  "kernel.kptr_restrict": "hides kernel memory addresses from /proc and dmesg",
  "kernel.dmesg_restrict": "only root can read the kernel log",
  "kernel.yama.ptrace_scope": "blocks one process from tracing another (debuggers, cheats, injectors)",
  "kernel.unprivileged_bpf_disabled": "unprivileged users cannot load BPF programs into the kernel",
  "kernel.perf_event_paranoid": "restricts hardware performance counters to root",
  "kernel.randomize_va_space": "randomizes the memory layout programs load into (ASLR)",
  "fs.protected_hardlinks": "stops hardlink tricks against files you do not own",
  "fs.protected_symlinks": "stops symlink-following tricks in world-writable directories",
  "fs.protected_fifos": "stops FIFO tricks in world-writable directories",
  "fs.suid_dumpable": "setuid programs do not dump privileged memory to disk on crash",
  "dev.tty.ldisc_autoload": "unprivileged users cannot trigger automatic kernel module loading",
  "net.core.bpf_jit_harden": "hardens the BPF just-in-time compiler against JIT spraying",
  "kernel.kexec_load_disabled": "blocks loading a new kernel while the system is running",
  "kernel.sysrq": "limits the magic SysRq key (direct memory dumps, reboots)",
  "net.ipv4.ip_forward": "this host does not forward packets between interfaces (routers and VPN gateways need 1)",
  "kernel.core_pattern": "where core dumps go — a piped handler runs code on every crash",
  "kernel.unprivileged_userns_clone": "lets unprivileged users create namespaces (needed by containers and browsers)",
  "etc.ld_so_preload": "a file that loads a library into every program — must be absent or empty",
  "etc.profile_d": "no world- or group-writable startup script in /etc/profile.d",
  "suid.world_writable": "a SUID binary anyone can write is instant root — none may be writable",
  "mount./tmp": "noexec, nosuid and nodev keep /tmp from running programs or special files",
  "mount./var/tmp": "noexec, nosuid and nodev keep /var/tmp from running programs or special files",
};

function HardeningCard({ hardening }: { hardening: HardeningData }) {
  const order: Record<HardeningCheck["status"], number> = { crit: 0, warn: 1, info: 2, ok: 3 };
  const checks = hardening.checks
    .slice()
    .sort((a, b) => order[a.status] - order[b.status] || a.key.localeCompare(b.key));
  const attention = hardening.counts.crit + hardening.counts.warn;
  const suid = hardening.suid;
  return (
    <Card
      title="kernel · mounts · suid"
      tone="amber"
      right={
        <>
          <Tag tone={hardening.counts.crit > 0 ? "danger" : attention > 0 ? "amber" : "mint"}>
            {attention === 0 ? "all clear" : `${attention} to review`}
          </Tag>
          <span className="tabular-nums text-muted-foreground">
            {hardening.counts.ok} passing · {hardening.counts.info} info
          </span>
        </>
      }
      footer={hardening.note}
    >
      <p className={EXPLAIN}>
        Read-only checks of kernel settings, mount options, preload files and SUID binaries. Hover
        a row to see what it protects; rows needing attention show the current value next to the
        recommended one and the command that fixes it.
      </p>
      {suid.world_writable.length > 0 ? (
        <div className="border-b border-edge bg-danger-soft px-2.5 py-1.5 font-mono text-[10px] leading-snug text-danger">
          world-writable suid/sgid: {suid.world_writable.join(", ")}
        </div>
      ) : null}
      <div className="divide-y divide-edge/40">
        {checks.map((check) => {
          const bad = check.status === "crit" || check.status === "warn";
          const label = CHECK_LABEL[check.key] ?? check.key;
          const why = CHECK_WHY[check.key];
          const tip = check.detail
            ? `${check.detail}${why ? ` — ${why}` : ""}`
            : (why ?? check.key);
          const valueText = check.missing ? "n/a" : check.value || DASH;
          const longValue = valueText.length > 46;
          return (
            <div
              key={check.key}
              className="grid grid-cols-[52px_minmax(0,1fr)] items-baseline gap-x-2 px-2.5 py-[6px] transition-colors hover:bg-fg/[0.03]"
              title={tip}
            >
              <SeverityBadge
                severity={check.status}
                className="shrink-0"
                title={check.missing ? "not supported by this kernel" : tip}
              />
              <div className="min-w-0">
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span
                    className={cn(
                      "text-[11px] leading-snug",
                      bad ? "text-fg" : "text-fg/80",
                    )}
                  >
                    {label}
                  </span>
                  <span className="font-mono text-[9.5px] text-muted-foreground/70">
                    {check.key}
                  </span>
                  <span
                    className={cn(
                      "break-all font-mono text-[10px] tabular-nums",
                      longValue ? "w-full text-right" : "ml-auto",
                      check.status === "crit"
                        ? "text-danger"
                        : check.status === "warn"
                          ? "text-amber"
                          : "text-muted-foreground",
                    )}
                  >
                    {valueText}
                    {bad ? (
                      <span className="text-muted-foreground"> → {check.expected}</span>
                    ) : null}
                  </span>
                </div>
                {check.status !== "ok" && check.detail ? (
                  <p className="mt-0.5 text-[10px] leading-snug text-muted-foreground">
                    {check.detail}
                  </p>
                ) : null}
                {bad && check.fix ? (
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
                    <code className="break-all rounded-[2px] border border-mint/20 bg-mint-soft px-1.5 py-[2px] font-mono text-[10px] text-mint">
                      {check.fix}
                    </code>
                    <CopyButton text={check.fix} />
                  </div>
                ) : null}
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

// ------------------------------------------------------------- sensitive

const KIND_LABEL: Record<string, string> = {
  ssh_dir: "ssh directory",
  ssh_perm: "ssh file",
  private_key: "ssh key",
  gpg_dir: "gpg directory",
  secret: "credential file",
  rc: "shell startup",
  shadow: "password hashes",
  sudoers: "sudo rules",
};

function SensitivePathsCard({ sensitive }: { sensitive: SensitiveData }) {
  const paths = sensitive.paths
    .filter((path) => path.exists)
    .slice()
    .sort((a, b) => Number(b.issues.length > 0) - Number(a.issues.length > 0));
  const absent = sensitive.paths.filter((path) => !path.exists).map((path) => path.path);
  const withIssues = paths.filter((path) => path.issues.length > 0).length;
  return (
    <Card
      title="sensitive paths · metadata only"
      tone="amber"
      right={
        <>
          <Tag tone={withIssues > 0 ? "amber" : "mint"}>
            {withIssues === 0 ? "no issues" : `${withIssues} with issues`}
          </Tag>
          <span
            className="tabular-nums text-muted-foreground"
            title={absent.length ? `absent: ${absent.join(", ")}` : undefined}
          >
            {paths.length}/{sensitive.counts.listed} present
          </span>
        </>
      }
    >
      <p className={EXPLAIN}>
        Keys, credentials, shell startup files and root-only files. Only permissions, owner and age
        are checked — <span className="text-fg/80">contents are never read</span>. A green dot means
        the path matches the recommendation; hover a row for the full rule.
      </p>
      <div>
        <table className="w-full border-collapse">
          <thead className="bg-panel-2">
            <tr className="border-b border-edge/70">
              <th className={cn(TH, "w-3")} aria-label="status" />
              <th className={TH}>path</th>
              <th className={TH} title="permissions — only the owner should read or write these">
                mode
              </th>
              <th className={cn(TH, "text-right")} title="days since the file last changed">
                age
              </th>
            </tr>
          </thead>
          <tbody>
            {paths.length === 0 ? (
              <tr>
                <td
                  colSpan={4}
                  className="px-2 py-4 text-center text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70"
                >
                  no sensitive paths present
                </td>
              </tr>
            ) : (
              paths.map((path) => {
                const bad = path.issues.length > 0;
                const crit = path.issues.some((issue) => issue.severity === "crit");
                const rowTitle = [
                  KIND_LABEL[path.kind] ?? path.kind,
                  `owner ${path.user ?? DASH}${path.group ? `:${path.group}` : ""}`,
                  `recommended ${path.expected}${describeExpected(path.expected) ? ` (${describeExpected(path.expected)})` : ""}`,
                ].join(" · ");
                return (
                  <Fragment key={path.path}>
                    <tr
                      className={cn(
                        "border-b border-edge/40 hover:bg-fg/[0.03]",
                        !bad && "last:border-b-0",
                      )}
                    >
                      <td className={cn(TD, "pr-0")}>
                        <span
                          aria-hidden
                          title={bad ? undefined : "matches the recommendation"}
                          className={cn(
                            "mt-[4px] block size-[6px] rounded-full",
                            bad ? (crit ? "bg-danger" : "bg-amber") : "bg-mint/80",
                          )}
                        />
                      </td>
                      <td
                        className={cn(TD, "break-all font-mono text-[10.5px] text-fg/90")}
                        title={rowTitle}
                      >
                        {path.path}
                      </td>
                      <td
                        className={cn(TD, "whitespace-nowrap font-mono text-[10px]")}
                        title={
                          path.mode
                            ? `${path.mode}: ${describeMode(path.mode)} · recommended ${path.expected}`
                            : undefined
                        }
                      >
                        <span className={bad ? (crit ? "text-danger" : "text-amber") : "text-fg/75"}>
                          {path.mode ?? DASH}
                        </span>
                        {bad ? (
                          <span className="block text-[9.5px] text-muted-foreground">
                            wants {path.expected}
                          </span>
                        ) : null}
                      </td>
                      <td
                        className={cn(
                          TD,
                          "whitespace-nowrap text-right text-[10px] tabular-nums text-muted-foreground",
                        )}
                      >
                        {path.age_days != null ? `${Math.round(path.age_days)}d` : DASH}
                      </td>
                    </tr>
                    {bad ? (
                      <tr className="border-b border-edge/40 last:border-b-0">
                        <td />
                        <td colSpan={3} className="px-2 pb-2 pt-0">
                          <div className="space-y-1">
                            {path.issues.map((issue, index) => (
                              <div
                                key={`${issue.code}-${index}`}
                                className="flex flex-wrap items-center gap-x-2 gap-y-1"
                              >
                                <SeverityBadge severity={issue.severity} className="shrink-0" />
                                <span className="text-[10.5px] text-fg/90">{issue.text}</span>
                                <code className="break-all font-mono text-[10px] text-mint">
                                  {issue.fix}
                                </code>
                                <CopyButton text={issue.fix} />
                              </div>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

const RULE_HINT: Record<string, string> = {
  "rc.secret": "a credential written as a literal value in the file",
  "rc.remote_exec": "downloads code and pipes or evaluates it directly in the shell",
  "rc.chmod777": "makes a file or directory world-writable",
  "rc.sudo_alias": "an alias that shadows sudo and can change what it does",
  "rc.env_hijack": "sets an environment variable that injects code into every new shell/process",
  "rc.path_writable": "a PATH entry that is writable by others or owned by someone else",
};

function RcLintCard({ sensitive }: { sensitive: SensitiveData }) {
  const lint = sensitive.rc_lint;
  const lintLines = lint.files.reduce((sum, file) => sum + file.lines, 0);
  const filesTitle = lint.files.map((file) => `${file.path} · ${file.lines} lines`).join("\n");
  return (
    <Card
      title="shell rc lint · static, redacted"
      tone="amber"
      right={
        <>
          <Tag tone={lint.counts.crit > 0 ? "danger" : lint.counts.warn > 0 ? "amber" : "mint"}>
            {lint.issues.length > 0 ? `${lint.counts.crit} crit · ${lint.counts.warn} warn` : "clean"}
          </Tag>
          <span className="tabular-nums text-muted-foreground" title={filesTitle}>
            {lint.files_checked} file{lint.files_checked === 1 ? "" : "s"} · {lintLines} lines
          </span>
        </>
      }
    >
      <p className={EXPLAIN}>
        Scans shell startup files for hardcoded secrets, <code className="font-mono">curl … | sh</code>,
        chmod 777, env hijacks and writable PATH entries. Matching values are redacted before they
        reach the panel.
      </p>
      {lint.issues.length === 0 ? (
        <div
          className="flex items-start gap-2 px-2.5 py-2 text-[10.5px] leading-snug text-mint/90"
          title={filesTitle}
        >
          <span aria-hidden>✓</span>
          <span>
            no issues in {lint.files_checked} file{lint.files_checked === 1 ? "" : "s"} ({lintLines}{" "}
            lines) — hover for the file list
          </span>
        </div>
      ) : (
        <div className="divide-y divide-edge/40">
          {lint.issues.map((issue, index) => (
            <div key={`${issue.path}:${issue.line}:${index}`} className="px-2.5 py-1.5">
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <SeverityBadge severity={issue.severity} className="shrink-0" />
                <span className="font-mono text-[10.5px] text-fg">
                  {issue.path}:{issue.line}
                </span>
                <span
                  className="text-[10.5px] text-fg/85"
                  title={RULE_HINT[issue.rule] ?? issue.rule}
                >
                  {issue.detail}
                </span>
              </div>
              <code className="mt-1 block break-all rounded-[2px] border border-edge bg-bg px-2 py-1 font-mono text-[10px] text-amber/90">
                {issue.snippet}
              </code>
              <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
                <code className="break-all font-mono text-[10px] text-mint">{issue.fix}</code>
                <CopyButton text={issue.fix} />
              </div>
            </div>
          ))}
        </div>
      )}
      {(lint.warnings ?? []).length > 0 ? (
        <div className="border-t border-edge px-2.5 py-1 text-[9.5px] text-amber">
          {(lint.warnings ?? []).join(" · ")}
        </div>
      ) : null}
    </Card>
  );
}

const VAR_HINT: Record<string, string> = {
  LD_PRELOAD:
    "a shared library loaded into every program your shell starts — the classic way to hijack commands. Should not be set.",
  LD_LIBRARY_PATH: "changes where programs look for shared libraries. Rarely needed on Arch.",
  BASH_ENV: "bash runs this file before every non-interactive shell — code execution on every script run.",
  ENV: "startup file for POSIX shells (sh, ksh) — same idea as BASH_ENV.",
  ZDOTDIR: "changes where zsh looks for .zshrc/.zshenv — only safe if it points inside your home.",
};

function PathEnvCard({ sensitive }: { sensitive: SensitiveData }) {
  const env = sensitive.path_env;
  const present = env.entries.filter((entry) => entry.exists).length;
  return (
    <Card
      title="PATH · environment"
      tone="amber"
      right={
        <>
          <Tag tone={env.issues.length > 0 ? "amber" : "mint"}>
            {env.issues.length === 0
              ? "no path issues"
              : `${env.issues.length} path issue${env.issues.length === 1 ? "" : "s"}`}
          </Tag>
          <span className="tabular-nums text-muted-foreground">
            {present}/{env.entries.length} exist
          </span>
        </>
      }
      footer={env.note}
    >
      <p className={EXPLAIN}>
        <Hint tip="List of directories the shell searches for commands, in order.">PATH</Hint> is
        searched top to bottom — the first program with a matching name wins. A directory you (or
        another user) can write to is a hijack risk: dropping a fake binary there runs it as you.
      </p>
      <ol className="divide-y divide-edge/40 border-b border-edge">
        {env.entries.map((entry, index) => (
          <li key={entry.path} className="flex items-baseline gap-2 px-2.5 py-[5px]">
            <span className="w-4 shrink-0 text-right text-[10px] tabular-nums text-muted-foreground/70">
              {index + 1}
            </span>
            <span
              className={cn(
                "min-w-0 flex-1 break-all font-mono text-[10.5px]",
                entry.exists ? "text-fg/90" : "text-muted-foreground/70",
              )}
              title={
                entry.exists
                  ? `${entry.path} · owner ${entry.user ?? DASH} · mode ${entry.mode ?? DASH}`
                  : `${entry.path} — directory does not exist`
              }
            >
              {entry.path}
            </span>
            {entry.writable ? (
              <Tag tone="danger">writable</Tag>
            ) : entry.foreign_owner ? (
              <Tag tone="amber">foreign owner</Tag>
            ) : null}
            {!entry.exists ? <Tag>missing</Tag> : null}
            <span className="shrink-0 whitespace-nowrap font-mono text-[10px] tabular-nums text-muted-foreground">
              {entry.exists ? `${entry.mode ?? "?"} ${entry.user ?? "?"}` : DASH}
            </span>
          </li>
        ))}
      </ol>
      {env.issues.length > 0 ? (
        <div className="space-y-1 border-b border-edge px-2.5 py-2">
          {env.issues.map((issue, index) => (
            <div
              key={`${issue.path}-${issue.code}-${index}`}
              className="flex flex-wrap items-center gap-x-2 gap-y-1"
            >
              <SeverityBadge severity={issue.severity} className="shrink-0" />
              <span className="break-all font-mono text-[10px] text-fg/90">{issue.path}</span>
              <span className="text-[10.5px] text-fg/85">{issue.issue}</span>
              <code className="break-all font-mono text-[10px] text-mint">{issue.fix}</code>
              <CopyButton text={issue.fix} />
            </div>
          ))}
        </div>
      ) : null}
      <div className="space-y-1.5 px-2.5 py-2">
        <div className="text-[9px] uppercase tracking-[0.16em] text-muted-foreground">
          <Hint tip="Environment variables that can load code or change startup files for every shell you open.">
            environment overrides
          </Hint>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          {env.risky_vars.map((item) =>
            item.present ? (
              <Tag
                key={item.name}
                tone={item.severity === "warn" ? "amber" : "cyan"}
                title={VAR_HINT[item.name] ?? item.detail}
              >
                {item.name}
                <span className="normal-case tracking-normal opacity-80">{item.detail}</span>
              </Tag>
            ) : (
              <span
                key={item.name}
                title={`${VAR_HINT[item.name] ?? item.detail} — not set`}
                className="inline-flex items-center gap-1.5 text-[10px] text-muted-foreground"
              >
                <span aria-hidden className="size-[5px] rounded-full bg-mint/70" />
                {item.name}
                <span className="text-muted-foreground/70">not set</span>
              </span>
            ),
          )}
        </div>
      </div>
    </Card>
  );
}

// -------------------------------------------------------------------- panel

export default function Hardening() {
  const sec = useApi<SecurityData>("/api/security", { refreshMs: 10000 });
  const data = sec.data;

  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});

  const groups = useMemo(() => groupFindings(data?.findings ?? []), [data]);
  const buckets = useMemo(
    () =>
      SEVERITIES.map((severity) => ({
        severity,
        groups: groups.filter((group) => group.severity === severity),
      })),
    [groups],
  );

  const score = data?.score ?? 0;
  const scoreColor = score >= 80 ? "--chart-4" : score >= 60 ? "--chart-3" : "--destructive";

  const firewall = data?.firewall;
  const ssh = data?.ssh;
  const vpn = data?.vpn;
  const mac = data?.mac;
  const failedLogins = data?.failed_logins;
  const recentLogins = failedLogins?.recent ?? [];
  const hardening = data?.hardening;
  const sensitive = data?.sensitive;

  const fwLabel =
    firewall?.active === true ? "ACTIVE" : firewall?.active === false ? "INACTIVE" : "UNKNOWN";
  const fwTone: Tone | undefined =
    firewall?.active === true ? "mint" : firewall?.active === false ? "danger" : undefined;

  const sshActive = ssh?.active === true;
  const sshRisky = Boolean(ssh?.password_auth || ssh?.root_login || ssh?.perms_ok === false);
  const macState = mac ? (mac.active ? "ENFORCING" : "OFF") : DASH;
  const lsm = macLines(mac);

  const loginCount = failedLogins?.count ?? 0;
  const loginTone: Tone | undefined = loginCount > 20 ? "amber" : undefined;
  const exposures = data?.exposure?.counts;

  return (
    <Panel
      title="HARDENING"
      glyph="06"
      accent="danger"
      loading={sec.loading && !data}
      error={sec.error}
      className="min-h-[72vh]"
    >
      {data ? (
        <div className="space-y-3">
          {(data.warnings ?? []).length > 0 ? (
            <div className="space-y-1">
              {(data.warnings ?? []).map((warning) => (
                <PanelNote key={warning}>{warning}</PanelNote>
              ))}
            </div>
          ) : null}

          {/* (a) posture summary — one compact card, CORE rhythm:
              gauge | findings counts | six posture facts */}
          <section className="border border-edge/60 bg-bg p-2.5">
            <div className="@container flex flex-wrap items-center gap-x-5 gap-y-4">
              <Gauge
                value={score}
                label="SCORE"
                aria-label="Hardening score"
                variant="dial"
                size={148}
                min={0}
                max={100}
                unit="/100"
                color={scoreColor}
                fill="gradient"
                bloom="low"
                showRange={false}
                format={{ maximumFractionDigits: 0 }}
                className="shrink-0"
              />
              <div
                className="flex w-[136px] shrink-0 flex-col gap-1.5 self-center lg:border-l lg:border-edge/50 lg:pl-5"
                title="Every finding subtracts from 100: 25 per critical, 8 per warning, 1 per info. Fixing a finding raises the score."
              >
                <span className={FACT_LABEL}>findings</span>
                <SeverityBadge severity="crit" count={data.counts.crit} className="w-full justify-between" />
                <SeverityBadge severity="warn" count={data.counts.warn} className="w-full justify-between" />
                <SeverityBadge severity="info" count={data.counts.info} className="w-full justify-between" />
                <SeverityBadge severity="ok" count={data.counts.ok} className="w-full justify-between" />
              </div>

              <dl className="grid min-w-[min(100%,364px)] flex-1 grid-cols-1 gap-x-5 gap-y-3 @min-[364px]:grid-cols-2 @min-[901px]:grid-cols-3 @min-[1477px]:grid-cols-6 lg:border-l lg:border-edge/50 lg:pl-5">
                <PostureFact
                  label="firewall"
                  tip="Host firewall (ufw or nftables) — filters inbound connections."
                  value={fwLabel}
                  tone={fwTone}
                  tag={<Tag title={firewall?.detail}>{firewall?.backend ?? "no backend"}</Tag>}
                  hint={firewallHint(firewall)}
                  title={firewall?.detail}
                />
                <PostureFact
                  label="ssh"
                  tip="sshd — the remote login service. Inactive means nothing accepts remote shell logins."
                  value={ssh ? (sshActive ? "ACTIVE" : "INACTIVE") : DASH}
                  tone={sshActive ? (sshRisky ? "amber" : "mint") : undefined}
                  tag={<Tag>port {ssh?.port ?? DASH}</Tag>}
                  hint={
                    ssh
                      ? sshActive
                        ? `password auth ${yesNo(ssh.password_auth)} · root login ${yesNo(
                            ssh.root_login,
                          )} · ${ssh.authorized_keys ?? DASH} key${
                            ssh.authorized_keys === 1 ? "" : "s"
                          } · key perms ${ssh.perms_ok == null ? DASH : ssh.perms_ok ? "ok" : "loose"}`
                        : "sshd is not running — no remote shell logins accepted"
                      : DASH
                  }
                  title={
                    sshActive
                      ? "password auth = PasswordAuthentication · root login = PermitRootLogin · keys = entries in authorized_keys · key perms = permissions on ~/.ssh and authorized_keys"
                      : undefined
                  }
                />
                <PostureFact
                  label="vpn"
                  tip="A VPN tunnel interface that is up. When inactive, traffic leaves through the normal network."
                  value={vpn?.active ? "ACTIVE" : "INACTIVE"}
                  tone={vpn?.active ? "mint" : undefined}
                  tag={vpn?.iface ? <Tag tone="cyan">{vpn.iface}</Tag> : undefined}
                  hint={
                    vpn?.active
                      ? `traffic is routed through ${vpn.iface ?? "the tunnel"}`
                      : "no VPN tunnel interface is up"
                  }
                />
                <PostureFact
                  label="mac / lsm"
                  tip="Linux Security Modules — mandatory access control. AppArmor confines what each program can touch, so a compromised app cannot freely read your files. Arch ships AppArmor by default."
                  value={macState}
                  tone={mac?.active ? "mint" : undefined}
                  hint={mac ? (lsm[0] ?? DASH) : "LSM telemetry unavailable"}
                  title={[...(mac?.note ? [mac.note] : []), ...lsm].join("\n") || undefined}
                />
                <PostureFact
                  label="failed logins"
                  tip="Failed SSH login attempts since boot (journalctl -b _COMM=sshd). 20 or more raises a warning."
                  value={failedLogins?.count ?? DASH}
                  tone={loginTone}
                  tag={
                    loginCount === 0 ? (
                      <Tag tone="mint">clean</Tag>
                    ) : loginCount > 20 ? (
                      <Tag tone="amber">attention</Tag>
                    ) : (
                      <Tag>low</Tag>
                    )
                  }
                  hint={
                    loginCount === 0
                      ? "none since boot"
                      : `${loginCount} since boot · ${
                          loginCount > 20 ? "review the log" : "below the 20-login alert threshold"
                        }`
                  }
                  title={recentLogins.length > 0 ? recentLogins.join("\n") : undefined}
                />
                <PostureFact
                  label="exposed sockets"
                  tip="Listening sockets bound to something other than loopback — reachable from other machines on the network. The per-socket breakdown is in the NETWORK panel."
                  value={exposures ? exposures.exposed : DASH}
                  tone={
                    !exposures
                      ? undefined
                      : exposures.critical > 0
                        ? "danger"
                        : exposures.exposed > 0
                          ? "amber"
                          : "mint"
                  }
                  hint={
                    !exposures
                      ? "no exposure data"
                      : exposures.critical > 0
                        ? `${exposures.critical} critical of ${exposures.exposed} exposed (${exposures.total} listening) — see NETWORK · exposure`
                        : exposures.exposed > 0
                          ? `${exposures.exposed} of ${exposures.total} listening sockets — see NETWORK · exposure for the socket list`
                          : `nothing exposed beyond localhost (${exposures.total} listening)`
                  }
                  title="A bind address other than loopback. Critical = remote-access or database port on a non-loopback address."
                />
              </dl>
            </div>
          </section>


          {/* (b) findings, bucketed by severity, plain-language labels */}
          <section className="space-y-2">
            <SectionTitle
              tone="danger"
              right={
                <span className="text-[9.5px] uppercase tracking-[0.12em]">
                  {groups.length} issue group{groups.length === 1 ? "" : "s"} · expand for detail &amp;
                  fix
                </span>
              }
            >
              findings · most important first
            </SectionTitle>
            {groups.length === 0 ? (
              <div className="rounded-[2px] border border-edge bg-panel-2 px-3 py-5 text-center text-[10px] uppercase tracking-[0.2em] text-muted-foreground/70">
                no findings
              </div>
            ) : (
              <div className="space-y-3">
                {buckets.map((bucket) =>
                  bucket.groups.length === 0 ? null : (
                    <div key={bucket.severity} className="space-y-1.5">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={bucket.severity} className="shrink-0" />
                        <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                          {SEVERITY_HEADING[bucket.severity]}
                        </span>
                        <span aria-hidden className="h-px min-w-3 flex-1 bg-edge" />
                      </div>
                      <div className="space-y-1">
                        {bucket.groups.map((group) => {
                          const open = Boolean(expandedGroups[group.id]);
                          const first = group.items[0];
                          return (
                            <div
                              key={group.id}
                              className={cn(
                                "overflow-hidden rounded-[2px] border bg-panel-2",
                                open ? "border-edge-bright" : "border-edge",
                              )}
                            >
                              <button
                                type="button"
                                aria-expanded={open}
                                onClick={() =>
                                  setExpandedGroups((prev) => ({
                                    ...prev,
                                    [group.id]: !prev[group.id],
                                  }))
                                }
                                className="flex w-full flex-wrap items-center gap-x-2 gap-y-1 px-2.5 py-1.5 text-left transition-colors hover:bg-fg/[0.03] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-danger/50"
                              >
                                <span
                                  aria-hidden
                                  className={cn(
                                    "w-2 shrink-0 text-[10px]",
                                    open ? "text-danger" : "text-fg/55",
                                  )}
                                >
                                  {open ? "▾" : "▸"}
                                </span>
                                <span
                                  className="text-[11.5px] font-medium leading-snug text-fg"
                                  title={group.id}
                                >
                                  {issueLabel(group.id)}
                                </span>
                                {group.items.length > 1 ? (
                                  <span
                                    className="rounded-[2px] border border-edge bg-bg px-1.5 py-[1px] text-[9.5px] tabular-nums text-muted-foreground"
                                    title={`${group.items.length} findings share this issue`}
                                  >
                                    ×{group.items.length}
                                  </span>
                                ) : null}
                                <Tag className="ml-auto shrink-0">
                                  {categoryLabel(first?.category ?? "")}
                                </Tag>
                                <span
                                  className="block w-full truncate pl-4 text-[10.5px] leading-snug text-muted-foreground"
                                  title={first?.title}
                                >
                                  {first?.title ?? DASH}
                                </span>
                              </button>
                              {open ? (
                                <div className="border-t border-edge/70">
                                  {group.items.map((finding, index) => {
                                    const rowKey = `${group.id}:${index}`;
                                    return (
                                      <FindingRow
                                        key={rowKey}
                                        finding={finding}
                                        open={Boolean(expandedRows[rowKey])}
                                        onToggle={() =>
                                          setExpandedRows((prev) => ({
                                            ...prev,
                                            [rowKey]: !prev[rowKey],
                                          }))
                                        }
                                      />
                                    );
                                  })}
                                </div>
                              ) : null}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ),
                )}
              </div>
            )}
          </section>

          {/* (c) hardening */}
          {hardening ? (
            <section className="space-y-2">
              <SectionTitle tone="amber">hardening</SectionTitle>
              <HardeningCard hardening={hardening} />
            </section>
          ) : null}

          {/* (d) sensitive files & shell */}
          {sensitive ? (
            <section className="space-y-2">
              <SectionTitle tone="amber">sensitive files &amp; shell</SectionTitle>
              <div className="grid items-start gap-3 xl:grid-cols-12">
                <div className="min-w-0 xl:col-span-7">
                  <SensitivePathsCard sensitive={sensitive} />
                </div>
                <div className="min-w-0 space-y-3 xl:col-span-5">
                  <RcLintCard sensitive={sensitive} />
                  <PathEnvCard sensitive={sensitive} />
                </div>
              </div>
            </section>
          ) : null}
        </div>
      ) : sec.loading ? null : (
        <div className="flex min-h-[52vh] items-center justify-center text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
          no security data
        </div>
      )}
    </Panel>
  );
}