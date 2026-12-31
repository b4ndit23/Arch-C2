// HYPRLAND — live compositor state, open clients, parsed config and guarded
// config edits (windowrule add / windowrule set / bind set: backup + verify,
// never auto-reload) plus the two gated config actions: verify (safe) and
// reload (two-step confirm).

import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";

import { SectionTitle, Stat, Tag } from "@/components/Bits";
import { Panel } from "@/components/Panel";
import { apiPost, useApi } from "@/lib/api";
import { DASH, clip, relTime, shortTime } from "@/lib/format";
import type {
  ActionResult,
  HyprBind,
  HyprBindSetData,
  HyprClient,
  HyprReloadData,
  HyprVerifyData,
  HyprWindowRule,
  HyprWindowRuleAddData,
  HyprWindowRuleSetData,
  HyprlandData,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const TH =
  "whitespace-nowrap px-2 py-1 text-left text-[9.5px] font-medium uppercase tracking-[0.14em] text-muted-foreground";
const TD = "whitespace-nowrap px-2 py-[5px] align-top text-[10.5px] leading-snug";
const TD_MID = "whitespace-nowrap px-2 py-[5px] align-middle text-[10.5px] leading-snug";

const BTN =
  "inline-flex items-center gap-1.5 rounded-[2px] border px-2 py-1 text-[10px] uppercase leading-none tracking-[0.16em] transition-colors disabled:cursor-not-allowed disabled:opacity-40";
const BTN_CYAN = "border-cyan/40 bg-cyan/10 text-cyan hover:bg-cyan/20";
const BTN_PINK = "border-pink/40 bg-pink/10 text-pink hover:bg-pink/20";
const BTN_DANGER = "border-danger/50 bg-danger/15 text-danger hover:bg-danger/25";
const BTN_GHOST = "border-edge text-muted-foreground hover:border-fg/30 hover:text-fg";
const INPUT =
  "h-6 w-full rounded-[2px] border border-edge bg-bg px-1.5 text-[10.5px] text-fg outline-none focus:border-pink/50 placeholder:text-muted-foreground/50 disabled:opacity-50";

interface RuleFormState {
  float: boolean;
  pin: boolean;
  center: boolean;
  sizeOn: boolean;
  sizeW: string;
  sizeH: string;
  opacityOn: boolean;
  opacityActive: string;
  opacityInactive: string;
  name: string;
}

function initialRuleForm(client: HyprClient): RuleFormState {
  const w = Number.isInteger(client.width) && client.width >= 50 ? client.width : 950;
  const h = Number.isInteger(client.height) && client.height >= 50 ? client.height : 700;
  return {
    float: true,
    pin: false,
    center: false,
    sizeOn: false,
    sizeW: String(w),
    sizeH: String(h),
    opacityOn: false,
    opacityActive: "0.9",
    opacityInactive: "0.6",
    name: "",
  };
}

/** Form-only validation; the server/CLI still validate every value. */
function ruleFormError(form: RuleFormState): string | null {
  if (!form.float && !form.pin && !form.center && !form.sizeOn && !form.opacityOn) {
    return "pick at least one property (float, pin, center, size, opacity)";
  }
  if (form.sizeOn) {
    const w = Number(form.sizeW);
    const h = Number(form.sizeH);
    if (
      !Number.isInteger(w) || !Number.isInteger(h) ||
      w < 50 || w > 10000 || h < 50 || h > 10000
    ) {
      return "size must be whole numbers between 50 and 10000";
    }
  }
  if (form.opacityOn) {
    const active = Number(form.opacityActive);
    const inactive = Number(form.opacityInactive);
    if (
      !Number.isFinite(active) || !Number.isFinite(inactive) ||
      active < 0 || active > 1 || inactive < 0 || inactive > 1
    ) {
      return "opacity must be between 0 and 1";
    }
  }
  const name = form.name.trim();
  if (name && !/^[a-z0-9-]{1,32}$/.test(name)) {
    return "name: lowercase letters, digits and dashes only (max 32)";
  }
  return null;
}

/** Compact opaque badge used for client classes and rule names. */
const MINI_TAG_PINK =
  "inline-block max-w-full truncate rounded-[2px] border border-pink/35 bg-bg px-1 py-[1px] font-mono text-[9px] leading-none tracking-[0.02em] text-pink";

/** Small inline state badge (compact replacement for Tag inside dense rows). */
function MiniBadge({
  tone = "muted",
  title,
  children,
}: {
  tone?: "pink" | "cyan" | "amber" | "mint" | "muted";
  title?: string;
  children: ReactNode;
}) {
  const look =
    tone === "cyan"
      ? "border-cyan/40 text-cyan"
      : tone === "amber"
        ? "border-amber/40 text-amber"
        : tone === "mint"
          ? "border-mint/40 text-mint"
          : tone === "pink"
            ? "border-pink/40 text-pink"
            : "border-edge text-muted-foreground";
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-[16px] shrink-0 items-center rounded-[2px] border bg-bg px-1 text-[8.5px] uppercase leading-none tracking-[0.06em]",
        look,
      )}
    >
      {children}
    </span>
  );
}

interface RuleEditFormState {
  name: string;
  classRe: string;
  titleRe: string;
  float: boolean;
  pin: boolean;
  center: boolean;
  sizeOn: boolean;
  sizeW: string;
  sizeH: string;
  opacityOn: boolean;
  opacityActive: string;
  opacityInactive: string;
}

function parseOpacityValue(value: unknown): { active: number; inactive: number } | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const parts = trimmed.split(/\s+/);
    if (parts.length === 1) {
      const active = Number(parts[0]);
      return Number.isFinite(active) ? { active, inactive: active } : null;
    }
    if (parts.length === 2) {
      const active = Number(parts[0]);
      const inactive = Number(parts[1]);
      return Number.isFinite(active) && Number.isFinite(inactive) ? { active, inactive } : null;
    }
    return null;
  }
  if (Array.isArray(value) && value.length === 2) {
    const active = Number(value[0]);
    const inactive = Number(value[1]);
    return Number.isFinite(active) && Number.isFinite(inactive) ? { active, inactive } : null;
  }
  return null;
}

/** Prefill the edit form from the rule summary the CLI parsed. */
function ruleEditFromRule(rule: HyprWindowRule): RuleEditFormState {
  const match = rule.match ?? {};
  const props = rule.props ?? {};
  const size =
    Array.isArray(props.size) &&
    props.size.length === 2 &&
    props.size.every((value) => typeof value === "number" && Number.isFinite(value))
      ? ([Number(props.size[0]), Number(props.size[1])] as [number, number])
      : null;
  const opacity = parseOpacityValue(props.opacity);
  return {
    name: typeof rule.name === "string" ? rule.name : "",
    classRe: typeof match.class === "string" ? match.class : "",
    titleRe: typeof match.title === "string" ? match.title : "",
    float: props.float === true,
    pin: props.pin === true,
    center: props.center === true,
    sizeOn: size !== null,
    sizeW: size ? String(size[0]) : "950",
    sizeH: size ? String(size[1]) : "700",
    opacityOn: opacity !== null,
    opacityActive: opacity ? String(opacity.active) : "0.9",
    opacityInactive: opacity ? String(opacity.inactive) : "0.6",
  };
}

/**
 * Build a `windowrule set` patch containing only changed fields.
 * false removes float/pin/center; null removes size/opacity.
 */
function buildRulePatch(
  base: RuleEditFormState,
  form: RuleEditFormState,
): { patch: Record<string, unknown>; error: string | null } {
  const patch: Record<string, unknown> = {};
  const name = form.name.trim();
  if (!name) {
    if (base.name.trim()) {
      return { patch, error: "name is required (lowercase letters, digits, dashes; max 32)" };
    }
  } else if (!/^[a-z0-9-]{1,32}$/.test(name)) {
    return { patch, error: "name: lowercase letters, digits and dashes only (max 32)" };
  }
  if (name !== base.name.trim()) patch.name = name;

  const classRe = form.classRe;
  const titleRe = form.titleRe;
  if (classRe !== base.classRe) {
    if (!classRe) {
      return { patch, error: "class match cannot be removed here — enter a regex or keep the current one" };
    }
    if (classRe.length > 200 || /[\u0000-\u001f\u007f]/.test(classRe)) {
      return { patch, error: "class regex must be 1-200 printable characters" };
    }
    patch.class = classRe;
  }
  if (titleRe !== base.titleRe) {
    if (!titleRe) {
      return { patch, error: "title match cannot be removed here — enter a regex or keep the current one" };
    }
    if (titleRe.length > 200 || /[\u0000-\u001f\u007f]/.test(titleRe)) {
      return { patch, error: "title regex must be 1-200 printable characters" };
    }
    patch.title = titleRe;
  }

  (["float", "pin", "center"] as const).forEach((key) => {
    if (form[key] !== base[key]) patch[key] = form[key];
  });

  let nextSize: [number, number] | null = null;
  if (form.sizeOn) {
    const w = Number(form.sizeW);
    const h = Number(form.sizeH);
    if (
      form.sizeW.trim() === "" ||
      form.sizeH.trim() === "" ||
      !Number.isInteger(w) ||
      !Number.isInteger(h) ||
      w < 50 ||
      w > 10000 ||
      h < 50 ||
      h > 10000
    ) {
      return { patch, error: "size must be whole numbers between 50 and 10000" };
    }
    nextSize = [w, h];
  }
  const baseSize: [number, number] | null = base.sizeOn
    ? [Number(base.sizeW), Number(base.sizeH)]
    : null;
  if (nextSize === null) {
    if (baseSize !== null) patch.size = null;
  } else if (!baseSize || baseSize[0] !== nextSize[0] || baseSize[1] !== nextSize[1]) {
    patch.size = nextSize;
  }

  let nextOpacity: [number, number] | null = null;
  if (form.opacityOn) {
    if (form.opacityActive.trim() === "" || form.opacityInactive.trim() === "") {
      return { patch, error: "opacity needs both active and inactive values (0..1)" };
    }
    const active = Number(form.opacityActive);
    const inactive = Number(form.opacityInactive);
    if (
      !Number.isFinite(active) ||
      !Number.isFinite(inactive) ||
      active < 0 ||
      active > 1 ||
      inactive < 0 ||
      inactive > 1
    ) {
      return { patch, error: "opacity must be between 0 and 1" };
    }
    nextOpacity = [active, inactive];
  }
  const baseOpacity: [number, number] | null = base.opacityOn
    ? [Number(base.opacityActive), Number(base.opacityInactive)]
    : null;
  if (nextOpacity === null) {
    if (baseOpacity !== null) patch.opacity = null;
  } else if (
    !baseOpacity ||
    baseOpacity[0] !== nextOpacity[0] ||
    baseOpacity[1] !== nextOpacity[1]
  ) {
    patch.opacity = nextOpacity;
  }

  if (Object.keys(patch).length === 0) {
    return { patch, error: "no changes to save" };
  }
  return { patch, error: null };
}

function FieldLabel({ children }: { children: ReactNode }) {
  return (
    <span className="mb-0.5 block text-[9px] uppercase leading-none tracking-[0.14em] text-muted-foreground/80">
      {children}
    </span>
  );
}

function Check({
  checked,
  onChange,
  label,
  title,
  disabled,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
  title?: string;
  disabled?: boolean;
}) {
  return (
    <label
      title={title}
      className={cn(
        "inline-flex select-none items-center gap-1.5 whitespace-nowrap text-[10.5px] text-fg/90",
        disabled ? "cursor-not-allowed opacity-40" : "cursor-pointer",
      )}
    >
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
        className="size-3 accent-pink"
      />
      {label}
    </label>
  );
}

function useNowTick(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(timer);
  }, [ms]);
  return now;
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
        "flex items-start gap-1.5 rounded-[2px] border px-2 py-1.5 text-[10px] leading-snug",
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

type EditCardTone = "mint" | "amber" | "danger";

interface EditOutcomeStatus {
  label: string;
  tagTone: "mint" | "amber" | "danger" | undefined;
  cardTone: EditCardTone;
}

/** Collapse the old verify/saved/stale/editable tag pile into one honest status. */
function editOutcomeStatus({
  resOk,
  hasData,
  dataOk,
  changed,
  verified,
  verifyFailed,
  stale,
  editable,
}: {
  resOk: boolean;
  hasData: boolean;
  dataOk?: boolean;
  changed?: boolean;
  verified?: boolean;
  verifyFailed?: boolean;
  stale?: boolean;
  editable?: boolean;
}): EditOutcomeStatus {
  if (!hasData) {
    return resOk
      ? { label: "done", tagTone: "mint", cardTone: "mint" }
      : { label: "failed", tagTone: "danger", cardTone: "danger" };
  }
  if (!resOk || dataOk === false) {
    if (stale) return { label: "stale", tagTone: "amber", cardTone: "amber" };
    if (editable === false) return { label: "not editable", tagTone: "amber", cardTone: "amber" };
    if (verifyFailed) return { label: "verify failed", tagTone: "danger", cardTone: "danger" };
    return { label: "not saved", tagTone: "danger", cardTone: "danger" };
  }
  if (!changed) return { label: "no changes", tagTone: undefined, cardTone: "amber" };
  if (verified) return { label: "saved · verified", tagTone: "mint", cardTone: "mint" };
  return { label: "saved · unverified", tagTone: "amber", cardTone: "amber" };
}

function EditOutcomeHeader({
  status,
  durationMs,
  extra,
}: {
  status: EditOutcomeStatus;
  durationMs: number;
  extra?: ReactNode;
}) {
  return (
    <>
      <Tag tone={status.tagTone}>{status.label}</Tag>
      {extra}
      <Tag className="ml-auto tabular-nums">{durationMs}ms</Tag>
    </>
  );
}

function ResultCard({
  ok,
  title,
  status,
  tone,
  children,
}: {
  ok: boolean;
  title: string;
  status?: ReactNode;
  tone?: EditCardTone;
  children: ReactNode;
}) {
  const cardTone = tone ?? (ok ? "mint" : "danger");
  return (
    <div
      className={cn(
        "min-w-0 rounded-[2px] border px-2.5 py-2 text-[10.5px] leading-snug",
        cardTone === "mint"
          ? "border-mint/35 bg-mint-soft"
          : cardTone === "amber"
            ? "border-amber/35 bg-amber-soft"
            : "border-danger/35 bg-danger-soft",
      )}
    >
      <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
        <span className="text-[9.5px] uppercase tracking-[0.18em] text-muted-foreground">{title}</span>
        {status ?? <Tag tone={ok ? "mint" : "danger"}>{ok ? "ok" : "failed"}</Tag>}
      </div>
      {children}
    </div>
  );
}

function ErrorLines({ items, label }: { items: string[]; label: string }) {
  if (items.length === 0) return null;
  return (
    <div className="mt-1.5">
      <div className="text-[9.5px] uppercase tracking-[0.16em] text-danger/80">
        {label} · {items.length}
      </div>
      <ul className="mt-1 space-y-0.5">
        {items.map((item, index) => (
          <li key={`${label}-${index}`} className="break-all font-mono text-[10px] text-danger">
            {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

function RuleResultCard({
  client,
  res,
}: {
  client: HyprClient;
  res: ActionResult<HyprWindowRuleAddData>;
}) {
  const data = res.result.data;
  const ok = Boolean(res.ok && data?.ok);
  const status = editOutcomeStatus({
    resOk: res.ok,
    hasData: Boolean(data),
    dataOk: data?.ok,
    changed: data?.changed,
    verified: data?.verified,
    verifyFailed: Boolean(
      data && data.verified === false &&
        ((data.verify_errors?.length ?? 0) > 0 || /verify/i.test(data.error ?? "")),
    ),
  });
  const applied = data?.applied ?? null;
  const liveProps: { key: "float" | "pin" | "center" | "size" | "opacity"; label: string }[] = [
    { key: "float", label: "float" },
    { key: "pin", label: "pin" },
    { key: "center", label: "center" },
    { key: "size", label: "size" },
    { key: "opacity", label: "opacity" },
  ];
  const present = liveProps.filter((prop) => applied?.[prop.key]);
  return (
    <ResultCard
      ok={ok}
      tone={status.cardTone}
      title={`windowrule add · ${client.class || client.address}`}
      status={
        <EditOutcomeHeader
          status={status}
          durationMs={res.result.duration_ms}
          extra={
            applied ? (
              <Tag tone={applied.live === true ? "mint" : applied.live === false ? "amber" : undefined}>
                live {applied.live === true ? "applied" : applied.live === false ? "partial" : "skipped"}
              </Tag>
            ) : null
          }
        />
      }
    >
      {data?.error ? <div className="text-[10px] text-danger">{data.error}</div> : null}
      {data?.rule?.raw ? (
        <code className="block break-all font-mono text-[10px] leading-snug text-fg/80">{data.rule.raw}</code>
      ) : null}
      {data?.backup ? (
        <div className="mt-1 break-all font-mono text-[10px] text-muted-foreground">backup · {data.backup}</div>
      ) : null}
      {present.length > 0 ? (
        <div className="mt-1.5 flex flex-wrap items-center gap-1">
          {present.map((prop) => {
            const info = applied?.[prop.key];
            return (
              <Tag
                key={prop.key}
                tone={info?.live ? "mint" : "amber"}
                title={info?.note ?? undefined}
              >
                {prop.label} {info?.live ? "live" : "not live"}
              </Tag>
            );
          })}
        </div>
      ) : null}
      {applied?.note && !ok ? (
        <div className="mt-1 text-[10px] leading-snug text-amber">{applied.note}</div>
      ) : null}
      {applied?.notes && applied.notes.length > 0 ? (
        <ul className="mt-1 space-y-0.5">
          {applied.notes.map((note) => (
            <li key={note} className="break-words text-[10px] leading-snug text-amber">
              ! {note}
            </li>
          ))}
        </ul>
      ) : null}
      <ErrorLines items={data?.verify_errors ?? []} label="verify errors" />
      {ok && data ? (
        <div className="mt-1.5 text-[9.5px] leading-snug text-muted-foreground/80">
          {!data.changed
            ? "no changes written · file left untouched"
            : applied?.live === true
              ? "applied to this window now · reload Hyprland manually for future windows"
              : "saved to disk · reload Hyprland manually to apply"}
        </div>
      ) : null}
      {res.result.warnings.length > 0 ? (
        <div className="mt-1 space-y-0.5">
          {res.result.warnings.map((warning) => (
            <div key={warning} className="text-[10px] text-amber">
              ! {warning}
            </div>
          ))}
        </div>
      ) : null}
    </ResultCard>
  );
}

function BindResultCard({
  label,
  res,
}: {
  label: string;
  res: ActionResult<HyprBindSetData>;
}) {
  const data = res.result.data;
  const ok = Boolean(res.ok && data?.ok);
  const status = editOutcomeStatus({
    resOk: res.ok,
    hasData: Boolean(data),
    dataOk: data?.ok,
    changed: data?.changed,
    verified: data?.verified,
    verifyFailed: Boolean(
      data && data.verified === false &&
        ((data.verify_errors?.length ?? 0) > 0 || /verify/i.test(data.error ?? "")),
    ),
    stale: data?.stale,
  });
  return (
    <ResultCard
      ok={ok}
      tone={status.cardTone}
      title={`bind edit · ${label}`}
      status={<EditOutcomeHeader status={status} durationMs={res.result.duration_ms} />}
    >
      {data?.error ? <div className="text-[10px] text-danger">{data.error}</div> : null}
      {data?.raw && ok ? (
        <code className="block break-all font-mono text-[10px] leading-snug text-fg/80">{data.raw}</code>
      ) : null}
      {data?.backup ? (
        <div className="mt-1 break-all font-mono text-[10px] text-muted-foreground">backup · {data.backup}</div>
      ) : null}
      {data?.stale && data.current_raw ? (
        <div className="mt-1 break-all font-mono text-[10px] text-amber">current line · {data.current_raw}</div>
      ) : null}
      <ErrorLines items={data?.verify_errors ?? []} label="verify errors" />
      {ok && data ? (
        <div className="mt-1.5 text-[9.5px] leading-snug text-muted-foreground/80">
          {data.changed
            ? "saved to disk · reload Hyprland manually to apply"
            : "no changes written · file left untouched"}
        </div>
      ) : null}
      {res.result.warnings.length > 0 ? (
        <div className="mt-1 space-y-0.5">
          {res.result.warnings.map((warning) => (
            <div key={warning} className="text-[10px] text-amber">
              ! {warning}
            </div>
          ))}
        </div>
      ) : null}
    </ResultCard>
  );
}

function RuleSetResultCard({
  label,
  res,
}: {
  label: string;
  res: ActionResult<HyprWindowRuleSetData>;
}) {
  const data = res.result.data;
  const ok = Boolean(res.ok && data?.ok);
  const status = editOutcomeStatus({
    resOk: res.ok,
    hasData: Boolean(data),
    dataOk: data?.ok,
    changed: data?.changed,
    verified: data?.verified,
    verifyFailed: Boolean(
      data && data.verified === false &&
        ((data.verify_errors?.length ?? 0) > 0 || /verify/i.test(data.error ?? "")),
    ),
    stale: data?.stale,
    editable: data?.editable,
  });
  return (
    <ResultCard
      ok={ok}
      tone={status.cardTone}
      title={`windowrule edit · ${label}`}
      status={<EditOutcomeHeader status={status} durationMs={res.result.duration_ms} />}
    >
      {data?.error ? <div className="break-words text-[10px] text-danger">{data.error}</div> : null}
      {data?.before?.raw ? (
        <div className="mt-1">
          <div className="text-[9px] uppercase tracking-[0.16em] text-muted-foreground/80">before</div>
          <code className="block break-all font-mono text-[10px] leading-snug text-muted-foreground">
            {data.before.raw}
          </code>
        </div>
      ) : null}
      {data?.after?.raw ? (
        <div className="mt-1">
          <div className="text-[9px] uppercase tracking-[0.16em] text-muted-foreground/80">after</div>
          <code className="block break-all font-mono text-[10px] leading-snug text-fg/80">{data.after.raw}</code>
        </div>
      ) : null}
      {data?.stale && data.current_raw ? (
        <div className="mt-1 break-all font-mono text-[10px] text-amber">current rule · {data.current_raw}</div>
      ) : null}
      {data?.editable_reason ? (
        <div className="mt-1 text-[10px] leading-snug text-amber">{data.editable_reason}</div>
      ) : null}
      {data?.backup ? (
        <div className="mt-1 break-all font-mono text-[10px] text-muted-foreground">backup · {data.backup}</div>
      ) : null}
      <ErrorLines items={data?.verify_errors ?? []} label="verify errors" />
      {ok && data ? (
        <div className="mt-1.5 text-[9.5px] leading-snug text-muted-foreground/80">
          {data.changed
            ? "saved to disk · reload Hyprland manually to apply"
            : "no changes written · file left untouched"}
        </div>
      ) : null}
      {res.result.warnings.length > 0 ? (
        <div className="mt-1 space-y-0.5">
          {res.result.warnings.map((warning) => (
            <div key={warning} className="text-[10px] text-amber">
              ! {warning}
            </div>
          ))}
        </div>
      ) : null}
    </ResultCard>
  );
}

function RuleMenu({
  client,
  form,
  busy,
  error,
  onChange,
  onAccept,
  onCancel,
}: {
  client: HyprClient;
  form: RuleFormState;
  busy: boolean;
  error: string | null;
  onChange: (patch: Partial<RuleFormState>) => void;
  onAccept: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="rounded-[2px] border border-pink/30 bg-bg px-2.5 py-2">
      <div className="mb-1.5 flex flex-wrap items-center gap-2">
        <span className="text-[9.5px] uppercase tracking-[0.16em] text-pink">new window rule</span>
        <span className="font-mono text-[10px] text-muted-foreground">
          class {client.class || DASH} · {client.address}
        </span>
        <button
          type="button"
          onClick={onCancel}
          disabled={busy}
          className="ml-auto text-[10px] uppercase tracking-[0.14em] text-muted-foreground hover:text-fg disabled:opacity-40"
        >
          close
        </button>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex items-center gap-3">
          <Check checked={form.float} onChange={(value) => onChange({ float: value })} label="Float" />
          <Check checked={form.pin} onChange={(value) => onChange({ pin: value })} label="Pin" />
          <Check checked={form.center} onChange={(value) => onChange({ center: value })} label="Center" />
        </div>
        <div className="flex items-center gap-2">
          <Check checked={form.sizeOn} onChange={(value) => onChange({ sizeOn: value })} label="Size" />
          <input
            aria-label="Window width"
            type="number"
            min={50}
            max={10000}
            step={1}
            disabled={!form.sizeOn || busy}
            value={form.sizeW}
            onChange={(event) => onChange({ sizeW: event.target.value })}
            className={cn(INPUT, "w-20 tabular-nums")}
          />
          <span className="text-[10px] text-muted-foreground">×</span>
          <input
            aria-label="Window height"
            type="number"
            min={50}
            max={10000}
            step={1}
            disabled={!form.sizeOn || busy}
            value={form.sizeH}
            onChange={(event) => onChange({ sizeH: event.target.value })}
            className={cn(INPUT, "w-20 tabular-nums")}
          />
        </div>
        <div className="flex items-center gap-2">
          <Check checked={form.opacityOn} onChange={(value) => onChange({ opacityOn: value })} label="Opacity" />
          <input
            aria-label="Active opacity"
            type="number"
            min={0}
            max={1}
            step={0.05}
            disabled={!form.opacityOn || busy}
            value={form.opacityActive}
            onChange={(event) => onChange({ opacityActive: event.target.value })}
            className={cn(INPUT, "w-16 tabular-nums")}
            title="active window opacity (0..1)"
          />
          <input
            aria-label="Inactive opacity"
            type="number"
            min={0}
            max={1}
            step={0.05}
            disabled={!form.opacityOn || busy}
            value={form.opacityInactive}
            onChange={(event) => onChange({ opacityInactive: event.target.value })}
            className={cn(INPUT, "w-16 tabular-nums")}
            title="inactive window opacity (0..1)"
          />
        </div>
        <div className="min-w-44 flex-1">
          <FieldLabel>name (optional)</FieldLabel>
          <input
            aria-label="Rule name"
            value={form.name}
            disabled={busy}
            spellCheck={false}
            autoComplete="off"
            onChange={(event) => onChange({ name: event.target.value })}
            placeholder="auto (e.g. alacritty-2)"
            className={INPUT}
          />
        </div>
      </div>
      {error ? (
        <div className="mt-1.5">
          <PanelNote tone="danger">{error}</PanelNote>
        </div>
      ) : null}
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <button type="button" onClick={onAccept} disabled={busy} className={cn(BTN, BTN_CYAN)}>
          {busy ? <span className="blink">applying…</span> : "ACCEPT"}
        </button>
        <button type="button" onClick={onCancel} disabled={busy} className={cn(BTN, BTN_GHOST)}>
          CANCEL
        </button>
        <span className="text-[9.5px] leading-snug text-muted-foreground/80">
          writes hl.window_rule(match.class = ^{client.class || "class"}$) · backup + Hyprland --verify-config before
          save · applies to this window now · never reloads
        </span>
      </div>
    </div>
  );
}

export default function Hyprland() {
  const now = useNowTick(15000);
  const hypr = useApi<HyprlandData>("/api/hyprland", { refreshMs: 5000 });
  const data = hypr.data;

  const [bindFilter, setBindFilter] = useState("");
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyRes, setVerifyRes] = useState<ActionResult<HyprVerifyData> | null>(null);
  const [verifyErr, setVerifyErr] = useState<string | null>(null);
  const [reloadConfirm, setReloadConfirm] = useState(false);
  const [reloadBusy, setReloadBusy] = useState(false);
  const [reloadRes, setReloadRes] = useState<ActionResult<HyprReloadData> | null>(null);
  const [reloadErr, setReloadErr] = useState<string | null>(null);

  const [ruleTarget, setRuleTarget] = useState<string | null>(null);
  const [ruleForm, setRuleForm] = useState<RuleFormState | null>(null);
  const [ruleBusy, setRuleBusy] = useState<string | null>(null);
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [ruleOutcome, setRuleOutcome] = useState<{
    client: HyprClient;
    res: ActionResult<HyprWindowRuleAddData>;
  } | null>(null);

  const [bindEditLine, setBindEditLine] = useState<number | null>(null);
  const [bindExpectRaw, setBindExpectRaw] = useState("");
  const [bindForm, setBindForm] = useState({ mods: "", key: "", dispatcher: "", arg: "" });
  const [bindBusy, setBindBusy] = useState(false);
  const [bindError, setBindError] = useState<string | null>(null);
  const [bindOutcome, setBindOutcome] = useState<{
    label: string;
    res: ActionResult<HyprBindSetData>;
  } | null>(null);

  const [ruleEditLine, setRuleEditLine] = useState<number | null>(null);
  const [ruleEditExpectRaw, setRuleEditExpectRaw] = useState("");
  const [ruleEditBase, setRuleEditBase] = useState<RuleEditFormState | null>(null);
  const [ruleEditForm, setRuleEditForm] = useState<RuleEditFormState | null>(null);
  const [ruleEditBusy, setRuleEditBusy] = useState(false);
  const [ruleEditError, setRuleEditError] = useState<string | null>(null);
  const [ruleEditOutcome, setRuleEditOutcome] = useState<{
    label: string;
    res: ActionResult<HyprWindowRuleSetData>;
  } | null>(null);
  const [ruleEditFocusTick, setRuleEditFocusTick] = useState(0);
  const ruleEditEditorRef = useRef<HTMLDivElement | null>(null);

  const binds = data?.config.binds ?? [];
  const clients = data?.clients ?? [];
  const rulesByLine = useMemo(() => {
    const map = new Map<number, HyprWindowRule>();
    for (const rule of data?.config.windowrules ?? []) {
      if (!map.has(rule.line)) map.set(rule.line, rule);
    }
    return map;
  }, [data?.config.windowrules]);
  const filteredBinds = useMemo(() => {
    const needle = bindFilter.trim().toLowerCase();
    if (!needle) return binds;
    return binds.filter((bind) =>
      [bind.keys, bind.mods, bind.dispatcher, bind.arg].some((value) =>
        value.toLowerCase().includes(needle),
      ),
    );
  }, [binds, bindFilter]);

  const runVerify = async (): Promise<void> => {
    setVerifyBusy(true);
    setVerifyErr(null);
    try {
      const res = await apiPost<ActionResult<HyprVerifyData>>("/api/action", {
        action: "hyprland.verify",
      });
      setVerifyRes(res);
    } catch (err) {
      setVerifyRes(null);
      setVerifyErr(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifyBusy(false);
    }
  };

  const runReload = async (): Promise<void> => {
    setReloadBusy(true);
    setReloadErr(null);
    try {
      const res = await apiPost<ActionResult<HyprReloadData>>("/api/action", {
        action: "hyprland.reload",
        confirm: true,
      });
      setReloadRes(res);
      setReloadConfirm(false);
      hypr.refresh();
    } catch (err) {
      setReloadRes(null);
      setReloadErr(err instanceof Error ? err.message : String(err));
      setReloadConfirm(false);
    } finally {
      setReloadBusy(false);
    }
  };

  const openRuleMenu = (client: HyprClient): void => {
    if (ruleTarget === client.address) {
      setRuleTarget(null);
      setRuleForm(null);
      setRuleError(null);
      return;
    }
    setRuleTarget(client.address);
    setRuleForm(initialRuleForm(client));
    setRuleError(null);
  };

  const submitRule = async (client: HyprClient): Promise<void> => {
    if (!ruleForm || ruleBusy) return;
    const invalid = ruleFormError(ruleForm);
    if (invalid) {
      setRuleError(invalid);
      return;
    }
    setRuleBusy(client.address);
    setRuleError(null);
    const payload: Record<string, unknown> = {
      action: "hyprland.windowrule.add",
      address: client.address,
    };
    if (ruleForm.float) payload.float = true;
    if (ruleForm.pin) payload.pin = true;
    if (ruleForm.center) payload.center = true;
    if (ruleForm.sizeOn) {
      payload.size = { w: Number(ruleForm.sizeW), h: Number(ruleForm.sizeH) };
    }
    if (ruleForm.opacityOn) {
      payload.opacity = {
        active: Number(ruleForm.opacityActive),
        inactive: Number(ruleForm.opacityInactive),
      };
    }
    const name = ruleForm.name.trim();
    if (name) payload.name = name;
    try {
      const res = await apiPost<ActionResult<HyprWindowRuleAddData>>("/api/action", payload);
      setRuleOutcome({ client, res });
      if (res.ok && res.result.data?.ok) {
        setRuleTarget(null);
        setRuleForm(null);
      }
      hypr.refresh();
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : String(err));
    } finally {
      setRuleBusy(null);
    }
  };

  const openBindEdit = (bind: HyprBind): void => {
    if (!bind.editable || !bind.raw) return;
    if (bindEditLine === bind.line) {
      setBindEditLine(null);
      setBindError(null);
      return;
    }
    setBindEditLine(bind.line);
    setBindExpectRaw(bind.raw);
    setBindForm({
      mods: bind.mods,
      key: bind.keys,
      dispatcher: bind.dispatcher,
      arg: bind.arg,
    });
    setBindError(null);
  };

  const submitBindEdit = async (bind: HyprBind): Promise<void> => {
    if (bindBusy || bindEditLine !== bind.line) return;
    setBindBusy(true);
    setBindError(null);
    try {
      const res = await apiPost<ActionResult<HyprBindSetData>>("/api/action", {
        action: "hyprland.bind.set",
        line: bind.line,
        expect_raw: bindExpectRaw,
        mods: bindForm.mods,
        key: bindForm.key,
        dispatcher: bindForm.dispatcher,
        arg: bindForm.arg,
      });
      setBindOutcome({
        label: `L${bind.line} · ${[bind.mods, bind.keys].filter(Boolean).join(" + ")}`,
        res,
      });
      if (res.ok && res.result.data?.ok) {
        setBindEditLine(null);
      }
      hypr.refresh();
    } catch (err) {
      setBindError(err instanceof Error ? err.message : String(err));
    } finally {
      setBindBusy(false);
    }
  };

  const focusRuleEdit = (rule: HyprWindowRule): void => {
    if (rule.editable === false || !rule.raw) return;
    if (ruleEditLine !== rule.line) {
      const form = ruleEditFromRule(rule);
      setRuleEditLine(rule.line);
      setRuleEditExpectRaw(rule.raw);
      setRuleEditBase(form);
      setRuleEditForm(form);
      setRuleEditError(null);
    }
    setRuleEditFocusTick((tick) => tick + 1);
  };

  const openRuleEdit = (rule: HyprWindowRule): void => {
    if (rule.editable === false || !rule.raw) return;
    if (ruleEditLine === rule.line) {
      setRuleEditLine(null);
      setRuleEditBase(null);
      setRuleEditForm(null);
      setRuleEditError(null);
      return;
    }
    const form = ruleEditFromRule(rule);
    setRuleEditLine(rule.line);
    setRuleEditExpectRaw(rule.raw);
    setRuleEditBase(form);
    setRuleEditForm(form);
    setRuleEditError(null);
  };

  useEffect(() => {
    if (ruleEditFocusTick === 0 || ruleEditLine === null) return;
    const editor = ruleEditEditorRef.current;
    if (!editor) return;
    editor.scrollIntoView({ block: "nearest", behavior: "smooth" });
    const firstField = editor.querySelector<HTMLInputElement>("input, textarea, select");
    firstField?.focus({ preventScroll: true });
  }, [ruleEditFocusTick, ruleEditLine]);

  const submitRuleEdit = async (rule: HyprWindowRule): Promise<void> => {
    if (ruleEditBusy || ruleEditLine !== rule.line || !ruleEditForm || !ruleEditBase) return;
    const { patch, error } = buildRulePatch(ruleEditBase, ruleEditForm);
    if (error) {
      setRuleEditError(error);
      return;
    }
    setRuleEditBusy(true);
    setRuleEditError(null);
    try {
      const res = await apiPost<ActionResult<HyprWindowRuleSetData>>("/api/action", {
        action: "hyprland.windowrule.set",
        line: rule.line,
        expect_raw: ruleEditExpectRaw,
        patch,
      });
      const data = res.result.data;
      setRuleEditOutcome({
        label: `L${rule.line} · ${rule.name ?? "rule"}`,
        res,
      });
      if (res.ok && data?.ok) {
        setRuleEditLine(null);
        setRuleEditBase(null);
        setRuleEditForm(null);
      } else if (data?.stale || data?.editable === false) {
        // The summary refresh below re-renders the fresh raw; close the stale form.
        setRuleEditLine(null);
        setRuleEditBase(null);
        setRuleEditForm(null);
      }
      hypr.refresh();
    } catch (err) {
      setRuleEditError(err instanceof Error ? err.message : String(err));
    } finally {
      setRuleEditBusy(false);
    }
  };

  const config = data?.config;
  const active = data?.active_window ?? null;
  const verifyData = verifyRes?.result.data ?? null;
  const verifyOk = Boolean(verifyRes?.ok && verifyData?.ok);
  const reloadData = reloadRes?.result.data ?? null;
  const reloadOk = Boolean(reloadRes?.ok && reloadData?.reloaded);
  const running = data?.running ?? false;

  return (
    <Panel
      title="HYPRLAND"
      glyph="04"
      accent="pink"
      loading={hypr.loading && !data}
      error={hypr.error}
      right={
        <span className="flex items-center gap-1.5 uppercase tracking-[0.14em]">
          <Tag tone={running ? "mint" : "danger"}>{running ? "running" : "down"}</Tag>
          <span className="hidden text-[9.5px] text-muted-foreground/70 sm:inline">5s</span>
        </span>
      }
      className="min-h-[72vh]"
    >
      {data ? (
        <div className="space-y-3">
          {data.errors.length > 0 ? (
            <div className="rounded-[2px] border border-danger/40 bg-danger-soft px-2.5 py-2">
              <div className="flex items-center gap-2">
                <Tag tone="danger">config errors</Tag>
                <span className="text-[10px] tabular-nums text-danger">{data.errors.length}</span>
              </div>
              <ul className="mt-1.5 space-y-1">
                {data.errors.map((error, index) => (
                  <li
                    key={`${error}-${index}`}
                    className="break-all font-mono text-[10.5px] leading-snug text-danger"
                  >
                    {error}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {!running ? (
            <PanelNote>
              hyprland is not running · live window and workspace data may be empty; config parsing still
              shown below
            </PanelNote>
          ) : null}

          {(data.warnings ?? []).length > 0 ? (
            <div className="space-y-1">
              {(data.warnings ?? []).map((warning) => (
                <PanelNote key={warning}>{warning}</PanelNote>
              ))}
            </div>
          ) : null}

          {/* Status strip */}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="compositor"
                value={running ? "RUNNING" : "DOWN"}
                hint={data.running ? "hyprctl answers" : "no socket"}
                tone={running ? "mint" : "danger"}
              />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="instance"
                value={data.instance ? clip(data.instance, 12) : DASH}
                hint={data.instance ? clip(data.instance, 28) : "unavailable"}
                title={data.instance ?? undefined}
              />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat label="clients" value={data.clients_count} hint="open windows" tone="pink" />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat label="monitors" value={data.monitors.length} hint="connected outputs" />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat label="workspaces" value={data.workspaces.length} hint="registered" />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="config"
                value={config ? (config.exists ? "EXISTS" : "MISSING") : DASH}
                hint={config?.mtime ? `mtime ${relTime(config.mtime, now)}` : "mtime unavailable"}
                tone={config ? (config.exists ? "mint" : "danger") : undefined}
                title={config?.path}
              />
            </div>
          </div>

          {/* Active window */}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
            <span className="text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
              active window
            </span>
            {active ? (
              <>
                <Tag tone="pink">{active.class || DASH}</Tag>
                <span
                  className="min-w-0 flex-1 truncate text-[11px] text-fg/90"
                  title={active.title}
                >
                  {active.title || DASH}
                </span>
                {active.workspace !== undefined ? (
                  <Tag tone="cyan">ws {String(active.workspace)}</Tag>
                ) : null}
              </>
            ) : (
              <span className="text-[10.5px] text-muted-foreground">no active window</span>
            )}
            <span className="ml-auto truncate text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
              {config ? clip(config.path, 46) : DASH}
            </span>
          </div>

          {/* Monitors + workspaces */}
          <section className="grid gap-3 xl:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]">
            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2">
              <div className="flex items-center gap-2 border-b border-edge px-2.5 py-1.5">
                <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                  monitors
                </span>
                <span className="h-px flex-1 bg-edge" />
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {data.monitors.length}
                </span>
              </div>
              {data.monitors.length === 0 ? (
                <div className="px-2.5 py-4 text-center text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70">
                  no monitors reported
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr className="border-b border-edge/70">
                        <th className={TH}>name</th>
                        <th className={TH}>description</th>
                        <th className={TH}>resolution</th>
                        <th className={TH}>refresh</th>
                        <th className={TH}>pos</th>
                        <th className={TH}>workspace</th>
                        <th className={TH}>scale</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.monitors.map((monitor) => (
                        <tr
                          key={monitor.name}
                          className="border-b border-edge/40 transition-colors last:border-b-0 hover:bg-fg/[0.03]"
                        >
                          <td className={cn(TD, "font-medium text-pink")}>{monitor.name}</td>
                          <td
                            className={cn(TD, "max-w-48 truncate text-muted-foreground")}
                            title={monitor.description}
                          >
                            {monitor.description || DASH}
                          </td>
                          <td className={cn(TD, "tabular-nums")}>
                            {monitor.width}×{monitor.height}
                          </td>
                          <td className={cn(TD, "tabular-nums")}>
                            {monitor.refresh_hz != null ? `${monitor.refresh_hz}Hz` : DASH}
                          </td>
                          <td className={cn(TD, "tabular-nums text-muted-foreground")}>
                            {monitor.x},{monitor.y}
                          </td>
                          <td className={cn(TD, "tabular-nums")}>
                            {monitor.workspace === null ? DASH : String(monitor.workspace)}
                          </td>
                          <td className={cn(TD, "tabular-nums text-muted-foreground")}>
                            {monitor.scale != null ? `${monitor.scale}×` : DASH}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2">
              <div className="flex items-center gap-2 border-b border-edge px-2.5 py-1.5">
                <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                  workspaces
                </span>
                <span className="h-px flex-1 bg-edge" />
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {data.workspaces.length}
                </span>
              </div>
              {data.workspaces.length === 0 ? (
                <div className="px-2.5 py-4 text-center text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70">
                  no workspaces reported
                </div>
              ) : (
                <div className="no-scrollbar max-h-[168px] overflow-auto">
                  <table className="w-full border-collapse">
                    <thead className="sticky top-0 z-10 bg-panel-2">
                      <tr className="border-b border-edge/70">
                        <th className={TH}>id</th>
                        <th className={TH}>name</th>
                        <th className={TH}>monitor</th>
                        <th className={TH}>windows</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.workspaces.map((workspace) => (
                        <tr
                          key={workspace.id}
                          className="border-b border-edge/40 last:border-b-0 hover:bg-fg/[0.03]"
                        >
                          <td className={cn(TD, "tabular-nums text-pink")}>{workspace.id}</td>
                          <td className={cn(TD, "font-medium")}>{workspace.name || DASH}</td>
                          <td className={cn(TD, "text-muted-foreground")}>{workspace.monitor || DASH}</td>
                          <td className={cn(TD, "tabular-nums")}>{workspace.windows}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>

          {/* Config ops */}
          <section className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
            <SectionTitle
              tone="pink"
              right={<span className="uppercase tracking-[0.14em]">verify-gated edits · never auto-reload</span>}
            >
              config ops
            </SectionTitle>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <button
                type="button"
                onClick={() => void runVerify()}
                disabled={verifyBusy}
                className={cn(BTN, BTN_CYAN)}
              >
                {verifyBusy ? <span className="blink">verifying…</span> : "VERIFY CONFIG"}
              </button>
              {!reloadConfirm ? (
                <button
                  type="button"
                  onClick={() => {
                    setReloadConfirm(true);
                    setReloadRes(null);
                    setReloadErr(null);
                  }}
                  disabled={!running || reloadBusy}
                  title={running ? "reload live hyprland config (two-step confirm)" : "hyprland is not running"}
                  className={cn(BTN, BTN_PINK)}
                >
                  {reloadBusy ? <span className="blink">reloading…</span> : "RELOAD"}
                </button>
              ) : (
                <span className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => void runReload()}
                    disabled={reloadBusy}
                    className={cn(BTN, BTN_DANGER)}
                  >
                    {reloadBusy ? <span className="blink">reloading…</span> : "CONFIRM RELOAD"}
                  </button>
                  <button
                    type="button"
                    onClick={() => setReloadConfirm(false)}
                    disabled={reloadBusy}
                    className={cn(BTN, BTN_GHOST)}
                  >
                    CANCEL
                  </button>
                </span>
              )}
              <span className="text-[9.5px] leading-snug text-muted-foreground/80">
                window-rule / bind edits: backup + Hyprland --verify-config before save · verify runs the parser check ·
                reload re-applies the live config through hyprctl (mutating, manual)
              </span>
            </div>
            {reloadConfirm ? (
              <div className="mt-2">
                <PanelNote tone="danger">
                  reload is a live mutating action · press CONFIRM RELOAD to apply · config edits already saved to
                  disk (backup + verify-gated) are picked up by the reload
                </PanelNote>
              </div>
            ) : null}

            <div className={cn("mt-2 grid gap-2", (reloadConfirm || reloadErr || reloadRes) && "xl:grid-cols-2")}>
              <div className="min-w-0 space-y-1.5">
                {verifyErr ? <PanelNote tone="danger">verify request failed: {verifyErr}</PanelNote> : null}
                {verifyRes ? (
                  <ResultCard ok={verifyOk} title="verify config result">
                    <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
                      <Tag tone="cyan">verify</Tag>
                      {verifyData ? <Tag tone={verifyData.ok ? "mint" : "danger"}>parser {verifyData.ok ? "ok" : "errors"}</Tag> : null}
                      {verifyData ? <Tag>exit {verifyData.exit_code}</Tag> : null}
                      <Tag tone={verifyRes.ok ? "mint" : "danger"}>envelope {verifyRes.ok ? "ok" : "failed"}</Tag>
                      <Tag>{verifyRes.result.duration_ms}ms</Tag>
                    </div>
                    <div className="break-all font-mono text-[10px] text-muted-foreground">
                      path · {verifyData?.path ?? DASH}
                    </div>
                    <ErrorLines items={verifyData?.errors ?? []} label="errors" />
                    {verifyData?.output ? (
                      <>
                        <div className="mt-1.5 text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
                          output
                        </div>
                        <pre className="no-scrollbar mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-[2px] border border-edge/70 bg-bg px-2 py-1.5 font-mono text-[10px] leading-snug text-fg/80">
                          {verifyData.output}
                        </pre>
                      </>
                    ) : null}
                    {verifyRes.result.warnings.length > 0 ? (
                      <div className="mt-1.5 space-y-0.5">
                        {verifyRes.result.warnings.map((warning) => (
                          <div key={warning} className="text-[10px] text-amber">
                            ! {warning}
                          </div>
                        ))}
                      </div>
                    ) : null}
                    {verifyRes.result.error ? (
                      <div className="mt-1.5 text-[10px] text-danger">
                        {verifyRes.result.error.type} · {verifyRes.result.error.message}
                      </div>
                    ) : null}
                  </ResultCard>
                ) : null}
              </div>

              <div className="min-w-0 space-y-1.5">
                {reloadErr ? <PanelNote tone="danger">reload request failed: {reloadErr}</PanelNote> : null}
                {reloadRes ? (
                  <ResultCard ok={reloadOk} title="reload result">
                    <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
                      <Tag tone="cyan">reload</Tag>
                      <Tag tone={reloadData?.reloaded ? "mint" : "danger"}>
                        reloaded {reloadData ? (reloadData.reloaded ? "yes" : "no") : DASH}
                      </Tag>
                      <Tag tone={reloadRes.ok ? "mint" : "danger"}>envelope {reloadRes.ok ? "ok" : "failed"}</Tag>
                      <Tag>{reloadRes.result.duration_ms}ms</Tag>
                    </div>
                    <div className="break-all font-mono text-[10px] text-muted-foreground">
                      {reloadRes.result.command || DASH}
                    </div>
                    <ErrorLines items={reloadData?.inherited_errors ?? []} label="inherited errors" />
                    {reloadRes.result.warnings.map((warning) => (
                      <div key={warning} className="mt-1 text-[10px] text-amber">
                        ! {warning}
                      </div>
                    ))}
                    {reloadRes.result.error ? (
                      <div className="mt-1 text-[10px] text-danger">
                        {reloadRes.result.error.type} · {reloadRes.result.error.message}
                      </div>
                    ) : null}
                    <div className="mt-1.5 text-[9.5px] leading-snug text-muted-foreground/80">
                      live config re-applied via hyprctl · reload only re-reads the config; it does not write to disk
                    </div>
                  </ResultCard>
                ) : null}
              </div>
            </div>
          </section>

          {/* Keybinds */}
          <section className="rounded-[2px] border border-edge bg-panel-2">
            <div className="flex flex-wrap items-center gap-2 border-b border-edge px-2.5 py-1.5">
              <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">binds</span>
              <span className="h-px min-w-3 flex-1 bg-edge" />
              <span className="hidden text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70 lg:inline">
                edits: backup + verify · manual reload
              </span>
              <span className="text-[10px] tabular-nums text-muted-foreground">
                {filteredBinds.length}/{binds.length}
              </span>
              <div className="flex w-56 items-center gap-1.5 rounded-[2px] border border-edge bg-bg px-2 focus-within:border-pink/50">
                <span aria-hidden className="text-[10px] text-pink">
                  /
                </span>
                <input
                  aria-label="Filter keybinds"
                  value={bindFilter}
                  spellCheck={false}
                  autoComplete="off"
                  onChange={(event) => setBindFilter(event.target.value)}
                  placeholder="filter keys / mods / dispatcher / arg"
                  className="h-6 w-full bg-transparent text-[10.5px] text-fg outline-none placeholder:text-muted-foreground/50"
                />
                {bindFilter ? (
                  <button
                    type="button"
                    aria-label="Clear bind filter"
                    onClick={() => setBindFilter("")}
                    className="text-[10px] text-muted-foreground hover:text-fg"
                  >
                    ×
                  </button>
                ) : null}
              </div>
            </div>
            {bindError ? (
              <div className="border-b border-edge px-2.5 py-2">
                <PanelNote tone="danger">bind edit request failed: {bindError}</PanelNote>
              </div>
            ) : null}
            {bindOutcome ? (
              <div className="border-b border-edge px-2.5 py-2">
                <BindResultCard label={bindOutcome.label} res={bindOutcome.res} />
              </div>
            ) : null}
            <div className="no-scrollbar max-h-[340px] overflow-auto">
              <table className="w-full table-fixed border-collapse">
                <colgroup>
                  <col className="w-[2.5rem]" />
                  <col className="w-[7.5rem]" />
                  <col className="w-[6.25rem]" />
                  <col className="w-[10rem]" />
                  <col />
                  <col className="w-[4.5rem]" />
                </colgroup>
                <thead className="sticky top-0 z-10 bg-panel-2">
                  <tr className="border-b border-edge/70">
                    <th className={TH}>line</th>
                    <th className={TH}>mods</th>
                    <th className={TH}>keys</th>
                    <th className={TH}>dispatcher</th>
                    <th className={TH}>arg</th>
                    <th className={cn(TH, "text-right")}>edit</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredBinds.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-2 py-4 text-center text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70">
                        {binds.length === 0 ? "no binds parsed from config" : `no binds match “${bindFilter.trim()}”`}
                      </td>
                    </tr>
                  ) : (
                    filteredBinds.map((bind) => (
                      <Fragment key={`${bind.line}-${bind.mods}-${bind.keys}-${bind.dispatcher}`}>
                        <tr className="border-b border-edge/40 transition-colors last:border-b-0 hover:bg-fg/[0.03]">
                          <td className={cn(TD_MID, "truncate tabular-nums text-muted-foreground/60")}>
                            L{bind.line}
                          </td>
                          <td
                            className={cn(TD_MID, "truncate font-medium text-amber")}
                            title={bind.mods || undefined}
                          >
                            {bind.mods || DASH}
                          </td>
                          <td
                            className={cn(TD_MID, "truncate font-medium text-fg")}
                            title={bind.keys || undefined}
                          >
                            {bind.keys || DASH}
                          </td>
                          <td
                            className={cn(TD_MID, "truncate text-cyan")}
                            title={bind.dispatcher || undefined}
                          >
                            {bind.dispatcher || DASH}
                          </td>
                          <td
                            className={cn(TD_MID, "truncate text-fg/80")}
                            title={bind.arg || undefined}
                          >
                            {bind.arg || DASH}
                          </td>
                          <td className={cn(TD_MID, "text-right")}>
                            {bind.editable && bind.raw ? (
                              <button
                                type="button"
                                onClick={() => openBindEdit(bind)}
                                disabled={bindBusy}
                                title={bindEditLine === bind.line ? "close editor" : `edit line ${bind.line} (backup + verify-gated)`}
                                className={cn(BTN, BTN_GHOST, "px-1.5 py-0.5 text-[9px]")}
                              >
                                {bindEditLine === bind.line ? "close" : "edit"}
                              </button>
                            ) : (
                              <span
                                className="text-[9px] uppercase tracking-[0.12em] text-muted-foreground/50"
                                title={bind.editable_reason ?? "not editable here"}
                              >
                                locked
                              </span>
                            )}
                          </td>
                        </tr>
                        {bindEditLine === bind.line ? (
                          <tr className="border-b border-edge/40 bg-bg">
                            <td colSpan={6} className="px-2 py-2">
                              <div className="grid items-end gap-2 sm:grid-cols-[minmax(0,110px)_minmax(0,90px)_minmax(0,150px)_minmax(0,1fr)_auto]">
                                <label className="block">
                                  <FieldLabel>mods</FieldLabel>
                                  <input
                                    aria-label="Bind mods"
                                    value={bindForm.mods}
                                    disabled={bindBusy}
                                    spellCheck={false}
                                    autoComplete="off"
                                    onChange={(event) => setBindForm((prev) => ({ ...prev, mods: event.target.value }))}
                                    placeholder="SUPER SHIFT"
                                    className={INPUT}
                                  />
                                </label>
                                <label className="block">
                                  <FieldLabel>key</FieldLabel>
                                  <input
                                    aria-label="Bind key"
                                    value={bindForm.key}
                                    disabled={bindBusy}
                                    spellCheck={false}
                                    autoComplete="off"
                                    onChange={(event) => setBindForm((prev) => ({ ...prev, key: event.target.value }))}
                                    placeholder="K"
                                    className={INPUT}
                                  />
                                </label>
                                <label className="block">
                                  <FieldLabel>dispatcher</FieldLabel>
                                  <input
                                    aria-label="Bind dispatcher"
                                    value={bindForm.dispatcher}
                                    disabled={bindBusy}
                                    spellCheck={false}
                                    autoComplete="off"
                                    onChange={(event) => setBindForm((prev) => ({ ...prev, dispatcher: event.target.value }))}
                                    placeholder="window.kill"
                                    className={INPUT}
                                  />
                                </label>
                                <label className="block">
                                  <FieldLabel>arg</FieldLabel>
                                  <input
                                    aria-label="Bind arg"
                                    value={bindForm.arg}
                                    disabled={bindBusy}
                                    spellCheck={false}
                                    autoComplete="off"
                                    onChange={(event) => setBindForm((prev) => ({ ...prev, arg: event.target.value }))}
                                    placeholder="empty, key=value, or bare action"
                                    className={INPUT}
                                  />
                                </label>
                                <div className="flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => void submitBindEdit(bind)}
                                    disabled={
                                      bindBusy ||
                                      !bindForm.key.trim() ||
                                      !bindForm.dispatcher.trim()
                                    }
                                    className={cn(BTN, BTN_CYAN)}
                                  >
                                    {bindBusy ? <span className="blink">saving…</span> : "SAVE"}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setBindEditLine(null);
                                      setBindError(null);
                                    }}
                                    disabled={bindBusy}
                                    className={cn(BTN, BTN_GHOST)}
                                  >
                                    CANCEL
                                  </button>
                                </div>
                              </div>
                              <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[9.5px] leading-snug text-muted-foreground/75">
                                <span className="break-all font-mono">expect raw · {bindExpectRaw || DASH}</span>
                                <span>
                                  rewrites only this hl.bind line · backup + Hyprland --verify-config before save ·
                                  takes effect after manual Reload
                                </span>
                              </div>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Clients / open windows */}
          <section className="rounded-[2px] border border-edge bg-panel-2">
            <div className="flex flex-wrap items-center gap-2 border-b border-edge px-2.5 py-1.5">
              <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                clients / open windows
              </span>
              <span className="h-px min-w-3 flex-1 bg-edge" />
              <span className="hidden text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70 lg:inline">
                add rule: float · pin · center · size · opacity · backup + verify
              </span>
              <span className="text-[10px] tabular-nums text-muted-foreground">{clients.length}</span>
            </div>
            <div className="no-scrollbar max-h-72 overflow-auto">
              {clients.length === 0 ? (
                <div className="px-2.5 py-4 text-center text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70">
                  {running ? "no clients reported" : "hyprland is not running"}
                </div>
              ) : (
                <table className="w-full table-fixed border-collapse">
                  <colgroup>
                    <col />
                    <col className="w-[4.5rem]" />
                    <col className="w-[3.25rem]" />
                    <col className="w-[9rem]" />
                    <col className="w-[5.75rem]" />
                  </colgroup>
                  <thead className="sticky top-0 z-10 bg-panel-2">
                    <tr className="border-b border-edge/70">
                      <th className={TH}>window</th>
                      <th className={cn(TH, "text-right")}>ws</th>
                      <th className={cn(TH, "text-right")}>mon</th>
                      <th className={cn(TH, "text-right")}>state</th>
                      <th className={cn(TH, "text-right")}>action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {clients.map((client) => {
                      const ruleLines = Array.isArray(client.rule_lines) ? client.rule_lines : [];
                      const matchedRules = ruleLines
                        .map((line) => rulesByLine.get(line))
                        .filter((rule): rule is HyprWindowRule => Boolean(rule));
                      const editableRule =
                        matchedRules.find((rule) => rule.editable !== false && Boolean(rule.raw)) ?? null;
                      const lockedRule =
                        matchedRules.find((rule) => rule.editable === false) ?? matchedRules[0] ?? null;
                      const ruleMatched = ruleLines.length > 0 || client.has_rule === true;
                      const lockedReason = lockedRule
                        ? lockedRule.editable_reason ?? "matching rule is not editable here"
                        : "matched rule is not present in the current config";
                      return (
                        <Fragment key={client.address}>
                          <tr className="border-b border-edge/40 last:border-b-0 hover:bg-fg/[0.03]">
                            <td className={cn(TD_MID, "min-w-0")}>
                              <div className="flex min-w-0 items-center gap-1.5">
                                <span
                                  className={cn(MINI_TAG_PINK, "shrink-0")}
                                  style={{ maxWidth: "9.5rem" }}
                                  title={client.class || undefined}
                                >
                                  {client.class || DASH}
                                </span>
                                <span
                                  className="min-w-0 flex-1 truncate text-fg/90"
                                  title={`${client.title || DASH}\n${client.address} · ${client.width}×${client.height} at ${client.x},${client.y} · pid ${client.pid}`}
                                >
                                  {client.title || DASH}
                                </span>
                              </div>
                            </td>
                            <td
                              className={cn(
                                TD_MID,
                                "truncate text-right text-[9px] uppercase tracking-[0.1em] text-muted-foreground",
                              )}
                              title={`workspace ${client.workspace.name || client.workspace.id}`}
                            >
                              ws {client.workspace.name || client.workspace.id}
                            </td>
                            <td
                              className={cn(
                                TD_MID,
                                "truncate text-right text-[9px] uppercase tracking-[0.1em] text-muted-foreground",
                              )}
                              title={`monitor ${client.monitor}`}
                            >
                              mon {client.monitor}
                            </td>
                            <td className={cn(TD_MID, "text-right")}>
                              <span className="flex items-center justify-end gap-1">
                                {client.floating ? (
                                  <MiniBadge tone="cyan" title="floating window">float</MiniBadge>
                                ) : null}
                                {client.pinned ? (
                                  <MiniBadge tone="amber" title="pinned window">pin</MiniBadge>
                                ) : null}
                                {client.fullscreen > 0 ? (
                                  <MiniBadge tone="amber" title="fullscreen">fs</MiniBadge>
                                ) : null}
                                {client.has_rule === true ? (
                                  <MiniBadge
                                    tone="mint"
                                    title={
                                      ruleLines.length > 0
                                        ? `parsed window rule at line ${ruleLines.join(", ")} matches this client`
                                        : "a parsed window rule matches this client"
                                    }
                                  >
                                    rule
                                  </MiniBadge>
                                ) : client.has_rule === null ? (
                                  <MiniBadge tone="amber" title="rule matching is uncertain (regex/field not evaluated)">
                                    rule ?
                                  </MiniBadge>
                                ) : (
                                  <MiniBadge title="no parsed window rule matches this client">no rule</MiniBadge>
                                )}
                              </span>
                            </td>
                            <td className={cn(TD_MID, "text-right")}>
                              <span className="flex w-full items-center justify-end">
                                {editableRule ? (
                                  <button
                                    type="button"
                                    onClick={() => focusRuleEdit(editableRule)}
                                    disabled={ruleEditBusy}
                                    title={
                                      ruleEditLine === editableRule.line
                                        ? `editing line ${editableRule.line}`
                                        : `edit window rule at line ${editableRule.line} (backup + verify-gated)`
                                    }
                                    className={cn(
                                      BTN,
                                      BTN_PINK,
                                      "w-full justify-center px-1.5 py-0.5 text-[8.5px] tracking-[0.12em]",
                                    )}
                                  >
                                    {ruleEditLine === editableRule.line ? "editing" : "edit rule"}
                                  </button>
                                ) : ruleMatched ? (
                                  <span className="w-full" title={`not editable · ${lockedReason}`}>
                                    <button
                                      type="button"
                                      disabled
                                      title={`not editable · ${lockedReason}`}
                                      className={cn(
                                        BTN,
                                        "w-full justify-center border-amber/40 bg-amber/10 px-1.5 py-0.5 text-[8.5px] tracking-[0.12em] text-amber",
                                      )}
                                    >
                                      edit rule
                                    </button>
                                  </span>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => openRuleMenu(client)}
                                    disabled={ruleBusy === client.address}
                                    title={
                                      ruleTarget === client.address
                                        ? "close add rule form"
                                        : "add a window rule for this client"
                                    }
                                    className={cn(
                                      BTN,
                                      BTN_CYAN,
                                      "w-full justify-center px-1.5 py-0.5 text-[8.5px] tracking-[0.12em]",
                                    )}
                                  >
                                    {ruleTarget === client.address ? "close" : "add rule"}
                                  </button>
                                )}
                              </span>
                            </td>
                          </tr>
                          {ruleTarget === client.address && ruleForm ? (
                            <tr className="border-b border-edge/40 bg-bg last:border-b-0">
                              <td colSpan={5} className="px-2.5 py-2">
                                <RuleMenu
                                  client={client}
                                  form={ruleForm}
                                  busy={ruleBusy === client.address}
                                  error={ruleError}
                                  onChange={(patch) => setRuleForm((prev) => (prev ? { ...prev, ...patch } : prev))}
                                  onAccept={() => void submitRule(client)}
                                  onCancel={() => {
                                    setRuleTarget(null);
                                    setRuleForm(null);
                                    setRuleError(null);
                                  }}
                                />
                              </td>
                            </tr>
                          ) : null}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
            {ruleOutcome ? (
              <div className="border-t border-edge px-2.5 py-2">
                <RuleResultCard client={ruleOutcome.client} res={ruleOutcome.res} />
              </div>
            ) : null}
          </section>

          {/* Windowrules / exec-once / env */}
          <section className="grid gap-3 xl:grid-cols-[minmax(0,1.9fr)_minmax(0,1fr)_minmax(0,1fr)]">
            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2">
              <div className="flex items-center gap-2 border-b border-edge px-2.5 py-1.5">
                <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                  windowrules
                </span>
                <span className="h-px flex-1 bg-edge" />
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {config?.windowrules.length ?? 0}
                </span>
              </div>
              {ruleEditOutcome ? (
                <div className="border-b border-edge px-2.5 py-2">
                  <RuleSetResultCard label={ruleEditOutcome.label} res={ruleEditOutcome.res} />
                </div>
              ) : null}
              <div className="no-scrollbar max-h-72 overflow-auto px-2.5 py-1">
                {(config?.windowrules.length ?? 0) === 0 ? (
                  <div className="py-3 text-center text-[10px] text-muted-foreground/60">none</div>
                ) : (
                  (config?.windowrules ?? []).map((rule, index) => (
                    <div key={`${rule.line}-${index}`} className="border-b border-edge/40 last:border-b-0">
                      <div className="grid grid-cols-[2.25rem_8rem_minmax(0,1fr)_3rem] items-center gap-x-2 py-1 text-[10px]">
                        <span className="tabular-nums text-muted-foreground/60">L{rule.line}</span>
                        {rule.name ? (
                          <span className={MINI_TAG_PINK} title={rule.name}>
                            {rule.name}
                          </span>
                        ) : (
                          <span aria-hidden className="text-[9px] leading-none text-muted-foreground/30">
                            —
                          </span>
                        )}
                        <code
                          className="min-w-0 truncate font-mono text-[10px] leading-snug text-fg/80"
                          title={`${rule.raw}${rule.editable === false && rule.editable_reason ? `\n${rule.editable_reason}` : ""}`}
                        >
                          {rule.raw}
                        </code>
                        <span className="flex justify-end">
                          {rule.editable !== false && rule.raw ? (
                            <button
                              type="button"
                              onClick={() => openRuleEdit(rule)}
                              disabled={ruleEditBusy}
                              title={
                                ruleEditLine === rule.line
                                  ? "close editor"
                                  : `edit line ${rule.line} (backup + verify-gated)`
                              }
                              className={cn(BTN, BTN_PINK, "px-1.5 py-0.5 text-[8.5px] tracking-[0.12em]")}
                            >
                              {ruleEditLine === rule.line ? "close" : "edit"}
                            </button>
                          ) : (
                            <span
                              className="text-[8.5px] uppercase tracking-[0.12em] text-muted-foreground/50"
                              title={rule.editable_reason ?? "not editable here"}
                            >
                              locked
                            </span>
                          )}
                        </span>
                      </div>
                      {ruleEditLine === rule.line && ruleEditForm && ruleEditBase ? (
                        <div
                          ref={ruleEditEditorRef}
                          className="mb-1.5 rounded-[2px] border border-pink/30 bg-bg px-2.5 py-2"
                        >
                          <div className="mb-1.5 flex flex-wrap items-center gap-2">
                            <span className="text-[9px] uppercase tracking-[0.16em] text-pink">
                              edit windowrule
                            </span>
                            <span className="font-mono text-[10px] text-muted-foreground">
                              L{rule.line} · {rule.name || "unnamed"}
                            </span>
                            <button
                              type="button"
                              onClick={() => openRuleEdit(rule)}
                              disabled={ruleEditBusy}
                              className="ml-auto text-[10px] uppercase tracking-[0.14em] text-muted-foreground hover:text-fg disabled:opacity-40"
                            >
                              close
                            </button>
                          </div>
                          <div className="grid gap-x-2 gap-y-1.5 sm:grid-cols-[minmax(0,8.5rem)_minmax(0,1fr)_minmax(0,1fr)]">
                            <label className="block">
                              <FieldLabel>name</FieldLabel>
                              <input
                                aria-label="Rule name"
                                value={ruleEditForm.name}
                                disabled={ruleEditBusy}
                                spellCheck={false}
                                autoComplete="off"
                                onChange={(event) =>
                                  setRuleEditForm({ ...ruleEditForm, name: event.target.value })
                                }
                                placeholder="rule-name"
                                className={cn(INPUT, "w-full")}
                              />
                            </label>
                            <label className="block">
                              <FieldLabel>class regex</FieldLabel>
                              <input
                                aria-label="Class match regex"
                                value={ruleEditForm.classRe}
                                disabled={ruleEditBusy}
                                spellCheck={false}
                                autoComplete="off"
                                onChange={(event) =>
                                  setRuleEditForm({ ...ruleEditForm, classRe: event.target.value })
                                }
                                placeholder="^(Alacritty)$"
                                className={cn(INPUT, "w-full font-mono")}
                              />
                            </label>
                            <label className="block">
                              <FieldLabel>title regex</FieldLabel>
                              <input
                                aria-label="Title match regex"
                                value={ruleEditForm.titleRe}
                                disabled={ruleEditBusy}
                                spellCheck={false}
                                autoComplete="off"
                                onChange={(event) =>
                                  setRuleEditForm({ ...ruleEditForm, titleRe: event.target.value })
                                }
                                placeholder="(optional)"
                                className={cn(INPUT, "w-full font-mono")}
                              />
                            </label>
                          </div>
                          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2">
                            <div className="flex items-center gap-3">
                              <Check
                                checked={ruleEditForm.float}
                                disabled={ruleEditBusy}
                                onChange={(value) => setRuleEditForm({ ...ruleEditForm, float: value })}
                                label="Float"
                                title="checked = set float = true · unchecked = remove the prop"
                              />
                              <Check
                                checked={ruleEditForm.pin}
                                disabled={ruleEditBusy}
                                onChange={(value) => setRuleEditForm({ ...ruleEditForm, pin: value })}
                                label="Pin"
                                title="checked = set pin = true · unchecked = remove the prop"
                              />
                              <Check
                                checked={ruleEditForm.center}
                                disabled={ruleEditBusy}
                                onChange={(value) => setRuleEditForm({ ...ruleEditForm, center: value })}
                                label="Center"
                                title="checked = set center = true · unchecked = remove the prop"
                              />
                            </div>
                            <div className="flex items-center gap-2">
                              <Check
                                checked={ruleEditForm.sizeOn}
                                disabled={ruleEditBusy}
                                onChange={(value) => setRuleEditForm({ ...ruleEditForm, sizeOn: value })}
                                label="Size"
                                title="unchecked = remove size (size: null)"
                              />
                              <input
                                aria-label="Rule width"
                                type="number"
                                min={50}
                                max={10000}
                                step={1}
                                disabled={!ruleEditForm.sizeOn || ruleEditBusy}
                                value={ruleEditForm.sizeW}
                                onChange={(event) =>
                                  setRuleEditForm({ ...ruleEditForm, sizeW: event.target.value })
                                }
                                className={cn(INPUT, "w-20 tabular-nums")}
                              />
                              <span className="text-[10px] text-muted-foreground">×</span>
                              <input
                                aria-label="Rule height"
                                type="number"
                                min={50}
                                max={10000}
                                step={1}
                                disabled={!ruleEditForm.sizeOn || ruleEditBusy}
                                value={ruleEditForm.sizeH}
                                onChange={(event) =>
                                  setRuleEditForm({ ...ruleEditForm, sizeH: event.target.value })
                                }
                                className={cn(INPUT, "w-20 tabular-nums")}
                              />
                            </div>
                            <div className="flex items-center gap-2">
                              <Check
                                checked={ruleEditForm.opacityOn}
                                disabled={ruleEditBusy}
                                onChange={(value) => setRuleEditForm({ ...ruleEditForm, opacityOn: value })}
                                label="Opacity"
                                title="unchecked = remove opacity (opacity: null)"
                              />
                              <input
                                aria-label="Rule active opacity"
                                type="number"
                                min={0}
                                max={1}
                                step={0.05}
                                disabled={!ruleEditForm.opacityOn || ruleEditBusy}
                                value={ruleEditForm.opacityActive}
                                onChange={(event) =>
                                  setRuleEditForm({ ...ruleEditForm, opacityActive: event.target.value })
                                }
                                className={cn(INPUT, "w-16 tabular-nums")}
                                title="active window opacity (0..1)"
                              />
                              <input
                                aria-label="Rule inactive opacity"
                                type="number"
                                min={0}
                                max={1}
                                step={0.05}
                                disabled={!ruleEditForm.opacityOn || ruleEditBusy}
                                value={ruleEditForm.opacityInactive}
                                onChange={(event) =>
                                  setRuleEditForm({ ...ruleEditForm, opacityInactive: event.target.value })
                                }
                                className={cn(INPUT, "w-16 tabular-nums")}
                                title="inactive window opacity (0..1)"
                              />
                            </div>
                          </div>
                          {ruleEditError ? (
                            <div className="mt-1.5">
                              <PanelNote tone="danger">{ruleEditError}</PanelNote>
                            </div>
                          ) : null}
                          <div className="mt-2 flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => void submitRuleEdit(rule)}
                              disabled={ruleEditBusy}
                              className={cn(BTN, BTN_PINK)}
                            >
                              {ruleEditBusy ? <span className="blink">saving…</span> : "SAVE"}
                            </button>
                            <button
                              type="button"
                              onClick={() => openRuleEdit(rule)}
                              disabled={ruleEditBusy}
                              className={cn(BTN, BTN_GHOST)}
                            >
                              CANCEL
                            </button>
                            <span className="text-[9.5px] leading-snug text-muted-foreground/80">
                              only changed fields are sent · backup + Hyprland --verify-config before save · saved to
                              disk, never auto-reloads
                            </span>
                          </div>
                        </div>
                      ) : null}
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2">
              <div className="flex items-center gap-2 border-b border-edge px-2.5 py-1.5">
                <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                  exec-once
                </span>
                <span className="h-px flex-1 bg-edge" />
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {config?.exec_once.length ?? 0}
                </span>
              </div>
              <div className="no-scrollbar max-h-48 overflow-auto px-2.5 py-1">
                {(config?.exec_once.length ?? 0) === 0 ? (
                  <div className="py-3 text-center text-[10px] text-muted-foreground/60">none</div>
                ) : (
                  (config?.exec_once ?? []).map((exec, index) => (
                    <div
                      key={`${exec}-${index}`}
                      className="flex gap-2 border-b border-edge/40 py-1 text-[10px] last:border-b-0"
                    >
                      <span className="shrink-0 tabular-nums text-muted-foreground/60">
                        {String(index + 1).padStart(2, "0")}
                      </span>
                      <code className="min-w-0 break-all font-mono leading-snug text-fg/80">{exec}</code>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2">
              <div className="flex items-center gap-2 border-b border-edge px-2.5 py-1.5">
                <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">env</span>
                <span className="h-px flex-1 bg-edge" />
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {config?.env.length ?? 0}
                </span>
              </div>
              <div className="no-scrollbar max-h-48 overflow-auto px-2.5 py-1">
                {(config?.env.length ?? 0) === 0 ? (
                  <div className="py-3 text-center text-[10px] text-muted-foreground/60">none</div>
                ) : (
                  (config?.env ?? []).map((entry, index) => (
                    <div
                      key={`${entry}-${index}`}
                      className="border-b border-edge/40 py-1 text-[10px] last:border-b-0"
                    >
                      <code className="block break-all font-mono leading-snug text-fg/80">{entry}</code>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/60">
            <span>config edits: backup + verify-gated, never auto-reload</span>
            {config ? <span title={config.path}>path · {config.path}</span> : null}
            {config?.mtime ? <span title={shortTime(config.mtime)}>mtime · {shortTime(config.mtime)}</span> : null}
            {config?.size != null ? <span>size · {config.size} B</span> : null}
          </div>
        </div>
      ) : hypr.loading ? null : (
        <div className="flex min-h-[52vh] items-center justify-center text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
          no hyprland data
        </div>
      )}
    </Panel>
  );
}
