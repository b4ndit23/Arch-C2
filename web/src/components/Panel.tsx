// Panel — the terminal-framed container every ARCH-C2 panel sits in.
// Title bar + corner ticks + dark translucent surface; optional loading
// pulse, inline error strip and scrollable body.

import type { ReactNode } from "react";

import { TONE_BG, TONE_BORDER, TONE_TEXT, type Tone } from "@/components/Bits";
import { cn } from "@/lib/utils";

const CORNERS = [
  "left-0 top-0 border-l border-t",
  "right-0 top-0 border-r border-t",
  "bottom-0 left-0 border-b border-l",
  "bottom-0 right-0 border-b border-r",
] as const;

export interface PanelProps {
  title: string;
  /** Small glyph shown before the title (e.g. `01`, `▚`, `>_`). */
  glyph?: string;
  accent?: Tone;
  /** Right-aligned slot in the title bar (counts, chips, timestamps…). */
  right?: ReactNode;
  children?: ReactNode;
  className?: string;
  /** Shows a pulsing accent pulse in the title bar (and a placeholder when empty). */
  loading?: boolean;
  /** Error text rendered as a strip under the title bar; children still render. */
  error?: string | null;
  /** Make the body the scroll container (give the Panel a height via className). */
  scroll?: boolean;
}

export function Panel({
  title,
  glyph = "▚",
  accent = "cyan",
  right,
  children,
  className,
  loading = false,
  error = null,
  scroll = false,
}: PanelProps) {
  return (
    <section className={cn("panel flex min-h-0 flex-col rounded-[2px]", className)}>
      {CORNERS.map((corner) => (
        <span
          key={corner}
          aria-hidden
          className={cn(
            "pointer-events-none absolute z-10 size-[7px]",
            corner,
            TONE_BORDER[accent],
          )}
        />
      ))}

      <header className="flex shrink-0 select-none items-center gap-2 border-b border-edge bg-[#0a0c0e] px-2.5 py-[7px]">
        <span
          aria-hidden
          className={cn("shrink-0 text-[10px] leading-none tracking-tight", TONE_TEXT[accent])}
        >
          {glyph}
        </span>
        <h2 className="truncate text-[11px] font-medium uppercase leading-none tracking-[0.2em] text-fg/90">
          {title}
        </h2>
        <span aria-hidden className="mx-1 h-px min-w-3 flex-1 bg-edge" />
        {right ? (
          <div className="flex shrink-0 items-center gap-1.5 text-[10px] leading-none text-muted-foreground">
            {right}
          </div>
        ) : null}
        {loading ? (
          <span
            aria-hidden
            className={cn("ml-0.5 inline-block size-[6px] shrink-0 animate-pulse rounded-full", TONE_BG[accent])}
          />
        ) : null}
      </header>

      {error ? (
        <div
          role="alert"
          className="flex shrink-0 items-start gap-1.5 border-b border-danger/30 bg-danger-soft px-2.5 py-1.5 text-[10.5px] leading-snug text-danger"
        >
          <span aria-hidden className="font-semibold">
            !
          </span>
          <span className="min-w-0 break-words">{error}</span>
        </div>
      ) : null}

      <div className={cn("relative min-h-0 flex-1 p-3", scroll && "no-scrollbar overflow-auto")}>
        {children ??
          (loading ? (
            <div className="flex h-full min-h-24 items-center justify-center text-[10.5px] uppercase tracking-[0.22em] text-muted-foreground">
              <span className="blink">acquiring…</span>
            </div>
          ) : (
            <div className="flex h-full min-h-24 items-center justify-center text-[10.5px] uppercase tracking-[0.22em] text-muted-foreground/70">
              no data
            </div>
          ))}
      </div>
    </section>
  );
}
