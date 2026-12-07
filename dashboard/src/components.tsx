import type { ReactNode } from "react";
import { percent, statusLabels } from "./evidence";
import type { Status } from "./evidence";

export type Tone = "green" | "red" | "amber" | "blue" | "muted";

export const statusTones: Record<Status, Tone> = {
  held: "green",
  failed: "red",
  varied: "blue",
  "to confirm": "amber",
  disputed: "amber",
  "not tested": "muted",
};

// A state is never told by colour alone: every tone carries a glyph beside its label.
const toneGlyphs: Record<Tone, string> = {
  green: "M3.5 8.5l3 3 6-7",
  red: "M4 4l8 8M12 4l-8 8",
  amber: "M8 3.5v5.5M8 12v.5",
  blue: "M3 6.5c1.6-2 3.4-2 5 0s3.4 2 5 0M3 10.5c1.6-2 3.4-2 5 0s3.4 2 5 0",
  muted: "M4 8h8",
};

export function Glyph({ tone }: { tone: Tone }) {
  return (
    <svg className="glyph" viewBox="0 0 16 16" aria-hidden="true">
      <path d={toneGlyphs[tone]} />
    </svg>
  );
}

export function Badge({ tone, children, plain }: { tone: Tone; children: ReactNode; plain?: boolean }) {
  return (
    <span className={`badge tone-${tone}`}>
      {!plain && <Glyph tone={tone} />}
      {children}
    </span>
  );
}

export function StatusBadge({ status }: { status: Status }) {
  return <Badge tone={statusTones[status]}>{statusLabels[status]}</Badge>;
}

export function Panel({
  title, description, children, aside, className,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
  aside?: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel${className ? ` ${className}` : ""}`}>
      <header className="panel-header">
        <div>
          <h2>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        {aside && <div className="panel-aside">{aside}</div>}
      </header>
      {children}
    </section>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <p className="empty-state">{children}</p>;
}

/** A figure with its label and a line of context. The number is the chart. */
export function Stat({
  label, value, note, tone,
}: {
  label: string;
  value: ReactNode;
  note?: ReactNode;
  tone?: Tone;
}) {
  return (
    <div className={`stat${tone ? ` tone-${tone}` : ""}`}>
      <dt>{label}</dt>
      <dd>
        <strong>{value}</strong>
        {note && <span>{note}</span>}
      </dd>
    </div>
  );
}

/** A share of a whole on a track of the same hue, with the value beside it. */
export function Meter({
  label, value, tone = "muted", hint,
}: {
  label: string;
  value: number | null | undefined;
  tone?: Tone;
  hint?: string;
}) {
  const known = typeof value === "number";
  return (
    <div className={`meter tone-${tone}`}>
      <span className="meter-label">
        {label}
        {hint && <small>{hint}</small>}
      </span>
      <span className="meter-track" aria-hidden="true">
        {known && <i style={{ width: `${Math.max(0, Math.min(1, value)) * 100}%` }} />}
      </span>
      <span className="meter-value">{known ? percent(value) : "not measured"}</span>
    </div>
  );
}

export type Segment = { key: string; label: string; value: number; tone: Tone };

/** One whole split into parts. Every part is named in the legend, with its count. */
export function SegmentBar({ segments, label }: { segments: Segment[]; label: string }) {
  const shown = segments.filter((segment) => segment.value > 0);
  const total = shown.reduce((sum, segment) => sum + segment.value, 0);
  return (
    <div className="segments">
      <div
        className="segment-bar"
        role="img"
        aria-label={`${label}: ${shown.map((s) => `${s.value} ${s.label}`).join(", ") || "none"}`}
      >
        {shown.map((segment) => (
          <i
            key={segment.key}
            className={`tone-${segment.tone}`}
            style={{ flexGrow: segment.value }}
            title={`${segment.label}: ${segment.value} of ${total}`}
          />
        ))}
        {total === 0 && <i className="tone-muted segment-empty" style={{ flexGrow: 1 }} />}
      </div>
      <ul className="legend">
        {segments.map((segment) => (
          <li key={segment.key} className={`tone-${segment.tone}${segment.value ? "" : " legend-zero"}`}>
            <Glyph tone={segment.tone} />
            {segment.label}
            <b>{segment.value}</b>
          </li>
        ))}
      </ul>
    </div>
  );
}

const iconPaths: Record<string, string> = {
  overview: "M3 3h6v6H3zM11 3h6v4h-6zM11 9h6v8h-6zM3 11h6v6H3z",
  scenarios: "M4 5h12M4 10h12M4 15h8",
  trace: "M2.5 10h3l2-5 3.5 10 2-5h4.5",
  modes: "M10 3.2 17.5 16h-15zM10 8v3.6M10 14v.2",
  capabilities: "M10 2.8 16 5v4.6c0 3.6-2.5 6.1-6 7.6-3.5-1.5-6-4-6-7.6V5zM7.3 10l2 2 3.5-4",
  argument: "M10 3v4M10 7H5v4M10 7h5v4M5 11v2M15 11v2M3.2 13h3.6v3.5H3.2zM13.2 13h3.6v3.5h-3.6zM8.2 3h3.6",
  qualification: "M3.5 13.5a6.5 6.5 0 1 1 13 0M10 13.5l3-4.6M5.5 16.5h9",
  defences: "M10 3 3 6.5l7 3.5 7-3.5zM3 10l7 3.5 7-3.5M3 13.5 10 17l7-3.5",
  checklist: "M4 5.2l1.4 1.4L8 4M4 10.2l1.4 1.4L8 9M4 15.2l1.4 1.4L8 14M11 5.5h5M11 10.5h5M11 15.5h5",
  compare: "M7 4v12M13 4v12M7 7H3.5M7 13H3.5M13 7h3.5M13 13h3.5",
  import: "M10 13V4M6.5 7.5 10 4l3.5 3.5M4 13v3h12v-3",
  arrow: "M4 10h11M11 6l4 4-4 4",
};

export function Icon({ name }: { name: string }) {
  return (
    <svg className="icon" viewBox="0 0 20 20" aria-hidden="true">
      <path d={iconPaths[name] ?? ""} />
    </svg>
  );
}

/** The mark: a magnifying glass over three stalks of hay. */
export function Logo() {
  return (
    <svg className="logo" viewBox="0 0 32 32" aria-hidden="true">
      <path className="logo-hay" d="M7 25 12 9M12 25l2-13M17 25l-1-10" />
      <circle className="logo-lens" cx="19" cy="14" r="7" />
      <path className="logo-handle" d="m24.2 19.2 4.3 4.3" />
    </svg>
  );
}
