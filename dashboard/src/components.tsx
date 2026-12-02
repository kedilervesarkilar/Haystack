import type { ReactNode } from "react";
import { statusLabels } from "./evidence";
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

export function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`badge tone-${tone}`}>{children}</span>;
}

export function StatusBadge({ status }: { status: Status }) {
  return <Badge tone={statusTones[status]}>{statusLabels[status]}</Badge>;
}

export function Panel({
  title, description, children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <header className="panel-header">
        <h2>{title}</h2>
        {description && <p>{description}</p>}
      </header>
      {children}
    </section>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <p className="empty-state">{children}</p>;
}
