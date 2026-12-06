/**
 * Lifecycle event replay, sequence-gap detection and filtering for the
 * Activity screen (RFC 004 S16, F9).
 *
 * Use: {@link replayEvents} pages `GET /custody-api/v1/events?after=N&limit=1000`
 * until a short page, then {@link sequenceGaps} reports every missing
 * sequence number and {@link filterEvents} applies the operator's filters.
 * A gap means the event log is incomplete for audit; the screen must say so
 * instead of presenting a complete history. Tests: `tests/models.test.ts`.
 */
import { readEvent, type LifecycleEvent } from "./operations-model";

/** Inclusive range of missing sequence numbers. */
export type SequenceGap = { from: number; to: number };

/**
 * Missing sequence numbers in `events`, which must be sorted ascending.
 * Sequences start at 1. A repeated sequence is reported as an error, because
 * the feed promises one event per sequence.
 */
export function sequenceGaps(events: LifecycleEvent[]): {
  gaps: SequenceGap[];
  duplicates: number[];
} {
  const gaps: SequenceGap[] = [];
  const duplicates: number[] = [];
  let expected = 1;
  for (const e of events) {
    if (e.sequence < expected) duplicates.push(e.sequence);
    else {
      if (e.sequence > expected) gaps.push({ from: expected, to: e.sequence - 1 });
      expected = e.sequence + 1;
    }
  }
  return { gaps, duplicates };
}

/** Operator filters; every field is optional and combines with AND. */
export type EventFilter = {
  kinds?: string[];
  /** Case-insensitive substring over event ID, kind and every field value. */
  text?: string;
  /** Inclusive Unix-second bounds. */
  from?: number;
  to?: number;
  /** Only events with a sequence strictly greater than this. */
  after?: number;
};

/** Apply {@link EventFilter} without reordering. */
export function filterEvents(
  events: LifecycleEvent[],
  filter: EventFilter,
): LifecycleEvent[] {
  const text = filter.text?.trim().toLowerCase();
  return events.filter(
    (e) =>
      (!filter.kinds?.length || filter.kinds.includes(e.kind)) &&
      (filter.from === undefined || e.at >= filter.from) &&
      (filter.to === undefined || e.at <= filter.to) &&
      (filter.after === undefined || e.sequence > filter.after) &&
      (!text ||
        [e.event_id, e.kind, ...Object.values(e.fields).map((v) => JSON.stringify(v))]
          .join(" ")
          .toLowerCase()
          .includes(text)),
  );
}

/**
 * Fetch every event by paging the replay endpoint with `fetchPage(after)`.
 * Stops on a page shorter than `limit`, and refuses (throws) after
 * `maxPages` pages or when a page does not advance the cursor, so a
 * misbehaving feed cannot loop forever.
 */
export async function replayEvents(
  fetchPage: (after: number, limit: number) => Promise<unknown>,
  limit = 1000,
  maxPages = 100,
): Promise<{ events: LifecycleEvent[]; complete: boolean }> {
  const events: LifecycleEvent[] = [];
  let after = 0;
  for (let page = 0; page < maxPages; page += 1) {
    const raw = await fetchPage(after, limit);
    if (!Array.isArray(raw)) throw new Error("The event feed did not return a list.");
    const batch = raw.map(readEvent);
    events.push(...batch);
    if (batch.length < limit) return { events, complete: true };
    const last = batch[batch.length - 1].sequence;
    if (last <= after) throw new Error("The event feed did not advance; replay stopped.");
    after = last;
  }
  return { events, complete: false };
}

/** Human summary of an event's subject, for tables and search results. */
export function eventSubject(e: LifecycleEvent): string {
  const f = e.fields;
  switch (e.kind) {
    case "operation_state_changed":
      return `${String(f.intent_id)} · ${String(f.from ?? "start")} → ${String(f.to)}`;
    case "movement_observed":
      return `movement ${String(f.movement_id)} · ${String(f.acceptance)}`;
    case "case_opened":
      return `case ${String(f.case_id)} · ${String(f.kind)}`;
    case "case_resolved":
      return `case ${String(f.case_id)} resolved`;
    case "workflow_state_changed":
      return `workflow ${String(f.workflow_id)} · ${JSON.stringify(f.state)}`;
    case "checkpoint_published":
      return `checkpoint ${String(f.checkpoint_id)} · ${f.consistent ? "consistent" : "inconsistent"}`;
    default:
      return JSON.stringify(f);
  }
}
