// Watches for things that need a person's decision and says so when a new one arrives.
import { useCallback, useEffect, useRef, useState } from "react";
import { get, type ApprovalRow, type Plan } from "./api";
import { useToast } from "./ui";

export const REVIEW_POLL_SECONDS = 10;

/**
 * Checks for requests from agents and for maintenance plans that are waiting for approval, every few seconds while someone is logged in.
 * The first look only records what is already there, so opening the portal does not announce old requests. After that, each new one
 * shows a notice with a button to open the Approvals page, and "tick" changes whenever the set changes (a new request, or one that was
 * decided somewhere else such as in chat) so a page showing the list can load it again.
 */
export function useReviewWatcher(active: boolean, open: () => void) {
  const toast = useToast();
  const known = useRef<Set<string> | null>(null);
  const busy = useRef(false);
  const openRef = useRef(open);
  openRef.current = open;
  const [count, setCount] = useState(0);
  const [tick, setTick] = useState(0);

  const check = useCallback(async () => {
    if (busy.current) return;
    busy.current = true;
    try {
      const [requests, plans] = await Promise.all([get<{ approvals: ApprovalRow[] }>("/approvals?state=pending"), get<{ plans: Plan[] }>("/plans")]);
      // A failed look says nothing about what is waiting, so it changes nothing.
      if (!requests.ok || !plans.ok) return;
      const waitingRequests = requests.data.approvals ?? [];
      const waitingPlans = (plans.data.plans ?? []).filter(p => p.state === "awaiting_approval");
      const now = new Map<string, string>();
      for (const r of waitingRequests) now.set("request:" + r.id, `${r.principalId} wants to ${r.summary}`);
      for (const p of waitingPlans) now.set("plan:" + p.id, `A plan is waiting: ${p.action} on ${p.resourceId}`);
      setCount(now.size);

      const before = known.current;
      known.current = new Set(now.keys());
      if (before === null) return;
      const added = [...now.entries()].filter(([id]) => !before.has(id));
      const removed = [...before].some(id => !now.has(id));
      if (added.length === 0 && !removed) return;
      setTick(t => t + 1);
      if (added.length === 1) toast(true, `New request to review. ${added[0][1]}`, { action: { label: "Review", onClick: () => openRef.current() }, seconds: 20 });
      else if (added.length > 1) toast(true, `${added.length} new requests to review.`, { action: { label: "Review", onClick: () => openRef.current() }, seconds: 20 });
    } finally { busy.current = false; }
  }, [toast]);

  useEffect(() => {
    if (!active) { known.current = null; setCount(0); return; }
    void check();
    const timer = setInterval(() => { void check(); }, REVIEW_POLL_SECONDS * 1000);
    return () => clearInterval(timer);
  }, [active, check]);

  return { count, tick, check };
}
