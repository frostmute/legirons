import { useState } from "react";
import { RUN, type ScriptedCall } from "./content";
import { Button } from "../ui/button";
import { cn } from "../../lib/cn";

type Verdict = "ALLOW" | "APPROVED" | "DENIED" | "KILLED";

type LedgerRow = {
  id: string;
  command: string;
  verdict: Verdict;
};

export function GateDemo() {
  const [index, setIndex] = useState(0);
  const [ledger, setLedger] = useState<LedgerRow[]>([]);
  const [killed, setKilled] = useState(false);

  const call: ScriptedCall | undefined = RUN[index];
  const finished = !killed && index >= RUN.length;

  function record(verdict: Verdict) {
    if (!call) return;
    setLedger((rows) => [...rows, { id: call.id, command: call.command, verdict }]);
    if (verdict === "KILLED") {
      setKilled(true);
      return;
    }
    setIndex((n) => n + 1);
  }

  function reset() {
    setIndex(0);
    setLedger([]);
    setKilled(false);
  }

  return (
    <div
      id="gate"
      className="scroll-mt-24 overflow-hidden rounded-lg border border-border bg-raised"
    >
      <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
        <p className="font-mono text-xs tracking-widest text-muted uppercase">Legiron approval</p>
        <p className="font-mono text-xs text-muted tabular-nums">
          {killed ? "run ended" : finished ? "run clear" : `${index + 1} / ${RUN.length}`}
        </p>
      </div>

      <div className="px-4 py-5 sm:px-5">
        {call && !killed ? (
          <div>
            <p className="font-mono text-base leading-snug break-all text-fg sm:text-lg">{call.command}</p>
            <dl className="mt-4 grid grid-cols-[4.5rem_1fr] gap-x-3 gap-y-1 font-mono text-xs text-muted">
              <dt>cwd</dt>
              <dd className="text-fg">{call.cwd}</dd>
              <dt>rule</dt>
              <dd className="text-fg">{call.rule}</dd>
            </dl>
            <p className="mt-4 text-sm text-muted">{call.detail}</p>
            <div className="mt-5 flex flex-col gap-2 sm:flex-row sm:flex-wrap">
              {call.kind === "allow" ? (
                <Button className="w-full sm:w-auto" onClick={() => record("ALLOW")}>
                  Record allow
                </Button>
              ) : null}
              {call.kind === "approve" ? (
                <>
                  <Button className="w-full sm:w-auto" onClick={() => record("APPROVED")}>
                    Approve once
                  </Button>
                  <Button
                    variant="outline"
                    className="w-full sm:w-auto"
                    onClick={() => record("DENIED")}
                  >
                    Deny
                  </Button>
                  <Button variant="ghost" className="w-full sm:w-auto" onClick={() => record("KILLED")}>
                    Kill run
                  </Button>
                </>
              ) : null}
              {call.kind === "deny" ? (
                <Button className="w-full sm:w-auto" onClick={() => record("DENIED")}>
                  Deny — policy
                </Button>
              ) : null}
            </div>
          </div>
        ) : (
          <div>
            <p className="font-display text-2xl text-fg">
              {killed ? "Run killed." : "Run finished."}
            </p>
            <p className="mt-2 text-sm text-muted">
              {killed
                ? "The process group stops. Nothing else in the queue is allowed to continue."
                : "Every call in this run has a verdict. The ledger below is what you would review later."}
            </p>
            <Button className="mt-5" variant="outline" onClick={reset}>
              Start another run
            </Button>
          </div>
        )}
      </div>

      <div className="border-t border-border bg-bg px-4 py-4 sm:px-5">
        <p className="font-mono text-xs tracking-widest text-muted uppercase">Audit</p>
        {ledger.length === 0 ? (
          <p className="mt-3 text-sm text-muted">Nothing recorded yet. Step the gate.</p>
        ) : (
          <ol className="mt-3 space-y-2">
            {ledger.map((row, i) => (
              <li key={`${row.id}-${i}`} className="flex items-start gap-3 font-mono text-xs">
                <span className="w-6 shrink-0 text-muted tabular-nums">{String(i + 1).padStart(2, "0")}</span>
                <span
                  className={cn(
                    "w-[5.5rem] shrink-0 tracking-wide",
                    row.verdict === "APPROVED" || row.verdict === "ALLOW" ? "text-primary" : "text-muted",
                  )}
                >
                  {row.verdict}
                </span>
                <span className="min-w-0 break-all text-fg">{row.command}</span>
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  );
}
