import { useEffect, useId, useState, type FormEvent } from "react";
import { segments } from "./content";
import { Button } from "../ui/button";

const STORAGE_KEY = "legirons.waitlist";

type Saved = {
  email: string;
  segment: string;
  savedAt: string;
};

function readSaved(): Saved | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<Saved>;
    if (!parsed.email || !parsed.segment || !parsed.savedAt) return null;
    return { email: parsed.email, segment: parsed.segment, savedAt: parsed.savedAt };
  } catch {
    return null;
  }
}

function isEmail(value: string) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

export function SignupForm() {
  const emailId = useId();
  const segmentId = useId();
  const errorId = useId();
  const [email, setEmail] = useState("");
  const [segment, setSegment] = useState<string>(segments[0].value);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState<Saved | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    setSaved(readSaved());
    setReady(true);
  }, []);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = email.trim();
    if (!next) {
      setError("Enter an email.");
      return;
    }
    if (!isEmail(next)) {
      setError("That does not look like an email.");
      return;
    }
    const entry: Saved = {
      email: next,
      segment,
      savedAt: new Date().toISOString(),
    };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(entry));
    setSaved(entry);
    setError("");
  }

  function reset() {
    localStorage.removeItem(STORAGE_KEY);
    setSaved(null);
    setEmail("");
    setSegment(segments[0].value);
    setError("");
  }

  if (!ready) {
    return <div className="min-h-48 rounded-lg border border-border bg-raised" aria-hidden="true" />;
  }

  if (saved) {
    const label = segments.find((item) => item.value === saved.segment)?.label ?? saved.segment;
    return (
      <div className="rounded-lg border border-primary/50 bg-raised p-5 sm:p-6" role="status">
        <p className="font-mono text-xs tracking-widest text-primary uppercase">On the list</p>
        <h3 className="mt-3 font-display text-3xl text-fg">We’ll write to {saved.email}.</h3>
        <p className="mt-3 text-sm text-muted">
          Noted as: {label}. This preview keeps the request on this device only — nothing was sent to a
          server. The local binary is the thing you can run today.
        </p>
        <Button variant="ghost" className="mt-4 px-0" onClick={reset}>
          Use a different email
        </Button>
      </div>
    );
  }

  return (
    <form onSubmit={onSubmit} noValidate className="rounded-lg border border-border bg-raised p-5 sm:p-6">
      <div className="space-y-4">
        <div>
          <label htmlFor={emailId} className="block text-sm font-semibold text-fg">
            Email
          </label>
          <input
            id={emailId}
            name="email"
            type="email"
            autoComplete="email"
            inputMode="email"
            required
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
              if (error) setError("");
            }}
            placeholder="you@company.com"
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? errorId : undefined}
            className="mt-2 w-full min-h-11 rounded-md border border-border bg-bg px-3 text-base text-fg placeholder:text-muted"
          />
        </div>
        <div>
          <label htmlFor={segmentId} className="block text-sm font-semibold text-fg">
            What you need
          </label>
          <select
            id={segmentId}
            name="segment"
            value={segment}
            onChange={(event) => setSegment(event.target.value)}
            className="mt-2 w-full min-h-11 rounded-md border border-border bg-bg px-3 text-base text-fg"
          >
            {segments.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
        </div>
        {error ? (
          <p id={errorId} className="text-sm text-primary" role="alert">
            {error}
          </p>
        ) : null}
        <Button type="submit" size="lg" className="w-full">
          Request access
        </Button>
        <p className="text-xs leading-relaxed text-muted">
          Foundry and Armory are not a checkout yet. Your address stays in this browser so you can see the
          confirmation. Run the open-source supervisor from GitHub in the meantime.
        </p>
      </div>
    </form>
  );
}
