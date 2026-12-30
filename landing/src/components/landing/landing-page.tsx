import { ArrowRight } from "lucide-react";
import {
  DOCS,
  GITHUB,
  features,
  guarantees,
  notes,
  pillars,
  refusals,
  steps,
} from "./content";
import { GateDemo } from "./gate";
import { Mark } from "./mark";
import { Nav } from "./nav";
import { Pricing } from "./pricing";
import { SignupForm } from "./signup";
import { Button } from "../ui/button";

export function LandingPage() {
  return (
    <div id="top">
      <div className="h-0.5 bg-primary" />
      <Nav />

      <main>
        <section className="mx-auto grid max-w-6xl items-start gap-12 px-5 py-14 md:py-20 lg:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)] lg:gap-14 lg:py-24">
          <div>
            <p className="font-mono text-xs tracking-widest text-primary uppercase">
              Unprivileged Unix supervisor
            </p>
            <h1 className="mt-4 font-display text-5xl leading-[1.02] text-fg sm:text-6xl lg:text-7xl">
              Put local agents in irons.
            </h1>
            <p className="mt-6 max-w-xl text-lg text-muted">
              LegIrons mediates the CLI tools and MCP traffic a coding agent touches, stops for a one-shot
              human approval, and writes a causal audit. Then it cleans up the process group. No daemon. No
              sandbox theater.
            </p>
            <div className="mt-8 flex flex-col gap-3 sm:flex-row">
              <Button asChild size="lg" className="w-full sm:w-auto">
                <a href="#access">
                  Request access
                  <ArrowRight className="size-4" aria-hidden="true" />
                </a>
              </Button>
              <Button asChild size="lg" variant="outline" className="w-full sm:w-auto">
                <a href="#gate">Try the gate</a>
              </Button>
            </div>
            <p className="mt-6 font-mono text-xs leading-relaxed text-muted">
              Linux binary · fail-closed when isolation is on · MIT or Apache-2.0
            </p>
          </div>
          <GateDemo />
        </section>

        <section id="product" className="scroll-mt-24 border-t border-border bg-raised">
          <div className="mx-auto max-w-6xl px-5 py-20 md:py-28">
            <p className="font-mono text-xs tracking-widest text-primary uppercase">The contract</p>
            <h2 className="mt-3 max-w-2xl font-display text-4xl text-fg md:text-5xl">
              Every boundary stated plainly.
            </h2>
            <div className="mt-12 grid gap-10 md:grid-cols-3">
              {pillars.map((pillar) => (
                <article key={pillar.index}>
                  <p className="font-mono text-xs text-primary tabular-nums">{pillar.index}</p>
                  <h3 className="mt-3 font-display text-2xl text-fg">{pillar.title}</h3>
                  <p className="mt-3 text-sm leading-relaxed text-muted">{pillar.body}</p>
                </article>
              ))}
            </div>

            <div className="mt-16 grid gap-px overflow-hidden rounded-lg border border-border bg-border md:grid-cols-2">
              <div className="bg-bg p-6 sm:p-8">
                <h3 className="font-display text-2xl text-fg">What it stands behind</h3>
                <ul className="mt-5 space-y-3">
                  {guarantees.map((item) => (
                    <li key={item} className="border-l-2 border-primary pl-3 text-sm text-fg">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
              <div className="bg-bg p-6 sm:p-8">
                <h3 className="font-display text-2xl text-fg">What it refuses to pretend</h3>
                <ul className="mt-5 space-y-3">
                  {refusals.map((item) => (
                    <li key={item} className="border-l-2 border-border pl-3 text-sm text-muted">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </section>

        <section id="capabilities" className="scroll-mt-24 border-t border-border">
          <div className="mx-auto max-w-6xl px-5 py-20 md:py-28">
            <div className="max-w-2xl">
              <p className="font-mono text-xs tracking-widest text-primary uppercase">Capabilities</p>
              <h2 className="mt-3 font-display text-4xl text-fg md:text-5xl">One binary. Six jobs.</h2>
              <p className="mt-4 text-base text-muted">
                Cooperative where a wrapper is honest about being a wrapper. Enforced where the supervisor
                actually owns the process, the secret, or the namespace.
              </p>
            </div>
            <div className="mt-12 grid gap-px overflow-hidden rounded-lg border border-border bg-border sm:grid-cols-2 lg:grid-cols-3">
              {features.map((feature) => (
                <article key={feature.title} className="bg-bg p-6">
                  <h3 className="font-display text-2xl text-fg">{feature.title}</h3>
                  <p className="mt-3 text-sm leading-relaxed text-muted">{feature.body}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section id="how" className="scroll-mt-24 border-t border-border bg-raised">
          <div className="mx-auto max-w-6xl px-5 py-20 md:py-28">
            <p className="font-mono text-xs tracking-widest text-primary uppercase">A supervised run</p>
            <h2 className="mt-3 max-w-2xl font-display text-4xl text-fg md:text-5xl">
              From policy to the review.
            </h2>
            <ol className="mt-12 grid gap-8 md:grid-cols-2 lg:grid-cols-4">
              {steps.map((step) => (
                <li key={step.n}>
                  <p className="font-display text-4xl text-primary tabular-nums">{step.n}</p>
                  <h3 className="mt-3 font-display text-xl text-fg">{step.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-muted">{step.body}</p>
                </li>
              ))}
            </ol>
            <pre className="mt-12 overflow-x-auto rounded-lg border border-border bg-bg p-4 font-mono text-sm leading-relaxed text-fg">
              <code>{`legiron setup
legiron policy check ./legiron.toml
legiron policy explain ./legiron.toml gh pr merge 42
legiron run --policy ./legiron.toml claude`}</code>
            </pre>
          </div>
        </section>

        <Pricing />

        <section id="proof" className="scroll-mt-24 border-t border-border">
          <div className="mx-auto max-w-6xl px-5 py-20 md:py-28">
            <p className="font-mono text-xs tracking-widest text-primary uppercase">Field notes</p>
            <h2 className="mt-3 max-w-2xl font-display text-4xl text-fg md:text-5xl">
              The job, said without a logo wall.
            </h2>
            <p className="mt-4 max-w-2xl text-sm text-muted">
              Illustrative notes in the voice of the people this is for. LegIrons is early — these are not
              customer endorsements.
            </p>
            <div className="mt-12 grid gap-6 lg:grid-cols-3">
              {notes.map((note) => (
                <figure key={note.role} className="flex flex-col border-t-2 border-primary pt-5">
                  <blockquote className="font-display text-2xl leading-snug text-fg italic">
                    “{note.quote}”
                  </blockquote>
                  <figcaption className="mt-5 text-sm text-muted">{note.role}</figcaption>
                </figure>
              ))}
            </div>
          </div>
        </section>

        <section id="access" className="scroll-mt-24 border-t border-border bg-raised">
          <div className="mx-auto grid max-w-6xl gap-10 px-5 py-20 md:py-28 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] lg:items-start">
            <div>
              <p className="font-mono text-xs tracking-widest text-primary uppercase">Access</p>
              <h2 className="mt-3 font-display text-4xl text-fg md:text-5xl">Supervise a real run. Or get on the list.</h2>
              <p className="mt-4 text-base text-muted">
                Local is ready. Foundry — shared policy, a team console, retained audit — opens with the
                waitlist. Tell us which one you actually need.
              </p>
              <div className="mt-8 flex flex-col gap-3 sm:flex-row">
                <Button asChild variant="outline">
                  <a href={GITHUB} target="_blank" rel="noreferrer noopener">
                    GitHub
                  </a>
                </Button>
                <Button asChild variant="ghost">
                  <a href={DOCS} target="_blank" rel="noreferrer noopener">
                    Project site
                  </a>
                </Button>
              </div>
            </div>
            <SignupForm />
          </div>
        </section>
      </main>

      <footer className="border-t border-border">
        <div className="mx-auto flex max-w-6xl flex-col gap-6 px-5 py-10 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <Mark className="size-5 text-primary" />
            <p className="text-sm text-fg">
              LegIrons
              <span className="text-muted"> · put local agents in irons</span>
            </p>
          </div>
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
            <a className="inline-flex min-h-11 items-center text-muted hover:text-fg" href="#pricing">
              Pricing
            </a>
            <a className="inline-flex min-h-11 items-center text-muted hover:text-fg" href="#access">
              Request access
            </a>
            <a
              className="inline-flex min-h-11 items-center text-muted hover:text-fg"
              href={GITHUB}
              target="_blank"
              rel="noreferrer noopener"
            >
              Source
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
