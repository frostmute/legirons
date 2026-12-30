import { useState } from "react";
import { Check } from "lucide-react";
import { tiers } from "./content";
import { Button } from "../ui/button";
import { cn } from "../../lib/cn";

type Period = "monthly" | "annual";

function priceLabel(monthly: number | null, annual: number | null, period: Period) {
  const amount = period === "annual" ? annual : monthly;
  if (amount === null) return "Custom";
  return `$${amount}`;
}

export function Pricing() {
  const [period, setPeriod] = useState<Period>("annual");

  return (
    <section id="pricing" className="scroll-mt-24 border-t border-border">
      <div className="mx-auto max-w-6xl px-5 py-20 md:py-28">
        <div className="flex flex-col gap-6 md:flex-row md:items-end md:justify-between">
          <div className="max-w-xl">
            <p className="font-mono text-xs tracking-widest text-primary uppercase">Pricing</p>
            <h2 className="mt-3 font-display text-4xl text-fg md:text-5xl">Local is free. Teams are opening.</h2>
            <p className="mt-4 text-base text-muted">
              The binary you run today costs nothing. Foundry and Armory are the commercial shape on the
              waitlist — published list prices, not a checkout.
            </p>
          </div>
          <div
            role="group"
            aria-label="Billing period"
            className="inline-flex w-full rounded-md border border-border bg-raised p-1 sm:w-auto"
          >
            <button
              type="button"
              aria-pressed={period === "monthly"}
              onClick={() => setPeriod("monthly")}
              className={cn(
                "min-h-11 flex-1 rounded-sm px-4 text-sm font-semibold sm:flex-none",
                period === "monthly" ? "bg-surface text-fg" : "text-muted",
              )}
            >
              Monthly
            </button>
            <button
              type="button"
              aria-pressed={period === "annual"}
              onClick={() => setPeriod("annual")}
              className={cn(
                "min-h-11 flex-1 rounded-sm px-4 text-sm font-semibold sm:flex-none",
                period === "annual" ? "bg-surface text-fg" : "text-muted",
              )}
            >
              Annual
            </button>
          </div>
        </div>

        <div className="mt-10 grid gap-4 lg:grid-cols-3">
          {tiers.map((tier) => {
            const external = tier.href.startsWith("http");
            return (
              <article
                key={tier.name}
                className={cn(
                  "flex flex-col rounded-lg border bg-raised p-5 sm:p-6",
                  tier.featured ? "border-primary" : "border-border",
                )}
              >
                <div className="flex items-center justify-between gap-3">
                  <h3 className="font-display text-2xl text-fg">{tier.name}</h3>
                  <span className="font-mono text-xs tracking-widest text-muted uppercase">{tier.eyebrow}</span>
                </div>
                <p className="mt-4 flex items-baseline gap-2">
                  <span className="font-display text-5xl text-fg tabular-nums">
                    {priceLabel(tier.monthly, tier.annual, period)}
                  </span>
                </p>
                <p className="mt-1 text-sm text-muted">
                  {tier.monthly === null
                    ? tier.unit
                    : period === "annual" && tier.monthly > 0
                      ? `${tier.unit}, billed yearly`
                      : tier.unit}
                </p>
                <p className="mt-4 text-sm text-muted">{tier.blurb}</p>
                <ul className="mt-6 flex-1 space-y-3">
                  {tier.features.map((feature) => (
                    <li key={feature} className="flex gap-2 text-sm text-fg">
                      <Check className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                      <span>{feature}</span>
                    </li>
                  ))}
                </ul>
                <Button asChild variant={tier.featured ? "primary" : "outline"} className="mt-6 w-full">
                  <a
                    href={tier.href}
                    {...(external ? { target: "_blank", rel: "noreferrer noopener" } : {})}
                  >
                    {tier.cta}
                  </a>
                </Button>
              </article>
            );
          })}
        </div>
      </div>
    </section>
  );
}
