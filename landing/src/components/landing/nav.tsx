import { useState } from "react";
import { Menu, X } from "lucide-react";
import { navLinks } from "./content";
import { Mark } from "./mark";
import { Button } from "../ui/button";

export function Nav() {
  const [open, setOpen] = useState(false);

  return (
    <header className="sticky top-0 z-40 border-b border-border bg-bg/90 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-3 px-5">
        <a href="#top" className="flex min-h-11 items-center gap-2 text-fg">
          <Mark className="size-6 text-primary" />
          <span className="font-display text-xl tracking-tight">LegIrons</span>
        </a>
        <nav className="hidden items-center gap-1 md:flex" aria-label="Primary">
          {navLinks.map((link) => (
            <a
              key={link.href}
              href={link.href}
              className="inline-flex min-h-11 items-center rounded-md px-3 text-sm text-muted hover:bg-surface hover:text-fg"
            >
              {link.label}
            </a>
          ))}
        </nav>
        <div className="flex items-center gap-2">
          <Button asChild className="hidden sm:inline-flex">
            <a href="#access">Request access</a>
          </Button>
          <button
            type="button"
            className="inline-flex size-11 items-center justify-center rounded-md text-fg hover:bg-surface md:hidden"
            aria-expanded={open}
            aria-controls="mobile-nav"
            onClick={() => setOpen((value) => !value)}
          >
            <span className="sr-only">{open ? "Close menu" : "Open menu"}</span>
            {open ? <X className="size-5" /> : <Menu className="size-5" />}
          </button>
        </div>
      </div>
      {open ? (
        <nav id="mobile-nav" className="border-t border-border px-3 py-2 md:hidden" aria-label="Mobile">
          {navLinks.map((link) => (
            <a
              key={link.href}
              href={link.href}
              className="flex min-h-11 items-center rounded-md px-2 text-base text-fg hover:bg-surface"
              onClick={() => setOpen(false)}
            >
              {link.label}
            </a>
          ))}
          <a
            href="#access"
            className="flex min-h-11 items-center rounded-md px-2 text-base font-semibold text-primary"
            onClick={() => setOpen(false)}
          >
            Request access
          </a>
        </nav>
      ) : null}
    </header>
  );
}
