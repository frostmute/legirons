export const GITHUB = "https://github.com/frostmute/legirons";
export const DOCS = "https://frostmute.github.io/legirons/";

export const navLinks = [
  { href: "#product", label: "Product" },
  { href: "#capabilities", label: "Capabilities" },
  { href: "#pricing", label: "Pricing" },
  { href: "#proof", label: "Notes" },
] as const;

export type CallKind = "allow" | "approve" | "deny";

export type ScriptedCall = {
  id: string;
  command: string;
  cwd: string;
  rule: string;
  kind: CallKind;
  detail: string;
};

export const RUN: ScriptedCall[] = [
  {
    id: "status",
    command: "git status",
    cwd: "~/src/billing",
    rule: "git.status",
    kind: "allow",
    detail: "Read-only git is on the allow list. It is logged, not gated.",
  },
  {
    id: "push",
    command: "git push origin main",
    cwd: "~/src/billing",
    rule: "git.push",
    kind: "approve",
    detail: "Push requires approval. One shot, this argv, this working directory.",
  },
  {
    id: "merge",
    command: "gh pr merge 42",
    cwd: "~/src/billing",
    rule: "gh.pr.merge",
    kind: "approve",
    detail: "Merging is a different rule from listing pull requests. Exact action, not a prefix guess.",
  },
  {
    id: "delete",
    command: "kubectl delete namespace prod",
    cwd: "~/src/billing",
    rule: "kubectl.delete",
    kind: "deny",
    detail: "Destructive kubectl is denied by policy. There is no approve button to mash.",
  },
];

export const pillars = [
  {
    index: "01",
    title: "Exact, one-shot approvals",
    body: "Approve once is bound to the canonical executable, argv, and cwd. It does not become approve forever, and it does not cover the next flag.",
  },
  {
    index: "02",
    title: "A ledger you can read later",
    body: "Durable JSONL under your state directory. List, show, tail, and prune runs after the agent has gone quiet. No vendor account required to review what happened.",
  },
  {
    index: "03",
    title: "Isolation only when you ask",
    body: "--isolate uses bubblewrap namespaces and fails closed if it cannot. The default mode is cooperative mediation. It does not pretend to be a kernel sandbox.",
  },
] as const;

export const features = [
  {
    title: "Process supervision",
    body: "Starts the root child, forwards SIGINT and SIGTERM, and cleans up whatever is left in the original process group.",
  },
  {
    title: "CLI policy",
    body: "Conservative profiles for git, gh, npm, cargo, kubectl, and terraform. Editable TOML rules. Decisions you can explain before you run.",
  },
  {
    title: "MCP mediation",
    body: "Policy for Streamable HTTP proxies and supervisor-managed stdio servers, including JSON-pointer argument rules.",
  },
  {
    title: "Secret brokering",
    body: "Load secrets from env, file, command, or keychain. Scrub them from the child, zeroize, and redact literals in the record.",
  },
  {
    title: "Operator console",
    body: "One-shot approvals in the terminal or a localhost web console, with an optional desktop notification and a terminal bell.",
  },
  {
    title: "Optional namespaces",
    body: "User, mount, PID, IPC, UTS, and network namespaces via bubblewrap. The project directory is exposed. Direct network is not.",
  },
] as const;

export const steps = [
  {
    n: "01",
    title: "Set the boundary",
    body: "legiron setup writes a policy you can read. Check it. Explain a call before the agent makes it.",
  },
  {
    n: "02",
    title: "Run the agent under it",
    body: "legiron run --policy ./legiron.toml claude. One binary. No daemon waiting around after the run ends.",
  },
  {
    n: "03",
    title: "Approve the exact action",
    body: "Safe reads pass and get logged. Push, merge, and apply stop for a human. Deny or kill is always available.",
  },
  {
    n: "04",
    title: "Review the causal record",
    body: "runs list, show, and tail. Prune what you do not need to keep. The audit stays on the machine that did the work.",
  },
] as const;

export const guarantees = [
  "Process lifecycle of the supervised group",
  "Cleanup of processes left in that group",
  "Credential brokering with child scrubbing",
  "One-shot approvals tied to an exact action",
  "A local, append-only JSONL audit of the run",
] as const;

export const refusals = [
  "A universal same-UID sandbox in the default mode",
  "Tamper-proof storage against root or the kernel",
  "Protection if the operator is already compromised",
  "Silent fallback when isolation cannot be built",
  "Theater that calls a wrapper a security boundary",
] as const;

export type Tier = {
  name: string;
  eyebrow: string;
  blurb: string;
  monthly: number | null;
  annual: number | null;
  unit: string;
  cta: string;
  href: string;
  featured: boolean;
  features: string[];
};

export const tiers: Tier[] = [
  {
    name: "Local",
    eyebrow: "Shipping",
    blurb: "The supervisor, on your machine. This is the product that exists today.",
    monthly: 0,
    annual: 0,
    unit: "forever",
    cta: "View on GitHub",
    href: GITHUB,
    featured: false,
    features: [
      "Single Rust binary, no daemon",
      "CLI profiles and editable TOML",
      "Terminal and localhost approvals",
      "Local JSONL audit and run review",
      "Optional bubblewrap isolation",
      "MIT or Apache-2.0",
    ],
  },
  {
    name: "Foundry",
    eyebrow: "Waitlist",
    blurb: "Shared policy and a team ledger. List price for early access — not a live checkout.",
    monthly: 24,
    annual: 18,
    unit: "per seat / month",
    cta: "Request access",
    href: "#access",
    featured: true,
    features: [
      "Everything in Local",
      "Shared policy packs for a team",
      "Operator console past localhost",
      "90-day audit retention and export",
      "Approval routing off the laptop",
      "Email support while you roll it out",
    ],
  },
  {
    name: "Armory",
    eyebrow: "Waitlist",
    blurb: "For a security org that needs a signed boundary and a named human.",
    monthly: null,
    annual: null,
    unit: "talk to us",
    cta: "Talk to us",
    href: "#access",
    featured: false,
    features: [
      "Everything in Foundry",
      "SSO and SCIM",
      "Signed policy bundles",
      "Private retention window",
      "Air-gapped install guidance",
      "A named support channel",
    ],
  },
];

export const notes = [
  {
    quote: "Read-only git should not feel like a negotiation. Push should.",
    role: "Staff engineer, running a coding agent on a billing repo",
  },
  {
    quote: "I wanted the audit on the machine that did the work, not in someone else’s tenancy.",
    role: "Security reviewer, evaluating local agents",
  },
  {
    quote: "If isolation cannot be built, fail the run. Do not smile and continue.",
    role: "Platform lead, Linux-first shop",
  },
] as const;

export const segments = [
  { value: "solo", label: "I run agents on my own machine" },
  { value: "team", label: "I want this for a team" },
  { value: "security", label: "I review this for security" },
] as const;
