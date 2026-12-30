export function Mark({ className = "size-6" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
      <rect
        x="2.25"
        y="7.5"
        width="7.5"
        height="10.5"
        rx="3.75"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
      />
      <rect
        x="14.25"
        y="7.5"
        width="7.5"
        height="10.5"
        rx="3.75"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
      />
      <path d="M9.75 12.75h4.5" stroke="currentColor" strokeWidth="1.75" strokeLinecap="square" />
    </svg>
  );
}
