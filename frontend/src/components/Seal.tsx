export function Seal({ size = 36 }: { size?: number }) {
  return (
    <svg className="seal" width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <circle cx="32" cy="32" r="30" fill="currentColor" />
      <circle cx="32" cy="32" r="22" fill="none" stroke="#f4efe6" strokeWidth="1.4" />
      <circle cx="32" cy="26" r="5.5" fill="#f4efe6" />
      <path d="M28.2 30.5 L32 46 L35.8 30.5 Z" fill="#f4efe6" />
    </svg>
  );
}
