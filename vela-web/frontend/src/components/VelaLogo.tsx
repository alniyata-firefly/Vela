import { useId } from 'react';

export function VelaLogo({ size = 34 }: { size?: number }) {
  const uid = useId().replaceAll(':', '');
  const gradId = `vela-bg-${uid}`;
  const shineId = `vela-shine-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="vela-logo-mark"
    >
      <defs>
        <linearGradient id={gradId} x1="4" y1="2" x2="32" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#457cd4" />
          <stop offset="100%" stopColor="#6574d4" />
        </linearGradient>
        <linearGradient id={shineId} x1="18" y1="0" x2="18" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.28" />
          <stop offset="52%" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect width="36" height="36" rx="10" fill={`url(#${gradId})`} />
      <rect
        x="0.75"
        y="0.75"
        width="34.5"
        height="34.5"
        rx="9.25"
        stroke={`url(#${shineId})`}
        strokeWidth="1.5"
      />
      <path
        d="M19.2 9.0C13.7 12.7 10.5 18.2 9.6 24.8C15.1 23.2 21.0 22.8 26.6 23.3C25.2 17.6 22.7 12.5 19.2 9.0Z"
        fill="#ffffff"
        fillOpacity="0.17"
      />
      <path
        d="M17.5 10.2C13.2 13.6 10.7 18.2 9.8 23.1"
        stroke="#ffffff"
        strokeWidth="1.65"
        strokeLinecap="round"
        strokeOpacity="0.93"
      />
      <path
        d="M20.5 10.6C23.1 13.9 25.0 17.7 26.1 21.6"
        stroke="#ffffff"
        strokeWidth="1.65"
        strokeLinecap="round"
        strokeOpacity="0.93"
      />
      <path
        d="M11.6 24.4C16.0 23.2 20.6 22.9 24.8 23.3"
        stroke="#ffffff"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <path
        d="M18.9 11.1L16.9 23.2"
        stroke="#ffffff"
        strokeWidth="1.55"
        strokeLinecap="round"
        strokeOpacity="0.9"
      />
      <circle cx="19.2" cy="9.0" r="3.8" fill="#ffffff" fillOpacity="0.18" />
      <circle cx="19.2" cy="9.0" r="2.2" fill="#ffffff" />
      <circle cx="9.7" cy="24.8" r="1.95" fill="#ffffff" />
      <circle cx="26.6" cy="23.4" r="1.95" fill="#ffffff" />
      <circle cx="16.9" cy="23.2" r="0.95" fill="#ffffff" fillOpacity="0.95" />
    </svg>
  );
}

export default VelaLogo;
