import React from "react";

export interface AntidetectLogoProps {
  color?: string;
  size?: number;
  glow?: boolean;
}

/**
 * Emblema oficial Cyber-Shield do Antidetect.
 * Usado tanto na barra lateral do Painel (verde neon) quanto em cada Caixinha de Perfil (na cor do perfil).
 */
export function AntidetectLogo({
  color = "#52f21d",
  size = 34,
  glow = true,
}: AntidetectLogoProps): React.JSX.Element {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      style={{
        flexShrink: 0,
        filter: glow ? `drop-shadow(0 0 8px ${color}66)` : undefined,
      }}
    >
      <rect
        x="3"
        y="3"
        width="58"
        height="58"
        rx="14"
        fill="#0c1218"
        stroke={color}
        strokeWidth="2.8"
      />
      <path
        d="M32 10L50 17.5V31.5C50 43.2 42.3 51.6 32 55C21.7 51.6 14 43.2 14 31.5V17.5L32 10Z"
        fill="#131c26"
        stroke={color}
        strokeWidth="2.8"
        strokeLinejoin="round"
      />
      <path
        d="M19.5 26.5L29.5 30.2L27.5 34.2L18.5 30.8L19.5 26.5Z"
        fill={color}
      />
      <path
        d="M44.5 26.5L34.5 30.2L36.5 34.2L45.5 30.8L44.5 26.5Z"
        fill={color}
      />
      <circle cx="32" cy="42.5" r="2.8" fill="#f8fafc" />
      <path
        d="M32 45.3V49.5"
        stroke={color}
        strokeWidth="2.4"
        strokeLinecap="round"
      />
    </svg>
  );
}
