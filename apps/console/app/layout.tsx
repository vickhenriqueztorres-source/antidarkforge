import React from "react";

export const metadata = {
  title: "Antidetect Console",
  description: "Console de administração",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <html lang="pt-BR">
      <body>{children}</body>
    </html>
  );
}
