import type { Metadata } from "next";
import { headers } from "next/headers";
import { ThemeProvider } from "next-themes";
import type { ReactNode } from "react";
import localFont from "next/font/local";
import "./globals.css";
import { cn } from "@/lib/utils";

// Geist, the Singularity Markets face, self-hosted (SIL OFL, see ./fonts).
const sans = localFont({ src: "./fonts/geist-latin-wght-normal.woff2", variable: "--font-sans", weight: "100 900" });
const mono = localFont({ src: "./fonts/geist-mono-latin-wght-normal.woff2", variable: "--font-mono-face", weight: "100 900" });

// The request CSP nonce must cover Next's inline hydration scripts.
export const dynamic = "force-dynamic";

/** Page title and description. */
export const metadata: Metadata = {
  title: "Open Institutional Custody",
  description: "Setup and watch-only treasury discovery. No signing authority.",
};

/** Root layout: fonts, theme provider, and the per-request CSP nonce from
 * the `x-nonce` header that `src/proxy.ts` sets. */
export default async function RootLayout({
  children,
}: {
  children: ReactNode;
}) {
  const nonce = (await headers()).get("x-nonce") ?? undefined;

  return (
    <html
      lang="en"
      className={cn("font-sans", sans.variable, mono.variable)}
      suppressHydrationWarning
    >
      <body className="antialiased">
        <ThemeProvider
          attribute="class"
          defaultTheme="dark"
          enableSystem
          disableTransitionOnChange
          storageKey="oic-color-theme"
          nonce={nonce}
        >
          {children}
        </ThemeProvider>
      </body>
    </html>
  );
}
