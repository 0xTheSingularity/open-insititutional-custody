import type { Metadata } from "next";
import { headers } from "next/headers";
import { ThemeProvider } from "next-themes";
import type { ReactNode } from "react";
import { IBM_Plex_Sans, Montserrat } from "next/font/google";
import "./globals.css";
import { cn } from "@/lib/utils";

// Fonts of shadcn preset b6nq9FmNO4. next/font downloads them at build time
// and serves them from this origin; the browser makes no Google request.
const heading = Montserrat({ subsets: ["latin"], variable: "--font-heading" });
const sans = IBM_Plex_Sans({ subsets: ["latin"], variable: "--font-sans" });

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
      className={cn("font-sans", sans.variable, heading.variable)}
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
