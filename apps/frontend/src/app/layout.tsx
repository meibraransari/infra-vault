import type { Metadata } from "next";
import { connection } from "next/server";
import "@fontsource/space-grotesk/400.css";
import "@fontsource/space-grotesk/500.css";
import "@fontsource/space-grotesk/600.css";
import "@fontsource/space-grotesk/700.css";
import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "@fontsource/roboto-mono/400.css";
import "@fontsource/roboto-mono/500.css";
import "@fontsource/roboto-mono/700.css";
import "./globals.css";
import { AuthProvider } from "@/lib/auth-context";
import { ToastProvider } from "@/lib/toast-context";
import IpAccessGuard from "@/components/IpAccessGuard";

export const metadata: Metadata = {
  title: "Infra Vault — Enterprise Infrastructure Secrets Control Plane",
  description:
    "Multi-organization, project-scoped infrastructure and DevOps secrets vault with AES-256-GCM envelope encryption, micro-level time-bound sharing, and HMAC audit trails.",
};

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // The scripts of a page prepared at build time could not carry the one-time value from src/proxy.ts
  await connection();
  return (
    <html lang="en">
      <body>
        <AuthProvider>
          <ToastProvider>
            <IpAccessGuard />
            {children}
          </ToastProvider>
        </AuthProvider>
      </body>
    </html>
  );
}
