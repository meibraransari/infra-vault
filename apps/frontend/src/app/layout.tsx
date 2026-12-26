import type { Metadata } from "next";
import "./globals.css";
import { AuthProvider } from "@/lib/auth-context";
import { ToastProvider } from "@/lib/toast-context";

export const metadata: Metadata = {
  title: "Infra Vault — Enterprise Infrastructure Secrets Control Plane",
  description:
    "Multi-organization, project-scoped infrastructure and DevOps secrets vault with AES-256-GCM envelope encryption, micro-level time-bound sharing, and HMAC audit trails.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>
        <AuthProvider>
          <ToastProvider>{children}</ToastProvider>
        </AuthProvider>
      </body>
    </html>
  );
}
