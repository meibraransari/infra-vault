import { NextResponse, type NextRequest } from 'next/server';
import { contentSecurityPolicy, findApiOrigins } from '@/lib/content-security-policy';

/** Gives each page view a one-time value. The pages must be rendered per request, see app/layout.tsx. */
export function proxy(request: NextRequest) {
  const policy = contentSecurityPolicy({
    nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64'),
    apiOrigins: findApiOrigins(
      process.env.NEXT_PUBLIC_API_URL,
      process.env.NEXT_PUBLIC_API_PORT,
      request.headers.get('host'),
    ),
    isDevelopment: process.env.NODE_ENV === 'development',
  });
  // Next.js takes the value from the request and adds it to its own scripts
  const headers = new Headers(request.headers);
  headers.set('Content-Security-Policy', policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set('Content-Security-Policy', policy);
  return response;
}

export const config = { matcher: '/((?!_next/static/|_next/image).*)' };
