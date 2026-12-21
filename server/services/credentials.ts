import crypto from 'crypto';
import type { AppRole } from '../../src/types/siem.ts';

// Ephemeral fallback avoids hardcoded secrets while remaining valid for the running process.
// Set SESSION_SECRET in server environment variables for persistent tokens across restarts.
const fallbackKey = crypto.randomBytes(32);

function getSigningKey(): Buffer {
  const configured = process.env['SESSION_SECRET']?.trim();
  if (configured && configured.length >= 16) {
    return crypto.createHash('sha256').update(configured).digest();
  }
  return fallbackKey;
}

const LOGIN_ID_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*';

export function hashPassword(password: string): { hash: string; salt: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}

export function verifyPassword(password: string, expectedHash: string, salt: string): boolean {
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHash, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function generateLoginId(): string {
  const bytes = crypto.randomBytes(6);
  let code = '';
  for (let i = 0; i < 6; i++) {
    code += LOGIN_ID_ALPHABET[bytes[i] % LOGIN_ID_ALPHABET.length];
  }
  return `SP94-${code}`;
}

export function generateTempPassword(): string {
  const bytes = crypto.randomBytes(14);
  let pwd = '';
  for (let i = 0; i < 14; i++) {
    pwd += PASSWORD_ALPHABET[bytes[i] % PASSWORD_ALPHABET.length];
  }
  return `${pwd}!9`;
}

export interface SessionJwtPayload {
  iss: 'spytech94-siem';
  sub: string;
  email: string;
  name: string;
  role: AppRole;
  loginId: string | null;
  iat: number;
  exp: number;
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

export function signSessionJwt(claims: {
  uid: string;
  email: string;
  displayName: string;
  role: AppRole;
  loginId: string | null;
}): string {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload: SessionJwtPayload = {
    iss: 'spytech94-siem',
    sub: claims.uid,
    email: claims.email,
    name: claims.displayName,
    role: claims.role,
    loginId: claims.loginId,
    iat: now,
    exp: now + 60 * 60 * 12,
  };
  const body = base64UrlEncode(JSON.stringify(payload));
  const unsigned = `${header}.${body}`;
  const sig = crypto.createHmac('sha256', getSigningKey()).update(unsigned).digest('base64url');
  return `${unsigned}.${sig}`;
}

export function verifySessionJwt(token: string): SessionJwtPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  if (!header || !body || !sig) return null;

  try {
    const unsigned = `${header}.${body}`;
    const expectedSig = crypto.createHmac('sha256', getSigningKey()).update(unsigned).digest();
    const providedSig = Buffer.from(sig, 'base64url');
    if (expectedSig.length !== providedSig.length) return null;
    if (!crypto.timingSafeEqual(expectedSig, providedSig)) return null;

    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as SessionJwtPayload;
    if (payload.iss !== 'spytech94-siem') return null;
    if (typeof payload.sub !== 'string' || !payload.sub) return null;
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= now) return null;
    return payload;
  } catch {
    return null;
  }
}
