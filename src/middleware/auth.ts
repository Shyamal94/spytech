import type { Request, Response, NextFunction } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { adminAuth } from '../lib/firebase-admin.ts';
import {
  getOrCreateUser,
  getUserByUid,
  type AppRole,
} from '../db/repository.ts';
import { verifySessionJwt } from '../../server/services/credentials.ts';

export interface AuthUserContext {
  uid: string;
  email: string;
  displayName: string;
  role: AppRole;
  loginId: string | null;
  mustChangePassword: boolean;
  authProvider: 'firebase' | 'credentials';
  dbId: number;
}

export interface AuthRequest extends Request {
  user?: DecodedIdToken;
  appUser?: AuthUserContext;
}

export const requireAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Unauthorized: Missing bearer token' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Unauthorized: Empty bearer token' });
    return;
  }

  // 1. Check custom spytech94 HMAC-SHA256 JWT (for admin-approved Login ID + Password users)
  const customClaims = verifySessionJwt(token);
  if (customClaims) {
    try {
      const dbUser = await getUserByUid(customClaims.sub);
      if (!dbUser || dbUser.accountStatus === 'disabled') {
        res.status(401).json({ error: 'Account is disabled or no longer active.' });
        return;
      }
      req.appUser = {
        uid: dbUser.uid,
        email: dbUser.email,
        displayName: dbUser.displayName,
        role: (dbUser.role as AppRole) || 'analyst',
        loginId: dbUser.loginId ?? null,
        mustChangePassword: Boolean(dbUser.mustChangePassword),
        authProvider: 'credentials',
        dbId: dbUser.id,
      };
      next();
      return;
    } catch (error) {
      console.error('Credential session verification failed:', error);
      res.status(500).json({ error: 'Unable to load account profile. Please try again.' });
      return;
    }
  }

  // 2. Otherwise verify Firebase RS256 ID token (for Google SSO users)
  try {
    const decoded = await adminAuth.verifyIdToken(token);
    req.user = decoded;
    const email = decoded.email ?? '';
    const displayName = decoded.name ?? (email ? email.split('@')[0] : 'Analyst');
    const synced = await getOrCreateUser(decoded.uid, email, displayName);
    if (synced.accountStatus === 'disabled') {
      res.status(403).json({ error: 'Account has been disabled by an administrator.' });
      return;
    }
    req.appUser = {
      uid: synced.uid,
      email: synced.email,
      displayName: synced.displayName,
      role: (synced.role as AppRole) || 'analyst',
      loginId: synced.loginId ?? null,
      mustChangePassword: Boolean(synced.mustChangePassword),
      authProvider: 'firebase',
      dbId: synced.id,
    };
    next();
  } catch (error) {
    console.error('Auth verification failed:', error);
    const isDbError = error instanceof Error && error.message.startsWith('Database ');
    if (isDbError) {
      res.status(500).json({ error: 'Unable to load account profile. Please try again.' });
      return;
    }
    res.status(401).json({ error: 'Unauthorized: Invalid or expired token' });
  }
};

export function requireRole(allowedRoles: AppRole[]) {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    const role = req.appUser?.role;
    if (!role || !allowedRoles.includes(role)) {
      res.status(403).json({
        error: `Forbidden: Requires role ${allowedRoles.join(' or ')}.`,
      });
      return;
    }
    next();
  };
}
