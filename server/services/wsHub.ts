import type { IncomingMessage, Server } from 'http';
import { WebSocket, WebSocketServer } from 'ws';
import { adminAuth } from '../../src/lib/firebase-admin.ts';
import { getOrCreateUser } from '../../src/db/repository.ts';
import type { PresenceUser, SiemWsMessage } from '../../src/types/siem.ts';
import { recordWsMessageSent, setWsConnections } from './metrics.ts';

interface AuthenticatedClient {
  socket: WebSocket;
  user: PresenceUser;
}

const clients = new Map<WebSocket, AuthenticatedClient>();
let wss: WebSocketServer | null = null;

function broadcastRaw(payload: SiemWsMessage) {
  const data = JSON.stringify(payload);
  let sent = 0;
  for (const [sock] of clients) {
    if (sock.readyState === WebSocket.OPEN) {
      sock.send(data);
      sent += 1;
    }
  }
  recordWsMessageSent(sent);
}

function broadcastPresence() {
  const uniqueByUid = new Map<string, PresenceUser>();
  for (const c of clients.values()) {
    uniqueByUid.set(c.user.uid, c.user);
  }
  broadcastRaw({
    type: 'presence:update',
    users: Array.from(uniqueByUid.values()),
    connectedClients: clients.size,
  });
  setWsConnections(clients.size);
}

export function broadcastSiemEvent(payload: SiemWsMessage) {
  if (!wss) return;
  broadcastRaw(payload);
}

export function getActiveWsCount(): number {
  return clients.size;
}

export function attachWebSocketServer(httpServer: Server) {
  wss = new WebSocketServer({ server: httpServer, path: '/ws/siem', maxPayload: 64 * 1024 });

  wss.on('connection', (socket: WebSocket, _req: IncomingMessage) => {
    let authenticated = false;

    const authTimer = setTimeout(() => {
      if (!authenticated && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: 'error', message: 'Authentication timed out.' }));
        socket.close(4401, 'Authentication required');
      }
    }, 8000);

    socket.on('message', async (raw) => {
      try {
        const msg = JSON.parse(raw.toString()) as { type?: string; token?: string };

        if (!authenticated) {
          if (msg.type !== 'auth' || typeof msg.token !== 'string' || !msg.token.trim()) {
            socket.send(JSON.stringify({ type: 'error', message: 'Missing auth token.' }));
            socket.close(4401, 'Unauthorized');
            return;
          }

          let dbUser: { uid: string; email: string; displayName: string; role: string; accountStatus?: string } | null = null;
          const { verifySessionJwt } = await import('./credentials.ts');
          const { getUserByUid } = await import('../../src/db/repository.ts');

          const customClaims = verifySessionJwt(msg.token.trim());
          if (customClaims) {
            dbUser = await getUserByUid(customClaims.sub);
            if (!dbUser || dbUser.accountStatus === 'disabled') {
              socket.send(JSON.stringify({ type: 'error', message: 'Account disabled or inactive.' }));
              socket.close(4401, 'Unauthorized');
              return;
            }
          } else {
            const decoded = await adminAuth.verifyIdToken(msg.token.trim());
            const email = decoded.email ?? '';
            const displayName = decoded.name ?? (email ? email.split('@')[0] : 'Analyst');
            dbUser = await getOrCreateUser(decoded.uid, email, displayName);
            if (dbUser.accountStatus === 'disabled') {
              socket.send(JSON.stringify({ type: 'error', message: 'Account disabled.' }));
              socket.close(4401, 'Unauthorized');
              return;
            }
          }

          authenticated = true;
          clearTimeout(authTimer);

          const presence: PresenceUser = {
            uid: dbUser.uid,
            email: dbUser.email,
            displayName: dbUser.displayName,
            role: (dbUser.role as PresenceUser['role']) || 'analyst',
            connectedAt: new Date().toISOString(),
          };

          clients.set(socket, { socket, user: presence });
          socket.send(
            JSON.stringify({
              type: 'auth:ok',
              user: presence,
              connectedClients: clients.size,
            } satisfies SiemWsMessage),
          );
          broadcastPresence();
          return;
        }

        if (msg.type === 'ping') {
          socket.send(JSON.stringify({ type: 'pong' }));
        }
      } catch (error) {
        console.warn('WebSocket auth/message failed:', error instanceof Error ? error.message : error);
        if (!authenticated) {
          clearTimeout(authTimer);
          socket.send(JSON.stringify({ type: 'error', message: 'Invalid authentication token.' }));
          socket.close(4401, 'Unauthorized');
        }
      }
    });

    socket.on('close', () => {
      clearTimeout(authTimer);
      if (clients.delete(socket)) {
        broadcastPresence();
      }
    });

    socket.on('error', () => {
      clearTimeout(authTimer);
      if (clients.delete(socket)) {
        broadcastPresence();
      }
    });
  });

  return wss;
}
