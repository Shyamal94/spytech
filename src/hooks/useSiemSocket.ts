import { useEffect, useRef, useState } from 'react';
import { getIdTokenOrNull } from '../lib/firebase.ts';
import type { PresenceUser, SiemWsMessage } from '../types/siem.ts';

export type WsConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'offline';

interface UseSiemSocketOptions {
  enabled: boolean;
  onEvent: (event: SiemWsMessage) => void;
}

export function useSiemSocket({ enabled, onEvent }: UseSiemSocketOptions) {
  const [status, setStatus] = useState<WsConnectionState>('offline');
  const [presenceUsers, setPresenceUsers] = useState<PresenceUser[]>([]);
  const [connectedClients, setConnectedClients] = useState(0);
  const onEventRef = useRef(onEvent);

  useEffect(() => {
    onEventRef.current = onEvent;
  }, [onEvent]);

  useEffect(() => {
    if (!enabled) {
      setStatus('offline');
      return;
    }

    let cancelled = false;
    let socket: WebSocket | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let attempt = 0;

    async function connect() {
      if (cancelled) return;
      setStatus(attempt === 0 ? 'connecting' : 'reconnecting');

      const token = await getIdTokenOrNull();
      if (!token || cancelled) {
        setStatus('offline');
        return;
      }

      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${protocol}//${window.location.host}/ws/siem`;

      try {
        socket = new WebSocket(wsUrl);
      } catch {
        scheduleReconnect();
        return;
      }

      socket.onopen = () => {
        if (cancelled) {
          socket?.close();
          return;
        }
        socket?.send(JSON.stringify({ type: 'auth', token }));
      };

      socket.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data) as SiemWsMessage;
          if (msg.type === 'auth:ok') {
            attempt = 0;
            setStatus('connected');
            setConnectedClients(msg.connectedClients);
            pingTimer = setInterval(() => {
              if (socket && socket.readyState === WebSocket.OPEN) {
                socket.send(JSON.stringify({ type: 'ping' }));
              }
            }, 25000);
          } else if (msg.type === 'presence:update') {
            setPresenceUsers(msg.users);
            setConnectedClients(msg.connectedClients);
          }
          onEventRef.current(msg);
        } catch {
          // Ignore non-JSON control messages
        }
      };

      socket.onclose = () => {
        if (pingTimer) {
          clearInterval(pingTimer);
          pingTimer = null;
        }
        if (!cancelled) {
          scheduleReconnect();
        }
      };

      socket.onerror = () => {
        socket?.close();
      };
    }

    function scheduleReconnect() {
      if (cancelled) return;
      attempt += 1;
      setStatus('reconnecting');
      const delay = Math.min(1000 * Math.pow(1.6, attempt), 12000);
      retryTimer = setTimeout(connect, delay);
    }

    connect();

    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (pingTimer) clearInterval(pingTimer);
      socket?.close();
    };
  }, [enabled]);

  return { status, presenceUsers, connectedClients };
}
