import { useEffect, useState } from "react";

export interface LiveEvent {
  type: string;
  data: Record<string, any>;
  timestamp: string;
}

export function useLiveEvents(onEvent?: (event: LiveEvent) => void) {
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState<LiveEvent[]>([]);

  useEffect(() => {
    const configured = import.meta.env.VITE_WS_BASE_URL as string | undefined;
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = configured ? `${configured}/ws` : `${protocol}//${window.location.host}/ws`;

    let ws: WebSocket | null = null;
    let timer: number | undefined;
    let cancelled = false;

    const connect = () => {
      if (cancelled) return;
      try {
        ws = new WebSocket(wsUrl);
        ws.onopen = () => setConnected(true);
        ws.onclose = () => {
          setConnected(false);
          if (!cancelled) timer = window.setTimeout(connect, 3000);
        };
        ws.onerror = () => setConnected(false);
        ws.onmessage = (evt) => {
          try {
            const parsed = JSON.parse(evt.data) as LiveEvent;
            setEvents((prev) => [parsed, ...prev].slice(0, 40));
            onEvent?.(parsed);
          } catch {
            // ignore non-JSON frames
          }
        };
      } catch {
        setConnected(false);
        if (!cancelled) timer = window.setTimeout(connect, 4000);
      }
    };

    connect();
    return () => {
      cancelled = true;
      if (timer) window.clearTimeout(timer);
      ws?.close();
    };
  }, [onEvent]);

  return { connected, events };
}
