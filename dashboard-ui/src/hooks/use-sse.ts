import { useEffect, useRef } from "react";
import axios from "axios";

import { useAuth } from "@/features/auth/use-auth";
import { env } from "@/shared/config/env";
import { endpoints } from "@/shared/api/endpoints";
import { useFeatureFlags } from "@/features/feature-flags/flags-store";

const MAX_DELAY_MS = 30_000;
const INITIAL_DELAY_MS = 1000;

export function useSSE(onMessage: (payload: MessageEvent<string>) => void) {
  const liveUpdates = useFeatureFlags((s) => s.liveUpdates);
  const { accessToken } = useAuth();
  const onMessageRef = useRef(onMessage);

  useEffect(() => {
    onMessageRef.current = onMessage;
  }, [onMessage]);

  useEffect(() => {
    if (!liveUpdates || !accessToken) return;

    let eventSource: EventSource | null = null;
    let cancelled = false;
    let attempt = 0;
    let retryTimer: number | null = null;

    const open = async () => {
      if (cancelled) return;
      try {
        const { data } = await axios.post<{ ticket: string }>(
          `${env.apiBaseUrl}${endpoints.admin.sseTicket}`,
          {},
          { headers: { Authorization: `Bearer ${accessToken}` } },
        );
        const base = env.sseUrl.split("?")[0];
        const url = `${base}?ticket=${encodeURIComponent(data.ticket)}`;
        eventSource = new EventSource(url);
      } catch {
        scheduleRetry();
        return;
      }

      eventSource.onmessage = (ev) => onMessageRef.current(ev);

      eventSource.onerror = () => {
        eventSource?.close();
        eventSource = null;
        scheduleRetry();
      };

      eventSource.onopen = () => {
        attempt = 0;
      };
    };

    const scheduleRetry = () => {
      if (cancelled) return;
      const delay = Math.min(INITIAL_DELAY_MS * 2 ** attempt, MAX_DELAY_MS);
      attempt += 1;
      retryTimer = window.setTimeout(() => {
        void open();
      }, delay);
    };

    void open();

    return () => {
      cancelled = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      eventSource?.close();
    };
  }, [liveUpdates, accessToken]);
}
