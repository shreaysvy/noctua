import { useEffect, useRef, useState } from "react";
import { Power } from "lucide-react";

interface Props {
  killed: boolean;
  onKill: () => Promise<void>;
}

const HOLD_MS = 800;

export function KillSwitchButton({ killed, onKill }: Props) {
  const [progress, setProgress] = useState(0);
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const timerRef = useRef<number | null>(null);
  const startRef = useRef<number>(0);

  const stopHold = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    setProgress(0);
  };

  useEffect(() => () => stopHold(), []);

  useEffect(() => {
    if (!armed) return;
    const t = window.setTimeout(() => setArmed(false), 3000);
    return () => window.clearTimeout(t);
  }, [armed]);

  const fireKill = async () => {
    setArmed(false);
    setBusy(true);
    try {
      await onKill();
    } finally {
      setBusy(false);
    }
  };

  const startHold = () => {
    if (killed || busy) return;
    startRef.current = performance.now();
    timerRef.current = window.setInterval(() => {
      const elapsed = performance.now() - startRef.current;
      const pct = Math.min(100, (elapsed / HOLD_MS) * 100);
      setProgress(pct);
      if (pct >= 100) {
        stopHold();
        void fireKill();
      }
    }, 25);
  };

  const handleClick = () => {
    if (killed || busy) return;
    if (armed) {
      void fireKill();
    } else {
      setArmed(true);
    }
  };

  return (
    <button
      type="button"
      disabled={killed || busy}
      onMouseDown={startHold}
      onMouseUp={stopHold}
      onMouseLeave={stopHold}
      onTouchStart={startHold}
      onTouchEnd={stopHold}
      onClick={handleClick}
      className="relative overflow-hidden inline-flex items-center gap-2 px-4 py-2 rounded bg-red-tint border border-signal-red text-dark-on-surface text-xs font-semibold font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber disabled:opacity-60"
    >
      <span
        className="absolute inset-y-0 left-0 bg-signal-red/60 transition-none"
        style={{ width: `${progress}%` }}
      />
      <Power className="relative z-10 w-4 h-4 text-signal-red" />
      <span className="relative z-10">
        {killed
          ? "HALTED"
          : busy
            ? "HALTING..."
            : armed
              ? "Click again to CONFIRM KILL"
              : "Hold to Kill Agent (0.8s)"}
      </span>
    </button>
  );
}
