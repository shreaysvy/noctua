export function LandingPage() {
  return (
    <div className="p-8 max-w-5xl mx-auto space-y-8">
      <section className="bg-deep-navy border border-dark-outline rounded-xl p-8 space-y-4">
        <span className="inline-block px-3 py-1 rounded-full bg-amber-tint border border-amber/40 font-mono text-xs text-amber">
          SIM-VALIDATED KUBERNETES INCIDENT SAFETY LAYER
        </span>
        <h1 className="font-headline text-3xl font-semibold leading-tight">
          The on-call engineer that fixes what it can prove, undoes what it can&apos;t, and wakes you only when it should.
        </h1>
        <p className="text-sm text-dark-on-surface-muted max-w-2xl">
          Noctua investigates alerts with typed read tools, quarantines untrusted text, gates every write through a deterministic policy engine, verifies SLOs over a hold window, and logs every step to a SHA-256 hash-chained audit trail. Currently validated in SIM/REPLAY mode; LiveClusterBackend is implemented but not tested against a real cluster.
        </p>
        <div className="pt-2 flex flex-wrap gap-3">
          <a
            href="#/console"
            className="px-5 py-2.5 rounded bg-amber text-ink text-sm font-semibold"
          >
            Open Incident Console
          </a>
          <a
            href="#/safety"
            className="px-5 py-2.5 rounded bg-dark-surface-container-high border border-dark-outline text-sm"
          >
            Inspect Safety Envelope
          </a>
        </div>
      </section>
    </div>
  );
}
