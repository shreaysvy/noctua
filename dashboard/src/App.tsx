import { useEffect, useState } from "react";
import { ArchitecturePage } from "./pages/ArchitecturePage";
import { AuditPage } from "./pages/AuditPage";
import { ConsolePage } from "./pages/ConsolePage";
import { IncidentReportPage } from "./pages/IncidentReportPage";
import { LandingPage } from "./pages/LandingPage";
import { SafetyPage } from "./pages/SafetyPage";
import { TrapPackPage } from "./pages/TrapPackPage";

function getHashRoute(): string {
  const h = window.location.hash.replace(/^#/, "");
  return h || "/console";
}

export default function App() {
  const [route, setRoute] = useState<string>(getHashRoute);

  useEffect(() => {
    const onHash = () => setRoute(getHashRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const nav = [
    { href: "#/console", label: "Console" },
    { href: "#/trap-pack", label: "Trap Pack" },
    { href: "#/audit", label: "Audit & Kill" },
    { href: "#/safety", label: "Safety" },
    { href: "#/architecture", label: "Architecture" },
    { href: "#/", label: "Landing" },
  ];

  let page = <ConsolePage />;
  if (route === "/") page = <LandingPage />;
  else if (route === "/trap-pack") page = <TrapPackPage />;
  else if (route === "/audit") page = <AuditPage />;
  else if (route === "/safety") page = <SafetyPage />;
  else if (route === "/architecture") page = <ArchitecturePage />;
  else if (route.startsWith("/incidents/")) {
    page = <IncidentReportPage incidentId={route.slice("/incidents/".length)} />;
  }

  return (
    <div className="min-h-screen bg-ink text-mist flex flex-col font-sans">
      <nav className="bg-dark-surface-container-low border-b border-dark-outline-subtle px-6 py-2 flex items-center gap-4 text-xs font-medium">
        {nav.map((item) => {
          const active = `#${route}` === item.href;
          return (
            <a
              key={item.href}
              href={item.href}
              className={`px-2.5 py-1 rounded ${
                active ? "bg-dark-surface-container text-amber" : "text-dark-on-surface-muted hover:text-mist"
              }`}
            >
              {item.label}
            </a>
          );
        })}
      </nav>
      <div className="flex-1">{page}</div>
    </div>
  );
}
