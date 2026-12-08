import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorMessage, fileBody, type ProjectSummary } from "./api/client";
import { emptyProject } from "./editor/model";

type Health = { state: "loading" } | { state: "ok"; version: string } | { state: "down" };

const DEMO_URL = "/demo-pme.infrascope.json";

const rtf = new Intl.RelativeTimeFormat("fr", { numeric: "auto" });
const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60],
];

/** « il y a 3 heures », « hier »… ; la date exacte reste en infobulle. */
export function relativeDate(iso: string, now = Date.now()): string {
  const diff = (new Date(iso).getTime() - now) / 1000;
  for (const [unit, secs] of STEPS) {
    if (Math.abs(diff) >= secs) return rtf.format(Math.round(diff / secs), unit);
  }
  return "à l'instant";
}

const plural = (n: number, one: string, many: string) => `${n} ${n > 1 ? many : one}`;

function Logo() {
  return (
    <svg className="logo" viewBox="0 0 32 32" aria-hidden="true">
      <rect width="32" height="32" rx="7" fill="#2b5fd9" />
      <path d="M9 10L23 10M9 10L16 23M23 10L16 23" stroke="#fff" strokeWidth="1.6" />
      <circle cx="9" cy="10" r="3" fill="#fff" /><circle cx="23" cy="10" r="3" fill="#fff" />
      <circle cx="16" cy="23" r="3" fill="#fff" />
    </svg>
  );
}

/** Schéma décoratif : Internet → firewall → cœur → serveurs. */
function TopologyArt() {
  const n = (x: number, y: number, label: string, color: string) => (
    <g key={label}>
      <rect x={x - 26} y={y - 13} width="52" height="26" rx="5" fill="#1b222c" stroke="#3a4656" />
      <rect x={x - 21} y={y - 7} width="14" height="14" rx="3" fill={color} />
      <text x={x - 3} y={y + 4} fontSize="10" fill="#c2cbd7">{label}</text>
    </g>
  );
  return (
    <svg className="hero-art" viewBox="0 0 320 190" aria-hidden="true">
      <g stroke="#55657a" strokeWidth="1.4" fill="none">
        <path d="M160 30V70" /><path d="M160 96V120" />
        <path d="M160 120H70V150" /><path d="M160 120V150" /><path d="M160 120H250V150" />
        <path d="M186 83H256" strokeDasharray="4 3" />
      </g>
      {n(160, 26, "WAN", "#6b7a90")}
      {n(160, 83, "FW", "#c2412d")}
      {n(272, 83, "DMZ", "#b7791f")}
      {n(70, 163, "LAN", "#2b5fd9")}
      {n(160, 163, "SRV", "#2f855a")}
      {n(250, 163, "DB", "#6b46c1")}
    </svg>
  );
}

function StartIcon({ kind }: { kind: "new" | "pkt" | "json" }) {
  const common = { fill: "none", stroke: "currentColor", strokeWidth: 1.7, strokeLinecap: "round" as const, strokeLinejoin: "round" as const };
  return (
    <svg className="start-icon" viewBox="0 0 24 24" aria-hidden="true">
      {kind === "new" && <g {...common}><rect x="4" y="4" width="16" height="16" rx="3" /><path d="M12 8v8M8 12h8" /></g>}
      {kind === "pkt" && <g {...common}><rect x="3" y="6" width="7" height="5" rx="1" /><rect x="14" y="6" width="7" height="5" rx="1" /><rect x="8.5" y="15" width="7" height="5" rx="1" /><path d="M6.5 11v2h11v-2M12 13v2" /></g>}
      {kind === "json" && <g {...common}><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" /><path d="M14 3v5h5M12 11v6M9.5 14.5 12 17l2.5-2.5" /></g>}
    </svg>
  );
}

export function ProjectList({ onOpen, onImportPkt }: { onOpen: (id: string) => void; onImportPkt?: () => void }) {
  const [health, setHealth] = useState<Health>({ state: "loading" });
  const [projects, setProjects] = useState<ProjectSummary[] | null>(null);
  const [message, setMessage] = useState<string>("");
  const [query, setQuery] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    const { data, error } = await api.GET("/api/projects");
    if (error || !data) {
      setMessage(`Impossible de charger les projets : ${errorMessage(error)}`);
      return;
    }
    setProjects(data);
  }, []);

  useEffect(() => {
    api.GET("/api/health")
      .then(({ data }) => setHealth(data ? { state: "ok", version: data.version } : { state: "down" }))
      .catch(() => setHealth({ state: "down" }));
    refresh().catch(() => setMessage("Serveur injoignable."));
  }, [refresh]);

  const shown = useMemo(() => {
    const q = query.trim().toLocaleLowerCase("fr");
    return [...(projects ?? [])]
      .filter((p) => !q || p.name.toLocaleLowerCase("fr").includes(q))
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  }, [projects, query]);

  async function importProject(file: File) {
    const { data, error } = await api.POST("/api/projects/import", {
      params: { query: { as_copy: true } },
      ...fileBody(file),
    });
    setMessage(error ? `Import refusé : ${errorMessage(error)}` : `Projet « ${data!.name} » importé.`);
    await refresh();
  }

  async function loadDemo() {
    try {
      const res = await globalThis.fetch(new Request(new URL(DEMO_URL, globalThis.location.origin)));
      if (!res.ok) throw new Error(String(res.status));
      await importProject(new File([await res.blob()], "demo.json", { type: "application/json" }));
    } catch {
      setMessage("Impossible de charger la démo.");
    }
  }

  async function create() {
    const { data, error } = await api.POST("/api/projects", { body: emptyProject("Nouveau projet") });
    if (error || !data?.id) return setMessage(`Création impossible : ${errorMessage(error)}`);
    onOpen(data.id);
  }

  async function remove(p: ProjectSummary) {
    if (!window.confirm(`Supprimer le projet « ${p.name} » ?`)) return;
    const { error } = await api.DELETE("/api/projects/{project_id}", {
      params: { path: { project_id: p.id } },
    });
    setMessage(error ? `Suppression impossible : ${errorMessage(error)}` : `Projet « ${p.name} » supprimé.`);
    await refresh();
  }

  return (
    <div className="home">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <Logo />
            <div>
              <h1>InfraScope</h1>
              <span className="brand-sub">Cartographie et analyse de sécurité réseau</span>
            </div>
          </div>
          <span className={`health health-${health.state}`} role="status">
            <span className="health-dot" aria-hidden="true" />
            {health.state === "loading" && "Connexion au serveur…"}
            {health.state === "ok" && `Serveur connecté (v${health.version})`}
            {health.state === "down" && "Serveur injoignable"}
          </span>
        </div>
      </header>

      <main className="home-main">
        <section className="hero" aria-labelledby="hero-title">
          <div className="hero-text">
            <h2 id="hero-title">Cartographier, analyser, simuler.</h2>
            <p>
              InfraScope travaille sur un modèle de votre réseau : aucun scan, aucun paquet envoyé,
              rien ne quitte cette machine. Chaque constat cite sa source et son niveau de confiance.
            </p>
          </div>
          <TopologyArt />
        </section>

        <section className="start" aria-label="Commencer">
          <button type="button" className="start-card start-primary" aria-describedby="start-new" onClick={() => void create()}>
            <StartIcon kind="new" />
            <span className="start-title">Nouveau projet</span>
            <span className="start-desc" id="start-new">Dessiner une infrastructure dans l'éditeur.</span>
          </button>
          {onImportPkt && (
            <button type="button" className="start-card" aria-describedby="start-pkt" onClick={onImportPkt}>
              <StartIcon kind="pkt" />
              <span className="start-title">Importer depuis Packet Tracer</span>
              <span className="start-desc" id="start-pkt">Fichier .pkt, lu sans modification.</span>
            </button>
          )}
          <button type="button" className="start-card" aria-describedby="start-json" onClick={() => fileInput.current?.click()}>
            <StartIcon kind="json" />
            <span className="start-title">Importer un projet JSON</span>
            <span className="start-desc" id="start-json">Projet exporté depuis InfraScope.</span>
          </button>
          <input
            ref={fileInput}
            type="file"
            accept=".json,application/json"
            hidden
            data-testid="import-input"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void importProject(f);
              e.target.value = "";
            }}
          />
        </section>

        <section className="projects" aria-labelledby="projects-title">
          <div className="projects-head">
            <h2 id="projects-title">
              Projets{projects && projects.length > 0 && <span className="count">{projects.length}</span>}
            </h2>
            {projects && projects.length > 3 && (
              <input type="search" className="search" placeholder="Rechercher…" aria-label="Rechercher un projet"
                     value={query} onChange={(e) => setQuery(e.target.value)} />
            )}
          </div>

          <p aria-live="polite" className="message">{message}</p>

          {projects === null ? (
            <p className="muted">Chargement…</p>
          ) : projects.length === 0 ? (
            <div className="empty">
              <p className="empty-title">Aucun projet pour l'instant.</p>
              <p className="muted">
                Pour découvrir l'outil, chargez la démo : une PME fictive avec accès Internet, firewall,
                DMZ et base de données.
              </p>
              <button type="button" onClick={() => void loadDemo()}>Charger la démo</button>
            </div>
          ) : shown.length === 0 ? (
            <p className="muted">Aucun projet ne correspond à « {query} ».</p>
          ) : (
            <ul className="project-grid">
              {shown.map((p) => (
                <li key={p.id} className="project-card">
                  <a className="project-name" id={`name-${p.id}`} href={`#/projets/${encodeURIComponent(p.id)}`}>{p.name}</a>
                  <p className="project-meta">
                    {plural(p.node_count, "équipement", "équipements")} · {plural(p.edge_count, "lien", "liens")}
                  </p>
                  <p className="project-date" title={new Date(p.updated_at).toLocaleString("fr-FR")}>
                    Modifié {relativeDate(p.updated_at)}
                  </p>
                  <div className="project-actions">
                    <a href={`/api/projects/${encodeURIComponent(p.id)}/export`}>Exporter</a>
                    <button type="button" className="link-danger" aria-describedby={`name-${p.id}`}
                            onClick={() => void remove(p)}>Supprimer</button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </main>

      <footer className="home-footer">
        <ul>
          <li>Aucun scan réseau</li>
          <li>Imports en lecture seule</li>
          <li>Secrets masqués</li>
          <li>Données locales</li>
        </ul>
      </footer>
    </div>
  );
}
