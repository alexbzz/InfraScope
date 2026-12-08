import { lazy, Suspense, useEffect, useState } from "react";

// Chargement différé : React Flow n'est chargé qu'à l'ouverture de l'éditeur ou de l'import.
const Editor = lazy(() => import("./editor/Editor").then((m) => ({ default: m.Editor })));
const ImportWizard = lazy(() => import("./import/ImportWizard").then((m) => ({ default: m.ImportWizard })));
import { ProjectList } from "./ProjectList";

type Route = { page: "list" } | { page: "editor"; projectId: string } | { page: "import" };

function currentRoute(): Route {
  const hash = window.location.hash;
  if (hash === "#/import") return { page: "import" };
  const m = hash.match(/^#\/projets\/([^/]+)$/);
  return m ? { page: "editor", projectId: decodeURIComponent(m[1]) } : { page: "list" };
}

/** Routage par l'adresse (#/projets/<id>, #/import) : survit au rechargement, sans dépendance. */
export function App() {
  const [route, setRoute] = useState(currentRoute);
  useEffect(() => {
    const onHash = () => setRoute(currentRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const open = (id: string) => { window.location.hash = `#/projets/${encodeURIComponent(id)}`; };
  const close = () => { window.location.hash = ""; };
  if (route.page === "editor" || route.page === "import") {
    return (
      <Suspense fallback={<p className="app">Chargement…</p>}>
        {route.page === "editor"
          ? <Editor key={route.projectId} projectId={route.projectId} onClose={close} />
          : <ImportWizard onDone={open} onCancel={close} />}
      </Suspense>
    );
  }
  return <ProjectList onOpen={open} onImportPkt={() => { window.location.hash = "#/import"; }} />;
}
