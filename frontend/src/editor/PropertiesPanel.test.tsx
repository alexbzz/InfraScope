import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { expect, test } from "vitest";
import { PropertiesPanel } from "./PropertiesPanel";
import { addNode, connect, createNode, emptyProject } from "./model";
import type { Project } from "./types";
import { validateProject } from "./validateProject";

function Harness({ initial, select }: { initial: Project; select: { nodeId?: string; edgeId?: string } }) {
  const [project, setProject] = useState(initial);
  (globalThis as { __project?: Project }).__project = project;
  return <PropertiesPanel project={project} selection={select} problems={validateProject(project)}
                          onChange={setProject} onDelete={() => {}} />;
}
const current = () => (globalThis as { __project?: Project }).__project!;

function setup(type: "router" | "server" = "router") {
  const p0 = emptyProject("t");
  const node = createNode(p0, type, { x: 0, y: 0 });
  const p = addNode(p0, node);
  render(<Harness initial={p} select={{ nodeId: node.id }} />);
  return node;
}

test("modifier le nom met à jour le projet", () => {
  setup();
  fireEvent.change(screen.getByLabelText("Nom"), { target: { value: "R-Coeur" } });
  expect(current().nodes[0].name).toBe("R-Coeur");
});

test("champs propres au type : un serveur a des services, pas de routes", () => {
  setup("server");
  expect(screen.getByText("Services exposés")).toBeInTheDocument();
  expect(screen.queryByText("Routes statiques")).not.toBeInTheDocument();
});

test("interface : la saisie d'IP n'est pas réécrite pendant la frappe et une IP invalide est signalée", () => {
  setup();
  fireEvent.click(screen.getByRole("button", { name: "Ajouter une interface" }));
  const input = screen.getByLabelText("Adresses IP (CIDR, séparées par des virgules)") as HTMLInputElement;
  fireEvent.change(input, { target: { value: "10.0.0.1/24, " } });
  expect(input.value).toBe("10.0.0.1/24, ");
  expect(current().nodes[0].interfaces[0].ip_addresses).toEqual(["10.0.0.1/24"]);
  fireEvent.change(input, { target: { value: "10.0.0.1/24, 10.0.0.999/24" } });
  expect(screen.getByRole("alert")).toHaveTextContent("Adresse invalide : 10.0.0.999/24");
});

test("routes statiques : ajout d'une ligne et erreur de CIDR", () => {
  setup();
  fireEvent.click(screen.getByRole("button", { name: "Ajouter une route" }));
  const cell = screen.getByLabelText("Réseau (CIDR) (ligne 1)");
  fireEvent.change(cell, { target: { value: "10.0.0.0" } });
  expect(cell).toHaveAttribute("aria-invalid", "true");
  fireEvent.change(cell, { target: { value: "10.0.0.0/8" } });
  expect(cell).not.toHaveAttribute("aria-invalid");
  expect(current().nodes[0].properties.static_routes).toEqual([{ network: "10.0.0.0/8", next_hop: null }]);
});

test("lien : choix du type et des interfaces", () => {
  let p = emptyProject("t");
  const a = createNode(p, "router", { x: 0, y: 0 }); p = addNode(p, a);
  const b = createNode(p, "switch", { x: 0, y: 0 }); p = addNode(p, b);
  p = connect(p, a.id, b.id);
  render(<Harness initial={p} select={{ edgeId: p.edges[0].id }} />);
  fireEvent.change(screen.getByLabelText("Type de connexion"), { target: { value: "fiber" } });
  expect(current().edges[0].connection_type).toBe("fiber");
  expect(screen.getByText(/Ajoutez des interfaces/)).toBeInTheDocument();
});
