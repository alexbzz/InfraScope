import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "./App";

type Handler = (url: string, init: Request) => Response | Promise<Response>;

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

let projects: unknown[] = [];
let handler: Handler;

beforeEach(() => {
  projects = [];
  handler = (url) => {
    if (url.endsWith("/api/health")) return json({ status: "ok", version: "0.1.0" });
    if (url.endsWith("/api/projects")) return json(projects);
    return json({ detail: "non géré" }, 404);
  };
  vi.stubGlobal("fetch", vi.fn(async (input: Request) => handler(new URL(input.url).pathname + new URL(input.url).search, input)));
});

afterEach(() => vi.unstubAllGlobals());

test("affiche l'état du serveur et l'absence de projet", async () => {
  render(<App />);
  expect(await screen.findByText("Serveur connecté (v0.1.0)")).toBeInTheDocument();
  expect(await screen.findByText("Aucun projet pour l'instant.")).toBeInTheDocument();
});

test("liste les projets avec un lien d'export", async () => {
  projects = [{ id: "p1", name: "Lab VLAN", node_count: 4, edge_count: 3,
                created_at: "2026-12-07T10:00:00Z", updated_at: "2026-12-07T10:00:00Z" }];
  render(<App />);
  expect(await screen.findByText("Lab VLAN")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Exporter" })).toHaveAttribute("href", "/api/projects/p1/export");
});

test("signale un serveur injoignable", async () => {
  handler = () => { throw new TypeError("network"); };
  render(<App />);
  expect(await screen.findByText("Serveur injoignable")).toBeInTheDocument();
});

test("importe un projet JSON en multipart et affiche le refus du serveur", async () => {
  const calls: Request[] = [];
  const base = handler;
  handler = (url, req) => {
    if (url.startsWith("/api/projects/import")) {
      calls.push(req);
      return json({ detail: "fichier de projet InfraScope invalide" }, 422);
    }
    return base(url, req);
  };
  render(<App />);
  await screen.findByText("Aucun projet pour l'instant.");
  const file = new File(["{}"], "p.json", { type: "application/json" });
  await userEvent.upload(screen.getByTestId("import-input"), file);
  await waitFor(() => expect(screen.getByText(/Import refusé : fichier de projet InfraScope invalide/)).toBeInTheDocument());
  expect(new URL(calls[0].url).searchParams.get("as_copy")).toBe("true");
  expect(calls[0].headers.get("content-type")).toMatch(/^multipart\/form-data/);
});

test("charge la démo fournie et l'importe comme copie", async () => {
  const imported: Request[] = [];
  const base = handler;
  handler = (url, req) => {
    if (url === "/demo-pme.infrascope.json") return json({ format: "infrascope" });
    if (url.startsWith("/api/projects/import")) {
      imported.push(req);
      return json({ id: "d1", name: "Démo : PME fictive" });
    }
    return base(url, req);
  };
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Charger la démo" }));
  expect(await screen.findByText("Projet « Démo : PME fictive » importé.")).toBeInTheDocument();
  expect(new URL(imported[0].url).searchParams.get("as_copy")).toBe("true");
});

test("la démo publique est identique à l'exemple du dépôt", async () => {
  const { readFileSync } = await import("node:fs");
  const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");
  expect(read("../public/demo-pme.infrascope.json")).toBe(read("../../examples/demo-pme.infrascope.json"));
});

test("dates relatives en français", async () => {
  const { relativeDate } = await import("./ProjectList");
  const now = Date.parse("2026-12-08T12:00:00Z");
  expect(relativeDate("2026-12-08T11:59:40Z", now)).toBe("à l'instant");
  expect(relativeDate("2026-12-08T09:00:00Z", now)).toBe("il y a 3 heures");
  expect(relativeDate("2026-12-07T12:00:00Z", now)).toBe("hier");
});
