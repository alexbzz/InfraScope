import { expect, test } from "@playwright/test";

const P = { origin: "manual" };
const itf = (n: string, name: string, ip: string) => ({ id: `${n}:${name}`, name, ip_addresses: [ip], confidence: "declared" });
const node = (id: string, device_type: string, x: number, extra: object = {}) => ({
  id, name: id.toUpperCase(), device_type, source: P, confidence: "declared",
  position: { x, y: 0 }, interfaces: [], properties: {}, ...extra,
});
const edge = (id: string, a: string, b: string, ai?: string, bi?: string) => ({
  id, source_node_id: a, target_node_id: b, source_interface_id: ai ?? null, target_interface_id: bi ?? null,
  source: P, confidence: "declared",
});

const R1 = `interface Gi0/0
 ip access-group 110 in
access-list 110 permit tcp any host 10.0.0.5 eq 80
`;

test("simulation de flux, comparaison avant/après et chemins d'attaque", async ({ page, request }) => {
  const project = {
    name: "lab simulation",
    nodes: [
      node("net", "internet", 0),
      node("r1", "router", 300, { interfaces: [itf("r1", "Gi0/0", "203.0.113.1/24"), itf("r1", "Gi0/1", "10.0.0.1/24")],
                                  properties: { running_config: R1 } }),
      node("srv", "server", 600, { interfaces: [itf("srv", "e0", "10.0.0.5/24")], criticality: "high",
                                   properties: { services: [{ port: 80, protocol: "tcp", name: "web" }] } }),
    ],
    edges: [edge("e1", "net", "r1", undefined, "r1:Gi0/0"), edge("e2", "r1", "srv", "r1:Gi0/1", "srv:e0")],
  };
  const created = await (await request.post("/api/projects", { data: project })).json();
  await page.goto(`/#/projets/${created.id}`);
  await expect(page.locator(".react-flow__node")).toHaveCount(3);

  await page.getByRole("tab", { name: "Simulation" }).click();
  await expect(page.getByRole("note")).toContainText("aucun paquet n'est envoyé");
  await page.getByLabel("Source", { exact: true }).selectOption({ label: "NET (Internet)" });
  await page.getByLabel("Cible").selectOption({ label: "SRV (Serveur)" });
  await page.getByLabel("Port").fill("80");
  await page.getByRole("button", { name: "Simuler le flux" }).click();
  await expect(page.locator(".verdict")).toHaveText("Autorisé");
  await expect(page.locator(".decisions")).toContainText("ACL 110 (in) sur Gi0/0 : access-list 110 permit tcp any host 10.0.0.5 eq 80");
  await expect(page.locator(".react-flow__node.selected")).toHaveCount(3);
  await expect(page.locator(".react-flow__edge.selected")).toHaveCount(2);

  await page.getByLabel("Port").fill("22");
  await page.getByRole("button", { name: "Simuler le flux" }).click();
  await expect(page.locator(".verdict")).toHaveText("Bloqué");
  await expect(page.locator(".decisions")).toContainText("refus implicite");

  // Chemins d'attaque hypothétiques : Internet -> serveur sensible via le service web.
  await page.getByLabel("Chemins d'attaque").check();
  await page.getByRole("button", { name: "Explorer" }).click();
  await expect(page.locator(".sim-result")).toContainText("HYPOTHÉTIQUES");
  const ap = page.locator(".attack-paths .finding").first();
  await expect(ap).toContainText("NET → SRV");
  await ap.locator("summary").click();
  await expect(ap).toContainText("Hypothèse : si NET était contrôlé");
  await expect(ap).toContainText("Pour couper cette étape");

  // Avant/après : on retire la règle qui autorise le web, puis on compare.
  await page.getByRole("tab", { name: "Propriétés" }).click();
  await page.locator(".react-flow__node", { hasText: "R1" }).click();
  const cfg = page.getByLabel("Configuration (texte)");
  await cfg.fill(R1.replace("permit tcp any host 10.0.0.5 eq 80", "deny ip any any"));
  await cfg.blur();
  await page.getByRole("tab", { name: "Simulation" }).click();
  await page.getByLabel("Flux", { exact: true }).check();
  await page.getByLabel("Source", { exact: true }).selectOption({ label: "NET (Internet)" });
  await page.getByLabel("Cible").selectOption({ label: "SRV (Serveur)" });
  await page.getByLabel("Port").fill("80");
  await page.getByLabel("Comparer avec la version enregistrée").check();
  await page.getByRole("button", { name: "Simuler le flux" }).click();
  await expect(page.locator(".verdict")).toHaveText("Bloqué");
  await expect(page.locator(".compare")).toContainText("Avant : Autorisé → maintenant : Bloqué");

  // Le même avant/après côté analyse.
  await page.getByRole("tab", { name: /Analyse/ }).click();
  await page.getByRole("button", { name: "Lancer l'analyse" }).click();
  await page.getByRole("button", { name: "Comparer avec la version enregistrée" }).click();
  await expect(page.locator(".compare")).toContainText("par rapport", { ignoreCase: true });
});
