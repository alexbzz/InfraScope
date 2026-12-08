import { expect, test, type Page } from "@playwright/test";

async function dragFromPalette(page: Page, label: string, x: number, y: number) {
  const canvas = page.locator(".canvas");
  const box = (await canvas.boundingBox())!;
  await page.getByRole("button", { name: label, exact: true }).dragTo(canvas, {
    targetPosition: { x, y },
  });
  return box;
}

test("créer une topologie, la relier, l'enregistrer et la recharger", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Nouveau projet" }).click();
  await expect(page.getByRole("button", { name: "Enregistré" })).toBeVisible();

  // Glisser-déposer deux équipements depuis la palette.
  await dragFromPalette(page, "Routeur", 200, 120);
  await dragFromPalette(page, "Poste de travail", 200, 320);
  const router = page.locator(".react-flow__node", { hasText: "Routeur 1" });
  const pc = page.locator(".react-flow__node", { hasText: "Poste de travail 1" });
  await expect(router).toBeVisible();
  await expect(pc).toBeVisible();

  // Le dernier ajouté est sélectionné : on le renomme dans le panneau.
  await page.getByLabel("Nom", { exact: true }).fill("PC-Compta");
  await expect(page.locator(".react-flow__node", { hasText: "PC-Compta" })).toBeVisible();

  // Relier : poignée basse du routeur vers le PC.
  const handle = (await router.locator(".react-flow__handle-bottom").boundingBox())!;
  const target = (await page.locator(".react-flow__node", { hasText: "PC-Compta" })
    .locator(".react-flow__handle-top").boundingBox())!;
  await page.mouse.move(handle.x + handle.width / 2, handle.y + handle.height / 2);
  await page.mouse.down();
  await page.mouse.move(target.x + target.width / 2, target.y + target.height / 2, { steps: 10 });
  await page.mouse.up();
  await expect(page.locator(".react-flow__edge")).toHaveCount(1);

  // Position enregistrée du routeur avant déplacement (coordonnées du modèle).
  await page.keyboard.press("Control+s");
  await expect(page.getByRole("button", { name: "Enregistré" })).toBeVisible();
  const pid = decodeURIComponent(new URL(page.url()).hash.replace("#/projets/", ""));
  const firstX: number = (await (await page.request.get(`/api/projects/${pid}`)).json())
    .nodes.find((n: { name: string }) => n.name === "Routeur 1").position.x;

  // Déplacer le routeur.
  const before = await router.boundingBox();
  await router.hover();
  await page.mouse.down();
  await page.mouse.move(before!.x + 150, before!.y + 20, { steps: 8 });
  await page.mouse.up();

  // Enregistrer (Ctrl+S) puis recharger la page.
  await page.keyboard.press("Control+s");
  await expect(page.getByRole("button", { name: "Enregistré" })).toBeVisible();
  const moved = await router.boundingBox();
  await page.reload();

  await expect(page.locator(".react-flow__node")).toHaveCount(2);
  await expect(page.locator(".react-flow__node", { hasText: "PC-Compta" })).toBeVisible();
  await expect(page.locator(".react-flow__edge")).toHaveCount(1);
  expect(moved!.x).toBeGreaterThan(before!.x + 50);

  // Ce qui est réellement enregistré côté serveur.
  const id = decodeURIComponent(new URL(page.url()).hash.replace("#/projets/", ""));
  const saved = await (await page.request.get(`/api/projects/${id}`)).json();
  const r = saved.nodes.find((n: { name: string }) => n.name === "Routeur 1");
  expect(saved.nodes.map((n: { name: string }) => n.name).sort()).toEqual(["PC-Compta", "Routeur 1"]);
  expect(saved.edges).toHaveLength(1);
  expect(saved.edges[0].source_node_id).toBe(r.id);
  expect(r.position.x).toBeGreaterThan(firstX + 50);
  expect(r.source).toEqual({ origin: "manual", format_id: null, file_name: null, locator: null, importer_version: null });
});

test("une saisie invalide bloque l'enregistrement ; suppression au clavier", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Nouveau projet" }).click();
  await page.getByRole("button", { name: "Serveur", exact: true }).click();
  await page.getByRole("button", { name: "Ajouter une interface" }).click();
  await page.getByLabel("Adresses IP (CIDR, séparées par des virgules)").fill("10.0.0.300/24");
  await expect(page.getByRole("alert")).toContainText("Adresse invalide");
  await page.getByRole("button", { name: "Enregistrer" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Enregistrement impossible" })).toBeVisible();

  await page.getByLabel("Adresses IP (CIDR, séparées par des virgules)").fill("10.0.0.10/24");
  await page.getByRole("button", { name: "Enregistrer" }).click();
  await expect(page.getByRole("button", { name: "Enregistré" })).toBeVisible();

  // Suppression au clavier.
  await page.locator(".react-flow__node").first().click();
  await page.keyboard.press("Delete");
  await expect(page.locator(".react-flow__node")).toHaveCount(0);
});
