/**
 * Captures d'écran et vidéo de démonstration, pilotées sur le projet de démo fictif.
 *
 * Prérequis : une interface InfraScope VIDE (base jetable) qui tourne, par exemple :
 *   INFRASCOPE_DB=/tmp/demo.db ../backend/.venv/bin/uvicorn --factory infrascope.main:create_app --port 8013
 *   npx vite build && INFRASCOPE_API=http://127.0.0.1:8013 npx vite preview --port 5183
 * Puis :
 *   node scripts/demo-media.mjs http://127.0.0.1:5183 <dossier de sortie>
 * Produit : home.png, analysis.png, attack-paths.png, report.png et demo.webm (1920×1080).
 * Navigateur : CHROMIUM_PATH, sinon celui de Playwright.
 */
import { chromium } from "@playwright/test";
import { mkdirSync, readdirSync, renameSync } from "node:fs";
import { join } from "node:path";

const BASE = process.argv[2] ?? "http://127.0.0.1:5183";
const OUT = process.argv[3] ?? "demo-media";
mkdirSync(OUT, { recursive: true });
const launch = process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {};
const browser = await chromium.launch(launch);

/** Curseur visible et sous-titres (absents d'un enregistrement sans écran). */
function overlay() {
  const install = () => {
    if (document.getElementById("demo-cursor")) return;
    const c = document.createElement("div");
    c.id = "demo-cursor";
    Object.assign(c.style, { position: "fixed", left: "0", top: "0", width: "18px", height: "18px", borderRadius: "50%",
      background: "rgba(255,255,255,0.9)", border: "2px solid #3a6ee8", boxShadow: "0 0 0 4px rgba(58,110,232,0.25)",
      transform: "translate(-50%,-50%)", pointerEvents: "none", zIndex: "99999", transition: "width .12s, height .12s" });
    document.body.appendChild(c);
    document.addEventListener("mousemove", (e) => { c.style.left = e.clientX + "px"; c.style.top = e.clientY + "px"; }, true);
    document.addEventListener("mousedown", () => { c.style.width = "12px"; c.style.height = "12px"; }, true);
    document.addEventListener("mouseup", () => { c.style.width = "18px"; c.style.height = "18px"; }, true);
    const cap = document.createElement("div");
    cap.id = "demo-caption";
    Object.assign(cap.style, { position: "fixed", left: "50%", bottom: "48px", transform: "translateX(-50%)",
      maxWidth: "70%", padding: "14px 26px", borderRadius: "10px", background: "rgba(10,14,20,0.92)",
      border: "1px solid #364252", color: "#e2e7ee", font: "600 26px system-ui, sans-serif", textAlign: "center",
      zIndex: "99998", pointerEvents: "none", opacity: "0", transition: "opacity .3s" });
    document.body.appendChild(cap);
  };
  if (document.body) install(); else document.addEventListener("DOMContentLoaded", install);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function caption(page, text) {
  await page.evaluate((t) => {
    const cap = document.getElementById("demo-caption");
    if (!cap) return;
    cap.textContent = t;
    cap.style.opacity = t ? "1" : "0";
  }, text);
}

async function moveTo(page, locator) {
  await locator.scrollIntoViewIfNeeded();
  const box = await locator.boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 28 });
  await sleep(250);
}

async function click(page, locator) {
  await moveTo(page, locator);
  await locator.click();
  await sleep(400);
}

async function selectByText(page, label, text) {
  const select = page.getByLabel(label, { exact: true });
  await moveTo(page, select);
  const value = await select.evaluate((el, t) => [...el.options].find((o) => o.textContent.includes(t))?.value, text);
  await select.selectOption(value);
  await sleep(500);
}

async function loadDemo(page) {
  await page.goto(BASE);
  await page.getByText("Aucun projet pour l'instant.").waitFor();
}

// ---- Captures d'écran (1600×1000) ----
{
  const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1, bypassCSP: true });
  const page = await ctx.newPage();
  await loadDemo(page);
  await page.getByRole("button", { name: "Charger la démo" }).click();
  await page.getByText("importé").waitFor();
  await page.evaluate(() => { document.querySelector(".message").textContent = ""; });
  await page.screenshot({ path: join(OUT, "home.png") });

  await page.getByRole("link", { name: "Démo : PME fictive" }).click();
  await page.locator(".react-flow__node").first().waitFor();
  await page.getByRole("tab", { name: "Analyse" }).click();
  await page.getByRole("button", { name: "Lancer l'analyse" }).click();
  await page.locator(".finding").first().waitFor();
  await page.locator(".finding summary").first().click();
  await page.getByRole("button", { name: /Montrer sur le schéma/ }).first().click();
  await sleep(900);
  await page.screenshot({ path: join(OUT, "analysis.png") });

  await page.getByRole("tab", { name: "Simulation" }).click();
  await page.getByLabel("Chemins d'attaque").check();
  await page.getByRole("button", { name: "Explorer" }).click();
  const paths = page.getByRole("region", { name: "Chemins d'attaque hypothétiques" });
  await paths.locator("summary").nth(1).click();
  await paths.getByRole("button", { name: "Montrer sur le schéma" }).first().click();
  await sleep(900);
  await page.screenshot({ path: join(OUT, "attack-paths.png") });

  const id = decodeURIComponent(page.url().split("/projets/")[1]);
  await page.goto(`${BASE}/api/projects/${encodeURIComponent(id)}/report`);
  await page.screenshot({ path: join(OUT, "report.png") });
  await ctx.close();
}

// ---- Vidéo (1920×1080) ----
{
  // L'application repart d'une liste vide : on supprime le projet créé par les captures.
  const api = await browser.newContext();
  const list = await (await api.request.get(`${BASE}/api/projects`)).json();
  for (const p of list) await api.request.delete(`${BASE}/api/projects/${encodeURIComponent(p.id)}`);
  await api.close();

  const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 }, bypassCSP: true,
    recordVideo: { dir: OUT, size: { width: 1920, height: 1080 } } });
  await ctx.addInitScript(overlay);
  const page = await ctx.newPage();
  await page.mouse.move(960, 540);
  await loadDemo(page);
  await page.mouse.move(900, 500, { steps: 5 });
  await caption(page, "InfraScope : cartographier, analyser et simuler un réseau, sans jamais le scanner");
  await sleep(3500);

  await caption(page, "Une démo fictive : une PME avec accès Internet, firewall, DMZ et base de données");
  await click(page, page.getByRole("button", { name: "Charger la démo" }));
  await page.getByText("importé").waitFor();
  await sleep(1500);
  await click(page, page.getByRole("link", { name: "Démo : PME fictive" }));
  await page.locator(".react-flow__node").first().waitFor();
  await caption(page, "Le schéma est un modèle : chaque élément garde sa source et son niveau de confiance");
  await sleep(1200);
  await click(page, page.locator(".react-flow__node", { hasText: "RTR-CORE" }));
  await sleep(2200);

  await caption(page, "Analyse de sécurité déterministe : chaque constat cite sa preuve");
  await click(page, page.getByRole("tab", { name: "Analyse" }));
  await click(page, page.getByRole("button", { name: "Lancer l'analyse" }));
  await page.locator(".finding").first().waitFor();
  await sleep(1200);
  await click(page, page.locator(".finding summary").first());
  await sleep(2500);
  await click(page, page.getByRole("button", { name: /Montrer sur le schéma/ }).first());
  await sleep(2200);

  await caption(page, "Simulation de flux : quelle règle autorise ou bloque, et pourquoi");
  await click(page, page.getByRole("tab", { name: "Simulation" }));
  await selectByText(page, "Source", "Internet");
  await selectByText(page, "Cible", "SRV-WEB");
  const port = page.getByLabel("Port", { exact: true });
  await moveTo(page, port);
  await port.fill("443");
  await sleep(400);
  await click(page, page.getByRole("button", { name: "Simuler le flux" }));
  await sleep(3500);

  await caption(page, "Chemins d'attaque hypothétiques, avec la mesure qui coupe chaque étape");
  await click(page, page.getByLabel("Chemins d'attaque"));
  await click(page, page.getByRole("button", { name: "Explorer" }));
  const paths = page.getByRole("region", { name: "Chemins d'attaque hypothétiques" });
  await paths.locator("summary").first().waitFor();
  await sleep(1000);
  await click(page, paths.locator("summary").nth(1));
  await sleep(1800);
  await click(page, paths.getByRole("button", { name: "Montrer sur le schéma" }).first());
  await sleep(3000);

  await caption(page, "Un rapport HTML ou Markdown, prêt à partager");
  const id = decodeURIComponent(page.url().split("/projets/")[1]);
  await sleep(1200);
  await page.goto(`${BASE}/api/projects/${encodeURIComponent(id)}/report`);
  await caption(page, "Un rapport HTML ou Markdown, prêt à partager");
  await sleep(1500);
  for (let i = 0; i < 6; i++) { await page.mouse.wheel(0, 260); await sleep(350); }
  await sleep(800);
  await caption(page, "Open source (AGPL-3.0) · github.com/alexbzz/InfraScope");
  await sleep(3500);
  await ctx.close();
  const webm = readdirSync(OUT).find((f) => f.endsWith(".webm") && f !== "demo.webm");
  if (webm) renameSync(join(OUT, webm), join(OUT, "demo.webm"));
}

await browser.close();
console.log(`Fichiers écrits dans ${OUT}`);
