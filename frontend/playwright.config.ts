import { defineConfig } from "@playwright/test";

/**
 * Tests de bout en bout : backend (base SQLite jetable) + build servi par vite preview, sur des ports dédiés
 * pour ne pas toucher aux serveurs de développement. Navigateur : Chromium du système
 * (CHROMIUM_PATH), ou celui installé par « npx playwright install chromium ».
 */
const API = 8011;
const WEB = 5181;
const DB = `/tmp/infrascope-e2e-${process.pid}.db`;

export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/global-setup.ts",
  timeout: 30_000,
  workers: 1,
  use: {
    baseURL: `http://127.0.0.1:${WEB}`,
    launchOptions: process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {},
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: `INFRASCOPE_DB=${DB} ../backend/.venv/bin/uvicorn --factory infrascope.main:create_app --port ${API}`,
      url: `http://127.0.0.1:${API}/api/health`,
      reuseExistingServer: false,
    },
    {
      // Build + preview (proche de la prod ; n'entre pas en conflit avec « npm run dev »).
      command: `npx vite build && INFRASCOPE_API=http://127.0.0.1:${API} npx vite preview --port ${WEB} --strictPort`,
      url: `http://127.0.0.1:${WEB}`,
      reuseExistingServer: false,
    },
  ],
});
