import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  server: {
    // Écoute en IPv4 : sinon "localhost" résout vers ::1 et 127.0.0.1 ne répond pas.
    host: "127.0.0.1",
    // En développement, l'API FastAPI tourne sur le port 8000 (modifiable pour les tests e2e).
    proxy: { "/api": process.env.INFRASCOPE_API ?? "http://127.0.0.1:8000" },
  },
  preview: {
    host: "127.0.0.1",
    proxy: { "/api": process.env.INFRASCOPE_API ?? "http://127.0.0.1:8000" },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test-setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
