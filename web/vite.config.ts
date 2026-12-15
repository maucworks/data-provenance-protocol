/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import { sriPlugin } from "./plugins/sri.ts";

export default defineConfig({
  base: "./",
  plugins: [sriPlugin()],
  server: {
    fs: {
      allow: [".."],
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
    modulePreload: false,
    assetsInlineLimit: 0,
    rollupOptions: {
      input: {
        main: "index.html",
        explainer: "explainer.html",
      },
    },
  },
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
  },
});
