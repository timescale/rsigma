import { defineConfig } from "vite";

const outDir = "../assets/home-diagram";

// Two builds share one output directory. The loader is a classic script
// (docmd loads `customJs` with a plain <script src>) that runs on every page,
// so it is a small IIFE; it imports the React app relative to its own URL
// only when the page has the diagram's mount point.
export default defineConfig(({ mode }) =>
  mode === "loader"
    ? {
        build: {
          // The loader builds first, so it starts from an empty directory.
          outDir,
          emptyOutDir: true,
          target: "es2022",
          lib: {
            entry: "src/loader.ts",
            formats: ["iife"],
            name: "rsigmaHomeDiagram",
            fileName: () => "loader.js",
            cssFileName: "home-diagram",
          },
        },
      }
    : {
        base: "./",
        oxc: { jsx: { runtime: "automatic" } },
        define: { "process.env.NODE_ENV": JSON.stringify("production") },
        build: {
          outDir,
          emptyOutDir: false,
          target: "es2022",
          // React, React DOM, and React Flow; only the home page loads it.
          chunkSizeWarningLimit: 600,
          rollupOptions: {
            input: { app: "src/app.tsx" },
            preserveEntrySignatures: "exports-only",
            // "use client" and "use no memo" mean nothing outside a React server build.
            onwarn(warning, warn) {
              if (warning.code !== "MODULE_LEVEL_DIRECTIVE") warn(warning);
            },
            output: {
              entryFileNames: "[name].js",
              chunkFileNames: "chunks/[name]-[hash].js",
              assetFileNames: "chunks/[name]-[hash][extname]",
            },
          },
        },
      },
);
