import { defineConfig } from "vite";

const outDir = "../assets/sandbox";

// Two builds share one output directory. The launcher is a classic script
// (docmd loads `customJs` with a plain <script src>), so it is an IIFE with
// no imports; it loads the app with import() relative to its own URL.
export default defineConfig(({ mode }) =>
  mode === "launcher"
    ? {
        build: {
          // The launcher builds first, so it starts from an empty directory.
          outDir,
          emptyOutDir: true,
          target: "es2022",
          lib: {
            entry: "src/launcher.ts",
            formats: ["iife"],
            name: "rsigmaSandbox",
            fileName: () => "launcher.js",
            cssFileName: "sandbox",
          },
        },
      }
    : {
        // Assets resolve against the module's own URL, so the bundle works
        // under any site base path.
        base: "./",
        // unkernel locates its wasm files with `new URL(..., import.meta.url)`,
        // which pre-bundling rewrites into paths that do not exist.
        optimizeDeps: { exclude: ["unkernel"] },
        worker: {
          format: "es",
          rollupOptions: {
            output: {
              entryFileNames: "chunks/[name]-[hash].js",
              chunkFileNames: "chunks/[name]-[hash].js",
              assetFileNames: "chunks/[name]-[hash][extname]",
            },
          },
        },
        build: {
          outDir,
          emptyOutDir: false,
          target: "esnext",
          rollupOptions: {
            input: { app: "src/app.ts" },
            preserveEntrySignatures: "exports-only",
            output: {
              entryFileNames: "[name].js",
              chunkFileNames: "chunks/[name]-[hash].js",
              assetFileNames: "chunks/[name]-[hash][extname]",
            },
          },
        },
      },
);
