import path from "node:path"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"
import { viteSingleFile } from "vite-plugin-singlefile"

// Builds one self-contained report.html (all JS and CSS inline). The qunoq CLI embeds it and
// fills in the scan data, so reports open offline with no server and no network requests.
export default defineConfig({
  plugins: [react(), tailwindcss(), viteSingleFile()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "./src") } },
  build: { outDir: "dist", assetsInlineLimit: 100_000_000, cssCodeSplit: false, copyPublicDir: false },
})
