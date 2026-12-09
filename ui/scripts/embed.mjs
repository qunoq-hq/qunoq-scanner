// Copies the built single-file report into the CLI crate, which embeds it with include_str!.
// With --check, fails instead if the committed copy is out of date (used in CI).
import { readFileSync, writeFileSync } from "node:fs"

const built = readFileSync(new URL("../dist/index.html", import.meta.url), "utf8")
const target = new URL("../../crates/qunoq-cli/assets/report.html", import.meta.url)

if (process.argv.includes("--check")) {
  let current = ""
  try {
    current = readFileSync(target, "utf8")
  } catch {}
  if (current !== built) {
    console.error("crates/qunoq-cli/assets/report.html is out of date. Run: npm --prefix ui run build")
    process.exit(1)
  }
  console.log("report.html is up to date")
} else {
  writeFileSync(target, built)
  console.log(`embedded report.html (${(built.length / 1024).toFixed(0)} KB)`)
}
