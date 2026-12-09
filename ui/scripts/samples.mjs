// Writes public/sample-scan.json and public/sample-endpoints.json for `npm run dev`, using a local qunoq build.
import { execFileSync } from "node:child_process"
import { writeFileSync } from "node:fs"

const bin = process.env.QUNOQ_BIN ?? new URL("../../target/debug/qunoq", import.meta.url).pathname
const root = new URL("../../", import.meta.url).pathname
const run = (args) => {
  try {
    return execFileSync(bin, args, { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] })
  } catch (e) {
    if (e.stdout) return e.stdout // a failed policy still prints the report
    throw e
  }
}
writeFileSync(new URL("../public/sample-scan.json", import.meta.url), run(["scan", `${root}corpus`, "--format", "report-data", "--fail-on", "high", "--gate-all-paths"]))
writeFileSync(new URL("../public/sample-endpoints.json", import.meta.url), run(["tls", "example.com", "cloudflare.com", "--format", "report-data"]))
console.log("wrote public/sample-scan.json and public/sample-endpoints.json")
