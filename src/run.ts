// run.ts
import { analyzeCsp } from "./analyzers/cspAnalyze"

const header =
  "default-src 'self'; object-src 'none'; frame-ancestors 'none'; report-to x";

console.log(JSON.stringify(analyzeCsp(header), null, 2));