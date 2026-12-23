// run.ts
import { parseDirective } from "./analyzers/parseDirectives";
import { analyzeCsp } from "./analyzers/cspAnalyze";
import { analyzeReferrerPolicy } from "./analyzers/referrerPolicy";
import {
    analyzeStrictTransportSecurity,
    analyzeStrictTransportAnomaly,
} from "./analyzers/strictTransportSecurity";
import { analyzeXFrameOptions } from "./analyzers/frameOptions";
import { analyzeContentTypeOptions } from "./analyzers/contentTypeOptions";
import {
    analyzeClickjackingProtection,
    analyzeClickjackingAnomaly,
} from "./analyzers/clickjacking";
import { scoreFindings, HeaderScore } from "./scoring/score";
import { Finding } from "./types";

interface HeaderAnalysis {
    header: string;
    grade: HeaderScore;
    anomaly: HeaderScore;
}

function analyzeHeaders(headers: Record<string, string>): HeaderAnalysis[] {
    const out: HeaderAnalysis[] = [];
    const get = (k: string) => headers[k] ?? "";

    // HSTS — two analyzers
    {
        const raw = get("strict-transport-security");
        const parsed = parseDirective(raw);
        out.push({
            header: "strict-transport-security",
            grade: scoreFindings([analyzeStrictTransportSecurity(raw, parsed)]),
            anomaly: scoreFindings([analyzeStrictTransportAnomaly(raw, parsed)]),
        });
    }

    // Referrer-Policy — one grader
    out.push({
        header: "referrer-policy",
        grade: scoreFindings([analyzeReferrerPolicy(get("referrer-policy"))]),
        anomaly: scoreFindings([]),
    });

    // CSP — multi-finding grader
    out.push({
        header: "content-security-policy",
        grade: scoreFindings(analyzeCsp(get("content-security-policy"))),
        anomaly: scoreFindings([]),
    });

    // X-Frame-Options — one grader
    out.push({
        header: "x-frame-options",
        grade: scoreFindings([analyzeXFrameOptions(get("x-frame-options"))]),
        anomaly: scoreFindings([]),
    });

    // X-Content-Type-Options — one grader
    out.push({
        header: "x-content-type-options",
        grade: scoreFindings([analyzeContentTypeOptions(get("x-content-type-options"))]),
        anomaly: scoreFindings([]),
    });

    // Clickjacking — joint analyzer over XFO + CSP frame-ancestors
    {
        const xfo = get("x-frame-options");
        const csp = get("content-security-policy");
        out.push({
            header: "clickjacking",
            grade: scoreFindings([analyzeClickjackingProtection(xfo, csp)]),
            anomaly: scoreFindings([analyzeClickjackingAnomaly(xfo, csp)]),
        });
    }

    return out;
}

const sample = {
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "referrer-policy": "no-referrer",
    "content-security-policy":
        "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
};

console.log(JSON.stringify(analyzeHeaders(sample), null, 2));