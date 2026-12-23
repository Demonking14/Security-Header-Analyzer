import { Finding } from "../types";

const finding = (
    id: string,
    status: Finding["status"],
    points: number,
    reason: string,
): Finding => ({ id, category: "header", kind: "grade", status, points, reason });

type DirectiveMap = Map<string, string[]>;

function parsePolicy(policy: string): DirectiveMap {
    const d: DirectiveMap = new Map();
    for (const raw of policy.split(";")) {
        const trimmed = raw.trim();
        if (trimmed === "") continue;
        const parts = trimmed.split(/\s+/);
        const name = parts[0].toLowerCase();
        const values = parts.slice(1).map((v) => v.toLowerCase());
        if (!d.has(name)) d.set(name, values); // first wins per spec; Map avoids prototype chain
    }
    return d;
}

export function analyzeCsp(rawHeader: string | string[] | undefined): Finding[] {
    const policies = (Array.isArray(rawHeader) ? rawHeader : rawHeader ? [rawHeader] : [])
        .map((p) => p.trim())
        .filter((p) => p.length > 0);

    if (policies.length === 0) {
        return [finding("csp-missing", "missing", 0, "Content-Security-Policy header missing")];
    }

    const findings: Finding[] = [];
    const multi = policies.length > 1;
    let anyPenalty = false;

    policies.forEach((policy, idx) => {
        const prefix = multi ? `csp-${idx}-` : "csp-";
        const d = parsePolicy(policy);
        const policyFindings: Finding[] = [];

        if (!d.has("default-src")) {
            policyFindings.push(finding(`${prefix}no-default-src`, "weak", 2, "default-src directive missing"));
        }

        const hasScriptSrc = d.has("script-src");
        const scriptValues = hasScriptSrc ? d.get("script-src")! : d.get("default-src") ?? [];
        const scriptLabel = hasScriptSrc ? "script-src" : "default-src (script fallback)";

        if (scriptValues.includes("'unsafe-inline'")) {
            policyFindings.push(finding(`${prefix}unsafe-inline`, "dangerous", 0, `${scriptLabel} allows 'unsafe-inline'`));
        }
        if (scriptValues.includes("'unsafe-eval'")) {
            policyFindings.push(finding(`${prefix}unsafe-eval`, "dangerous", 0, `${scriptLabel} allows 'unsafe-eval'`));
        }
        if (scriptValues.includes("*")) {
            policyFindings.push(finding(`${prefix}wildcard-script`, "dangerous", 0, `${scriptLabel} contains wildcard '*'`));
        }

        if (d.has("object-src")) {
            const v = d.get("object-src")!;
            if (!(v.length === 1 && v[0] === "'none'")) {
                policyFindings.push(finding(`${prefix}object-src`, "weak", 2, `object-src not 'none': ${v.join(" ") || "(empty)"}`));
            }
        } else {
            policyFindings.push(finding(`${prefix}object-src`, "weak", 2, "object-src directive missing"));
        }

        if (!d.has("frame-ancestors")) {
            policyFindings.push(finding(`${prefix}frame-ancestors`, "weak", 2, "frame-ancestors not set"));
        }

        if (!d.has("report-uri") && !d.has("report-to")) {
            policyFindings.push(finding(`${prefix}reporting`, "weak", 1, "No report-uri or report-to directive"));
        }

        if (policyFindings.length > 0) {
            anyPenalty = true;
            findings.push(...policyFindings);
        }
    });

    if (!anyPenalty) {
        findings.push(finding("csp-strong", "strong", 10, "CSP configuration looks strong"));
    }

    if (multi) {
        findings.push(
            finding(
                "csp-multiple-policies",
                "informational",
                0,
                `${policies.length} CSP headers present; browsers enforce their intersection`,
            ),
        );
    }

    return findings;
}