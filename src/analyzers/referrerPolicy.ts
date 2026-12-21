import { Finding } from "../types";

const STRONG_TOKENS = new Set(["no-referrer"]);
const GOOD_TOKENS = new Set([
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
]);
const WEAK_TOKENS = new Map<string, number>([
    ["origin", 5],
    ["unsafe-url", 0],
    ["no-referrer-when-downgrade", 2],
]);

const isKnown = (t: string) =>
    STRONG_TOKENS.has(t) || GOOD_TOKENS.has(t) || WEAK_TOKENS.has(t);

function finding(
    id: string,
    status: Finding["status"],
    points: number,
    reason: string,
): Finding {
    return { id, category: "header", kind: "grade", status, points, reason };
}

export function analyzeReferrerPolicy(rawHeader: string | string[]): Finding {
    const header = Array.isArray(rawHeader) ? rawHeader.join(", ") : rawHeader;

    if (!header?.trim()) {
        return finding("referrer-missing", "missing", 0, "Referrer-Policy header missing");
    }

    const tokens = header
        .split(",")
        .map((t) => t.trim().toLowerCase())
        .filter((t) => t.length > 0);

    const valid = tokens.filter(isKnown);
    const invalid = tokens.filter((t) => !isKnown(t));

    if (valid.length === 0) {
        return finding(
            "referrer-malformed",
            "malformed",
            0,
            `Unrecognized Referrer-Policy value: "${tokens.join(", ")}"`,
        );
    }

    const value = valid[valid.length - 1];
    const ignoredNote =
        invalid.length > 0
            ? ` (ignored invalid token${invalid.length > 1 ? "s" : ""}: ${invalid.join(", ")})`
            : "";

    if (STRONG_TOKENS.has(value)) {
        return finding("referrer-no-referrer", "strong", 10, `Referrer-Policy: no-referrer${ignoredNote}`);
    }

    if (GOOD_TOKENS.has(value)) {
        return finding("referrer-good", "strong", 8, `Referrer-Policy: ${value}${ignoredNote}`);
    }

    return finding("referrer-weak", "weak", WEAK_TOKENS.get(value) ?? 0, `Referrer-Policy: ${value}${ignoredNote}`);
}