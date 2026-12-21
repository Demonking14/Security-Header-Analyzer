import { Finding } from "../types";

const STRONG_TOKENS=new Set(["no-referrer"]);
const GOOD_TOKENS=new Set(["same-origin" , "strict-origin" , "strict-origin-when-cross-origin"]);
const WEAK_TOKENS:Record<string,number>={
    origin:5,
    "unsafe-url":0,
}

function finding(
    id: string,
    status: Finding['status'],
    points: number,
    reason: string,
): Finding {
    return { id, category: 'header', kind: "grade", status, points, reason };
}

export function analyzeReferrerPolicy(rawHeader: string):Finding{
    if(!rawHeader || rawHeader.trim() === ""){
        return finding("referrer-missing" , "missing" , 0 , "Referrer-Policy header missing")
    }
    const tokens = rawHeader.split(",").map((t)=>t.trim().toLowerCase()).filter((t)=>t.length>0);

    const valid = tokens.filter((t)=>STRONG_TOKENS.has(t) || GOOD_TOKENS.has(t) || t in WEAK_TOKENS);
    
    if(valid.length === 0){
        return finding("referrer-malformed" , "malformed" , 0 , `Unrecognized Referrer-Policy value: "${tokens.join(", ")}"`)
    }
    const value = valid[valid.length -1];
    
    if(STRONG_TOKENS.has(value)){
        return finding("referrer-no-referrer" , "strong" , 10 , "Referrer-Policy: no-referrer")
    }

    if(GOOD_TOKENS.has(value)){
        return finding("referrer-good"  , "strong" , 8 , `Referrer-Policy: ${value}`);
    }

    return finding("referrer-weak" , "weak" , WEAK_TOKENS[value] , `Referrer-Policy: ${value}`);
}