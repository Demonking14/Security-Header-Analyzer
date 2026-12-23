import { Finding , FindingStatus, STATUS_SEVERITY } from "../types";

export type HeaderScore = {
    score: number;
    worstStatus : FindingStatus | "none";
    problems : Finding[];
}

export function scoreFindings(findings: Finding[]):HeaderScore{
    if(findings.length === 0){
        return {score : 0 , worstStatus: "none" , problems : []}
    }
    const score = findings.reduce((sum , f)=>sum+f.points , 0);
    const worstStatus = findings.reduce<FindingStatus>(
        (worst, f)=>STATUS_SEVERITY[f.status]> STATUS_SEVERITY[worst] ? f.status : worst , findings[0].status
    );
    const problems = findings.filter((f)=>f.status !== "strong" && f.status !== "informational");
    return {score , worstStatus, problems};
}