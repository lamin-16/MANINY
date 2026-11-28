import { uniqueById, generateScanId } from '../utils/deduplicator.js';
import {
  hybridChains, buildComplianceResults,
  buildTopExploitabilityRank, buildSummary,
} from '../core/exploit-chain-verifier.js';
import type { AttackReport, Finding, TechFingerprint } from '../types.js';

export function mergeIntoReport(params: {
  program:        string;
  allowedHosts:   string[];
  scannedUrls:    string[];
  allFindings:    Finding[];
  techPrints:     TechFingerprint[];
}): AttackReport {
  const { program, allowedHosts, scannedUrls, allFindings, techPrints } = params;

  const unique     = uniqueById(allFindings);
  const chains     = hybridChains(unique);
  const topRank    = buildTopExploitabilityRank(unique);
  const compliance = buildComplianceResults(unique);
  const summary    = buildSummary(unique, chains);

  return {
    scanId:    generateScanId(),
    timestamp: new Date().toISOString(),
    version:   '0.5.0',
    target:    { hosts: allowedHosts, urls: scannedUrls },
    summary,
    findings:              unique,
    hybridChains:          chains,
    topExploitabilityRank: topRank,
    agents:                [],
    compliance,
    techFingerprints:      techPrints,
  };
}
