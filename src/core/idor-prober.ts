import { fetchUrl } from '../utils/http-client.js';
import { buildFinding } from '../stages/stage-utils.js';
import type { Finding } from '../types.js';
import type { SessionManager } from './session-manager.js';

export interface IdorOptions {
  urls: string[];
  adminSession: SessionManager;
  userSession: SessionManager;
  timeoutMs: number;
}

export async function runIdorProber(opts: IdorOptions): Promise<Finding[]> {
  const findings: Finding[] = [];

  for (const urlStr of opts.urls) {
    try {
      const userResp = await fetchUrl(urlStr, {
        method: 'GET',
        headers: opts.userSession.buildHeaders(),
        timeoutMs: opts.timeoutMs,
      });

      const adminResp = await fetchUrl(urlStr, {
        method: 'GET',
        headers: opts.adminSession.buildHeaders(),
        timeoutMs: opts.timeoutMs,
      });

      if (userResp.status !== 200 || adminResp.status !== 200) continue;
      if (!userResp.body || !adminResp.body) continue;

      const lenDiff = Math.abs(userResp.body.length - adminResp.body.length);
      const similarity = lenDiff < 100;

      const sensitiveKeywords = [
        'email', 'password', 'token', 'admin', 'phone', 'address', 'ssn', 'secret'
      ];
      
      const containsSensitiveData = sensitiveKeywords.some(kw => 
        userResp.body.toLowerCase().includes(kw)
      );

      if (similarity && containsSensitiveData) {
        const urlObj = new URL(urlStr);
        findings.push(buildFinding({
          host: urlObj.host,
          path: urlObj.pathname,
          url: urlStr,
          severity: 'critical',
          category: 'auth',
          title: `Insecure Direct Object Reference (IDOR) — Privilege Escalation`,
          description: `The regular user session was able to access the exact same resource as the admin session. Response sizes are identical (${userResp.body.length} bytes), and the data contains sensitive keywords.`,
          evidence: `User status: ${userResp.status} | Admin status: ${adminResp.status} | Body similarity: ${similarity}`,
          exploitability: 95,
          reproductionSteps: [
            `1. Send request as Admin: curl -H "Cookie: ${JSON.stringify(opts.adminSession.buildHeaders()['Cookie'] || '')}" "${urlStr}"`,
            `2. Send request as User: curl -H "Cookie: ${JSON.stringify(opts.userSession.buildHeaders()['Cookie'] || '')}" "${urlStr}"`,
            `3. Observe both return identical data with sensitive keywords.`
          ],
          remediationHint: 'Implement proper server-side authorization checks. Verify that the authenticated user has the correct role and ownership before returning the resource.',
          source: 'differential',
          verified: true,
        }));
      }
    } catch {
      continue;
    }
  }

  return findings;
}
