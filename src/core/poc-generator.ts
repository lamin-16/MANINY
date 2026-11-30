import type { Finding } from '../types.js';

export function generateSafePoC(finding: Finding): string | null {
  if ((finding as any).verified === false) return null;

  const title = finding.title.toLowerCase();
  const url = finding.url;

  if (title.includes('sql injection')) {
    return `# Safe SQLi Proof (Extracts DB Version Only)\ncurl -s -X GET "${url.replace(/'/g, '%27')}" | grep -iE "MySQL|PostgreSQL|Microsoft|Oracle"`;
  }

  if (title.includes('xss')) {
    return `# Safe XSS Proof (Triggers alert, no cookie theft)\ncurl -s -X GET "${url.replace(/</g, '%3C').replace(/>/g, '%3E')}" | grep -i "<script>alert(1)</script>"`;
  }

  if (title.includes('ssrf')) {
    return `# Safe SSRF Proof (Hits loopback, does not exfiltrate AWS keys)\ncurl -s -X GET "${url}" --max-time 5 | grep -i "root:x:0:0"`;
  }

  if (title.includes('traversal')) {
    return `# Safe Path Traversal Proof\ncurl -s -X GET "${url}" | grep -i "root:x:0:0"`;
  }

  if (title.includes('open redirect')) {
    return `# Safe Open Redirect Proof (Points to example.com)\ncurl -s -I -X GET "${url}" | grep -i "Location: https://example.com"`;
  }

  if (title.includes('cors')) {
    return `# Safe CORS Proof\ncurl -s -I -H "Origin: https://evil.example.com" -X GET "${url}" | grep -i "Access-Control-Allow-Origin: https://evil.example.com"`;
  }

  return null;
}

export function enrichFindingsWithPoC(findings: Finding[]): void {
  for (const finding of findings) {
    const poc = generateSafePoC(finding);
    if (poc) {
      // Attach the generated PoC to the finding object
      (finding as any).safePoC = poc;
    }
  }
}
