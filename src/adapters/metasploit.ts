import { buildFinding } from '../stages/stage-utils.js';
import {
  runProcess, detectBinary, EMPTY_RESULT,
  type ToolAdapter, type AdapterOptions, type AdapterResult,
} from './adapter-base.js';
import type { TechFingerprint } from '../types.js';

interface ModuleHint {
  cve:    string;
  module: string;
  title:  string;
  match:  RegExp;
}

const MODULE_HINTS: ModuleHint[] = [
  { cve: 'CVE-2021-41773', module: 'exploit/multi/http/apache_normalize_path_rce',         title: 'Apache 2.4.49 Path Traversal RCE',           match: /Apache.2\.4\.49/i },
  { cve: 'CVE-2021-42013', module: 'exploit/multi/http/apache_normalize_path_rce',         title: 'Apache 2.4.50 Path Traversal RCE',           match: /Apache.2\.4\.50/i },
  { cve: 'CVE-2017-5638',  module: 'exploit/multi/http/struts2_content_type_ognl',         title: 'Apache Struts 2 RCE (Jakarta)',              match: /struts/i },
  { cve: 'CVE-2021-44228', module: 'exploit/multi/http/log4shell_header_injection',        title: 'Log4Shell — Log4j RCE',                      match: /log4j|log4shell/i },
  { cve: 'CVE-2022-22965', module: 'exploit/multi/http/spring4shell',                      title: 'Spring4Shell RCE (Spring Framework)',        match: /Spring.5\.[0-2]|Spring.Framework/i },
  { cve: 'CVE-2019-19781', module: 'exploit/linux/http/citrix_dir_traversal_rce',          title: 'Citrix ADC Path Traversal RCE',             match: /citrix|netscaler/i },
  { cve: 'CVE-2021-26084', module: 'exploit/multi/http/confluence_widget_connector_macro', title: 'Confluence OGNL Injection RCE',              match: /Confluence/i },
  { cve: 'CVE-2022-26134', module: 'exploit/multi/http/confluence_namespace_ognl_injection', title: 'Confluence Server RCE',                   match: /Confluence/i },
  { cve: 'CVE-2021-21985', module: 'exploit/linux/http/vmware_vcenter_uploadova_rce',      title: 'VMware vCenter RCE',                        match: /vCenter|VMware/i },
  { cve: 'CVE-2020-14882', module: 'exploit/multi/http/oracle_weblogic_wls_wsat',          title: 'Oracle WebLogic RCE',                       match: /WebLogic/i },
  { cve: 'CVE-2017-10271', module: 'exploit/multi/http/oracle_weblogic_wsat_deserialization', title: 'WebLogic XML Deserialization',            match: /WebLogic/i },
  { cve: 'CVE-2019-0232',  module: 'exploit/windows/http/tomcat_cgi_cmdlineargs',          title: 'Apache Tomcat CGI Argument Injection',      match: /Tomcat/i },
  { cve: 'CVE-2017-12617', module: 'exploit/multi/http/tomcat_jsp_upload_bypass',          title: 'Apache Tomcat JSP Upload RCE',              match: /Tomcat.8\.[0-5]/i },
  { cve: 'CVE-2021-3129',  module: 'exploit/linux/http/laravel_ignition_rce',              title: 'Laravel Ignition RCE (debug mode)',         match: /Laravel/i },
  { cve: 'CVE-2018-13379', module: 'exploit/multi/http/fortigate_vpn_credential_exposure', title: 'Fortinet FortiGate SSL VPN Credential Leak', match: /FortiGate|Fortinet/i },
];

export class MetasploitAdapter implements ToolAdapter {
  readonly name   = 'metasploit';
  readonly binary = 'msfconsole';
  available       = false;
  version: string | null = null;

  private techPrints: TechFingerprint[] = [];

  withTechPrints(fps: TechFingerprint[]): this {
    this.techPrints = fps;
    return this;
  }

  async detect(): Promise<void> {
    this.version   = await detectBinary(this.binary);
    this.available = this.version !== null;
  }

  async run(targets: string[], opts: AdapterOptions = {}): Promise<AdapterResult> {
    const findings  = [];
    const rawLines: string[] = [];

    const techText = this.techPrints
      .flatMap(fp => fp.techs.map(t => `${t.name}${t.version ? ' ' + t.version : ''}`))
      .join(' | ');

    for (const hint of MODULE_HINTS) {
      if (!hint.match.test(techText)) continue;

      const host = targets[0] ?? 'unknown';
      findings.push(buildFinding({
        host: (() => { try { return new URL(host).hostname; } catch { return host; } })(),
        path: '/', url: host,
        severity:       'high',
        category:       'metasploit',
        title:          `Metasploit Module Match: ${hint.cve} — ${hint.title}`,
        description:
          `Tech fingerprint matched a known Metasploit exploit module. ` +
          `This does not confirm exploitation — manual verification required.`,
        evidence:       `Tech stack: ${techText} | CVE: ${hint.cve}`,
        exploitability: 72,
        reproductionSteps: [
          `1. Launch msfconsole`,
          `2. use ${hint.module}`,
          `3. set RHOSTS ${host}`,
          `4. run (verify exploitability — authorised testing only)`,
        ],
        remediationHint: `Patch ${hint.cve}. See NVD: https://nvd.nist.gov/vuln/detail/${hint.cve}`,
        source: 'elite',
      }));
      rawLines.push(`${hint.cve}: ${hint.module}`);
    }

    if (this.available && findings.length > 0) {
      await this.searchMsfModules(targets, opts, rawLines);
    }

    return { findings, targets, raw: rawLines.join('\n'), errors: [] };
  }

  private async searchMsfModules(
    targets: string[], opts: AdapterOptions, rawLines: string[]
  ): Promise<void> {
    for (const tech of this.techPrints.flatMap(fp => fp.techs)) {
      const query = tech.name.toLowerCase();
      const script = `search type:exploit ${query}; exit`;
      const result = await runProcess(
        this.binary,
        ['-q', '-x', script, '--no-readline'],
        opts.timeoutMs ?? 30_000
      );
      if (result.stdout.trim()) rawLines.push(result.stdout.slice(0, 500));
    }
  }
}
