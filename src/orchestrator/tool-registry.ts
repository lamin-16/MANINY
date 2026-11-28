import { SubfinderAdapter }  from '../adapters/subfinder.js';
import { KatanaAdapter }     from '../adapters/katana.js';
import { NucleiAdapter }     from '../adapters/nuclei.js';
import { NiktoAdapter }      from '../adapters/nikto.js';
import { MetasploitAdapter } from '../adapters/metasploit.js';
import { BurpSuiteAdapter }  from '../adapters/burpsuite.js';
import type { ToolInfo }     from '../types.js';

export interface Registry {
  subfinder:  SubfinderAdapter;
  katana:     KatanaAdapter;
  nuclei:     NucleiAdapter;
  nikto:      NiktoAdapter;
  metasploit: MetasploitAdapter;
  burpsuite:  BurpSuiteAdapter;
}

export async function buildRegistry(): Promise<Registry> {
  const registry: Registry = {
    subfinder:  new SubfinderAdapter(),
    katana:     new KatanaAdapter(),
    nuclei:     new NucleiAdapter(),
    nikto:      new NiktoAdapter(),
    metasploit: new MetasploitAdapter(),
    burpsuite:  new BurpSuiteAdapter(),
  };

  await Promise.all(
    Object.values(registry).map(adapter => adapter.detect())
  );

  return registry;
}

export function registryReport(r: Registry): ToolInfo[] {
  const installInstructions: Record<string, string> = {
    subfinder:  'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
    katana:     'go install github.com/projectdiscovery/katana/cmd/katana@latest',
    nuclei:     'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
    nikto:      'pkg install perl && cpan Net::SSLeay; git clone https://github.com/sullo/nikto',
    metasploit: 'pkg install ruby; gem install metasploit-framework',
    burpsuite:  'Download Burp Suite Pro/Enterprise from portswigger.net — configure REST API',
  };

  return Object.entries(r).map(([name, adapter]) => ({
    name,
    binary:     adapter.binary,
    available:  adapter.available,
    version:    adapter.version,
    installCmd: installInstructions[name] ?? '',
  }));
}
