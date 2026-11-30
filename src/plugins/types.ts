export type WAFType = 'cloudflare' | 'modsecurity' | 'sucuri' | 'akamai' | 'imperva' | 'unknown';

export interface HttpRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface HttpResponse {
  status: number;
  url: string;
  headers: Record<string, string>;
  body: string;
  durationMs: number;
}

export interface Finding {
  id: string;
  type: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  host: string;
  url: string;
  evidence: string;
  verified: boolean;
}

export interface PluginContext {
  host: string;
  waf: WAFType;
  cookies: Record<string, string>;
  bearerToken?: string;
  customHeaders: Record<string, string>;
}

export interface PluginHooks {
  beforeRequest?: (req: HttpRequest, ctx: PluginContext) => HttpRequest | void;
  afterResponse?: (res: HttpResponse, ctx: PluginContext) => void;
  mutatePayload?: (payload: string, ctx: PluginContext) => string[];
  analyzeFinding?: (finding: Finding, ctx: PluginContext) => Finding | null;
}

export interface Plugin {
  name: string;
  version: string;
  description?: string;
  hooks: PluginHooks;
}

export interface PluginMeta {
  name: string;
  version: string;
  description: string;
  source: 'built-in' | 'user';
  path?: string;
}
