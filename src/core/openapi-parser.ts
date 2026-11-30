import { fetchUrl } from '../utils/http-client.js';

export interface OpenApiEndpoint {
  method: string;
  url: string;
  summary?: string;
}

export async function parseOpenApiSpec(specUrlOrPath: string): Promise<OpenApiEndpoint[]> {
  let rawJson = '';

  if (specUrlOrPath.startsWith('http://') || specUrlOrPath.startsWith('https://')) {
    const res = await fetchUrl(specUrlOrPath, { method: 'GET', timeoutMs: 10000 });
    if (res.error || res.status >= 400) {
      throw new Error(`Failed to fetch OpenAPI spec: ${res.status}`);
    }
    rawJson = res.body;
  } else {
    const { readFileSync } = await import('node:fs');
    rawJson = readFileSync(specUrlOrPath, 'utf-8');
  }

  let spec: any;
  try {
    spec = JSON.parse(rawJson);
  } catch {
    throw new Error('Invalid OpenAPI spec. Only JSON format is supported (YAML is not supported without deps).');
  }

  if (!spec.paths || typeof spec.paths !== 'object') {
    throw new Error('OpenAPI spec missing "paths" object.');
  }

  let baseUrl = '';
  if (Array.isArray(spec.servers) && spec.servers.length > 0) {
    baseUrl = spec.servers[0].url || '';
    if (baseUrl.endsWith('/')) baseUrl = baseUrl.slice(0, -1);
  } else if (spec.host) {
    const scheme = spec.schemes?.[0] ?? 'https';
    const basePath = spec.basePath ?? '';
    baseUrl = `${scheme}://${spec.host}${basePath}`;
  }

  const endpoints: OpenApiEndpoint[] = [];
  const httpMethods = ['get', 'post', 'put', 'delete', 'patch', 'options', 'head'];

  for (const [path, methods] of Object.entries(spec.paths)) {
    if (!methods || typeof methods !== 'object') continue;

    for (const [method, details] of Object.entries(methods as Record<string, any>)) {
      if (!httpMethods.includes(method.toLowerCase())) continue;

      let finalUrl = path;
      if (baseUrl && !path.startsWith('http')) {
        finalUrl = `${baseUrl}${path.startsWith('/') ? path : '/' + path}`;
      }

      endpoints.push({
        method: method.toUpperCase(),
        url: finalUrl,
        summary: details.summary || '',
      });
    }
  }

  return endpoints;
}
