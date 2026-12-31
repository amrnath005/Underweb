// src/security/hardening-pack-generator.js
// Generates one ready-to-deploy, stack-tailored security hardening pack
// combining missing CSP, HSTS, COOP/COEP/CORP, Clickjacking, XCTO, Referrer-Policy,
// and Cache-Control directives for Nginx, Vercel, Netlify, Next.js, or Express.

export class HardeningPackGenerator {
  /**
   * Detect target deployment platform from techs & headers and generate a unified hardening config.
   * @param {object} securityReport
   * @param {Array<object>} [detectedTechs=[]]
   * @param {string} [preferredPlatform='auto']
   * @returns {object} { platform, filename, language, missingControls, content }
   */
  static generate(securityReport = {}, detectedTechs = [], preferredPlatform = 'auto') {
    const baseline = securityReport.baseline || {};
    const iso = (securityReport.isolationMatrix && securityReport.isolationMatrix.isolation) || {};
    const headers = (securityReport.headers && securityReport.headers.observedHeaders) || {};
    const techNames = (detectedTechs || []).map(t => String(t.name || '').toLowerCase());

    let platform = preferredPlatform;
    if (platform === 'auto') {
      if (techNames.some(n => n.includes('next.js'))) platform = 'nextjs';
      else if (techNames.some(n => n.includes('vercel')) || headers['x-vercel-id']) platform = 'vercel';
      else if (techNames.some(n => n.includes('netlify')) || headers['x-nf-request-id']) platform = 'netlify';
      else if (techNames.some(n => n.includes('express'))) platform = 'express';
      else if (techNames.some(n => n.includes('django'))) platform = 'django';
      else if (techNames.some(n => n.includes('fastapi'))) platform = 'fastapi';
      else if (techNames.some(n => n.includes('caddy'))) platform = 'caddy';
      else if (techNames.some(n => n.includes('apache'))) platform = 'apache';
      else platform = 'nginx';
    }

    const headerMap = {};
    if (!baseline.cspActive) {
      headerMap['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';";
    }
    if (!baseline.hstsActive) {
      headerMap['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload';
    }
    if (!baseline.clickjackingProtected) {
      headerMap['X-Frame-Options'] = 'SAMEORIGIN';
    }
    if (!baseline.nosniffActive) {
      headerMap['X-Content-Type-Options'] = 'nosniff';
    }
    if (!baseline.referrerPolicyActive) {
      headerMap['Referrer-Policy'] = 'strict-origin-when-cross-origin';
    }
    if (!iso.coop) {
      headerMap['Cross-Origin-Opener-Policy'] = 'same-origin';
    }
    if (!iso.coep) {
      headerMap['Cross-Origin-Embedder-Policy'] = 'require-corp';
    }
    if (!iso.corp) {
      headerMap['Cross-Origin-Resource-Policy'] = 'same-origin';
    }
    // Always include baseline cache hardening for APIs if missing or risky
    const hasCacheRisk = (securityReport.swCacheAudit?.stats?.cacheDeceptionRiskCount || 0) > 0;
    if (hasCacheRisk) {
      headerMap['Cache-Control'] = 'no-store, no-cache, must-revalidate, private';
    }

    // If site already passes all controls, still emit a baseline security header reference pack
    const entries = Object.entries(headerMap);
    const missingControls = entries.map(([k]) => k);
    if (entries.length === 0) {
      headerMap['X-Content-Type-Options'] = 'nosniff';
      headerMap['Referrer-Policy'] = 'strict-origin-when-cross-origin';
      headerMap['Cross-Origin-Opener-Policy'] = 'same-origin';
    }

    const finalEntries = Object.entries(headerMap);

    if (platform === 'vercel') {
      const jsonObj = {
        headers: [
          {
            source: '/(.*)',
            headers: finalEntries.map(([key, value]) => ({ key, value }))
          }
        ]
      };
      return {
        platform: 'Vercel',
        filename: 'vercel.json',
        language: 'json',
        missingControls,
        content: JSON.stringify(jsonObj, null, 2)
      };
    }

    if (platform === 'netlify') {
      const lines = ['/*'];
      finalEntries.forEach(([k, v]) => lines.push(`  ${k}: ${v}`));
      return {
        platform: 'Netlify',
        filename: '_headers',
        language: 'text',
        missingControls,
        content: lines.join('\n')
      };
    }

    if (platform === 'nextjs') {
      const hdrArray = finalEntries.map(([k, v]) => `          { key: ${JSON.stringify(k)}, value: ${JSON.stringify(v)} }`).join(',\n');
      return {
        platform: 'Next.js',
        filename: 'next.config.js',
        language: 'javascript',
        missingControls,
        content: [
          '/** @type {import("next").NextConfig} */',
          'module.exports = {',
          '  async headers() {',
          '    return [',
          '      {',
          '        source: "/:path*",',
          '        headers: [',
          hdrArray,
          '        ]',
          '      }',
          '    ];',
          '  }',
          '};'
        ].join('\n')
      };
    }

    if (platform === 'nextjs-middleware') {
      const baasConnect = ((securityReport.baasSurface && securityReport.baasSurface.backends) || []).map(b => b.endpoint).filter(Boolean).join(' ');
      return {
        platform: 'Next.js Middleware',
        filename: 'middleware.ts',
        language: 'typescript',
        missingControls,
        content: [
          'import { NextResponse, type NextRequest } from "next/server";',
          '',
          'export function middleware(request: NextRequest) {',
          '  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");',
          `  const connectExtra = "${baasConnect ? ` ${baasConnect}` : ''}";`,
          '  const csp = [',
          '    "default-src \'self\'",',
          '    `script-src \'self\' \'nonce-${nonce}\' \'strict-dynamic\'`,',
          '    "style-src \'self\' \'unsafe-inline\'",',
          '    `connect-src \'self\'${connectExtra}`,',
          '    "object-src \'none\'",',
          '    "base-uri \'self\'",',
          '    "form-action \'self\'",',
          '    "frame-ancestors \'none\'"',
          '  ].join("; ");',
          '',
          '  const res = NextResponse.next();',
          '  res.headers.set("Content-Security-Policy", csp);',
          '  res.headers.set("X-Content-Type-Options", "nosniff");',
          '  res.headers.set("X-Frame-Options", "DENY");',
          '  res.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");',
          '  return res;',
          '}'
        ].join('\n')
      };
    }

    if (platform === 'cloudflare') {
      return {
        platform: 'Cloudflare',
        filename: 'cloudflare-security-headers.txt',
        language: 'text',
        missingControls,
        content: [
          '# Cloudflare Rules -> Transform Rules -> Modify Response Header',
          ...finalEntries.map(([k, v]) => `Set static "${k}" = "${v}"`),
          '',
          '# Additional Cloudflare Edge Hardening:',
          '# 1. SSL/TLS -> Always Use HTTPS = ON',
          '# 2. Security -> WAF Rate Limiting on POST /api/* & /auth/* routes',
          '# 3. Network -> Restrict Origin IP firewall rules to Cloudflare IPv4/IPv6 ranges only'
        ].join('\n')
      };
    }

    if (platform === 'supabase-rls') {
      return {
        platform: 'Supabase RLS',
        filename: 'supabase-rls-lockdown.sql',
        language: 'sql',
        missingControls: ['Row Level Security (RLS)', 'Storage Bucket Policies'],
        content: [
          '-- Enable RLS on every application table (replace table_name as needed)',
          'ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;',
          '',
          'CREATE POLICY "Users can only read their own rows"',
          '  ON public.user_profiles FOR SELECT',
          '  USING (auth.uid() = user_id);',
          '',
          'CREATE POLICY "Users can only update their own non-role columns"',
          '  ON public.user_profiles FOR UPDATE',
          '  USING (auth.uid() = user_id);',
          '',
          '-- Storage: verify private buckets require auth.uid() folder ownership',
          '-- Keep SUPABASE_SERVICE_ROLE_KEY strictly on server routes (NEVER NEXT_PUBLIC_*)'
        ].join('\n')
      };
    }

    if (platform === 'express') {
      const setters = finalEntries.map(([k, v]) => `  res.setHeader(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n');
      return {
        platform: 'Express.js',
        filename: 'security-headers.middleware.js',
        language: 'javascript',
        missingControls,
        content: [
          '// Apply globally in Express app initialization',
          'export function underwebHardeningMiddleware(req, res, next) {',
          setters,
          '  next();',
          '}'
        ].join('\n')
      };
    }

    if (platform === 'django') {
      return {
        platform: 'Django',
        filename: 'security_settings.py',
        language: 'python',
        missingControls,
        content: [
          '# Underweb Auto-Generated Django Production Security Settings',
          'DEBUG = False',
          'SECURE_SSL_REDIRECT = True',
          'SECURE_HSTS_SECONDS = 31536000',
          'SECURE_HSTS_INCLUDE_SUBDOMAINS = True',
          'SECURE_HSTS_PRELOAD = True',
          'SECURE_CONTENT_TYPE_NOSNIFF = True',
          'SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"',
          'SESSION_COOKIE_HTTPONLY = True',
          'SESSION_COOKIE_SECURE = True',
          'SESSION_COOKIE_SAMESITE = "Lax"',
          'CSRF_COOKIE_SECURE = True',
          'CSRF_COOKIE_SAMESITE = "Lax"',
          'X_FRAME_OPTIONS = "SAMEORIGIN"',
          '# With django-csp installed:',
          'CSP_DEFAULT_SRC = ("\'self\'",)',
          'CSP_SCRIPT_SRC = ("\'self\'",)',
          'CSP_OBJECT_SRC = ("\'none\'",)',
          'CSP_BASE_URI = ("\'self\'",)',
          'CSP_FRAME_ANCESTORS = ("\'self\'",)'
        ].join('\n')
      };
    }

    if (platform === 'apache') {
      const apacheLines = [
        '# Underweb Auto-Generated Apache Security Hardening (.htaccess / httpd.conf)',
        '<IfModule mod_headers.c>'
      ];
      finalEntries.forEach(([k, v]) => {
        apacheLines.push(`    Header always set ${k} "${v.replace(/"/g, '\\"')}"`);
      });
      apacheLines.push('</IfModule>');
      return {
        platform: 'Apache',
        filename: 'underweb-security.htaccess',
        language: 'apache',
        missingControls,
        content: apacheLines.join('\n')
      };
    }

    if (platform === 'fastapi') {
      const pySetters = finalEntries.map(([k, v]) => `    response.headers[${JSON.stringify(k)}] = ${JSON.stringify(v)}`).join('\n');
      return {
        platform: 'FastAPI / Starlette',
        filename: 'security_headers_middleware.py',
        language: 'python',
        missingControls,
        content: [
          '# Underweb Auto-Generated FastAPI / Starlette Security Headers Middleware',
          'from starlette.middleware.base import BaseHTTPMiddleware',
          '',
          'class SecurityHeadersMiddleware(BaseHTTPMiddleware):',
          '    async def dispatch(self, request, call_next):',
          '        response = await call_next(request)',
          pySetters.replace(/^    /gm, '        '),
          '        return response'
        ].join('\n')
      };
    }

    if (platform === 'caddy') {
      const caddyLines = [
        '# Underweb Auto-Generated Caddyfile Security Snippet',
        '(underweb_security_headers) {',
        '    header {'
      ];
      finalEntries.forEach(([k, v]) => {
        caddyLines.push(`        ${k} "${v.replace(/"/g, '\\"')}"`);
      });
      caddyLines.push('        -Server', '        -X-Powered-By', '    }', '}');
      return {
        platform: 'Caddy',
        filename: 'Caddyfile.security',
        language: 'caddy',
        missingControls,
        content: caddyLines.join('\n')
      };
    }

    if (platform === 'cf-worker') {
      const workerSetters = finalEntries.map(([k, v]) => `    headers.set(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n');
      return {
        platform: 'Cloudflare Worker',
        filename: 'security-headers-worker.js',
        language: 'javascript',
        missingControls,
        content: [
          '// Underweb Auto-Generated Cloudflare Worker Security Header Injector',
          'export default {',
          '  async fetch(request) {',
          '    const response = await fetch(request);',
          '    const headers = new Headers(response.headers);',
          workerSetters,
          '    headers.delete("x-powered-by");',
          '    return new Response(response.body, {',
          '      status: response.status,',
          '      statusText: response.statusText,',
          '      headers',
          '    });',
          '  }',
          '};'
        ].join('\n')
      };
    }

    if (platform === 'github-actions-ci') {
      return {
        platform: 'GitHub Actions CI Gate',
        filename: 'underweb-security-gate.yml',
        language: 'yaml',
        missingControls,
        content: [
          'name: Underweb Security Gate',
          'on:',
          '  pull_request:',
          '  push:',
          '    branches: [ main ]',
          'permissions:',
          '  security-events: write',
          '  contents: read',
          'jobs:',
          '  underweb-audit:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - uses: actions/checkout@v4',
          '      - uses: actions/setup-node@v4',
          '        with:',
          '          node-version: 20',
          '      - name: Upload Underweb SARIF 2.1.0',
          '        if: hashFiles("reports/underweb.sarif") != ""',
          '        uses: github/codeql-action/upload-sarif@v3',
          '        with:',
          '          sarif_file: reports/underweb.sarif',
          '      - name: Fail PR on HIGH or CRITICAL findings',
          '        run: |',
          '          node -e "import fs from \'fs\'; import { SarifGenerator } from \'./src/security/sarif-generator.js\'; const s = JSON.parse(fs.readFileSync(\'reports/underweb.sarif\', \'utf8\')); const findings = (s.runs?.[0]?.results || []).map(r => ({ id: r.ruleId, severity: r.properties?.underwebSeverity || \'LOW\', title: r.message?.text })); const gate = SarifGenerator.buildCiSummary(findings, { failOn: \'HIGH\' }); console.log(gate); process.exit(gate.exitCode);"'
        ].join('\n')
      };
    }

    // Default: Nginx
    const nginxLines = [
      '# Underweb Auto-Generated Nginx Security Hardening Pack',
      'server {'
    ];
    finalEntries.forEach(([k, v]) => {
      nginxLines.push(`    add_header ${k} "${v.replace(/"/g, '\\"')}" always;`);
    });
    nginxLines.push('}');

    return {
      platform: 'Nginx',
      filename: 'underweb-security-headers.conf',
      language: 'nginx',
      missingControls,
      content: nginxLines.join('\n')
    };
  }
}
