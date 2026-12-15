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
