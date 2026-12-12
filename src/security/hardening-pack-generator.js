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
