// data/security-templates.js
// Nuclei-inspired Declarative Passive Security Rule Pack for Underweb.
// Every built-in rule inspects passively captured telemetry (headers, bodies, URLs, scripts, cookies)
// with zero outbound network requests. Users can extend this pack dynamically with custom JSON/YAML templates.

export const BUILTIN_SECURITY_TEMPLATES = [
  {
    id: 'exposed-env-file-vars',
    mode: 'passive',
    info: {
      name: 'Exposed Environment Variable Secrets (.env Telemetry)',
      severity: 'CRITICAL',
      category: 'LEAKS',
      cwe: 'CWE-200',
      cvss: 9.1,
      description: 'Observed raw environment variable secret assignments (e.g., DB_PASSWORD, AWS_SECRET_ACCESS_KEY, STRIPE_SECRET_KEY) in HTTP response telemetry.',
      remediation: 'Block public access to .env files at the web server/CDN layer, purge server env dumps from build outputs, and rotate exposed credentials immediately.',
      tags: ['exposure', 'env', 'credentials']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'regex',
        part: 'body',
        regex: ['(?:DB_PASSWORD|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|SUPABASE_SERVICE_ROLE_KEY)\\s*=\\s*[^\\s\\n"\']{6,}']
      }
    ]
  },
  {
    id: 'exposed-git-config',
    mode: 'passive',
    info: {
      name: 'Exposed Git Repository Metadata (.git)',
      severity: 'HIGH',
      category: 'ENDPOINT',
      cwe: 'CWE-527',
      cvss: 7.5,
      description: 'Observed Git repository internals (core.repositoryformatversion or HEAD refs) exposed over HTTP.',
      remediation: 'Configure web server rewrite/deny rules for /.git/* and strip VCS metadata from deployment artifacts.',
      tags: ['git', 'exposure', 'config']
    },
    'matchers-condition': 'or',
    matchers: [
      {
        type: 'word',
        part: 'body',
        condition: 'and',
        words: ['[core]', 'repositoryformatversion']
      },
      {
        type: 'word',
        part: 'body',
        words: ['ref: refs/heads/']
      }
    ]
  },
  {
    id: 'phpinfo-debug-page',
    mode: 'passive',
    info: {
      name: 'Exposed PHPInfo Diagnostic Page',
      severity: 'MEDIUM',
      category: 'ENDPOINT',
      cwe: 'CWE-200',
      cvss: 5.3,
      description: 'Observed phpinfo() runtime diagnostics disclosing interpreter extensions, environment variables, and server file paths.',
      remediation: 'Remove diagnostic phpinfo() scripts from production servers or gate behind authenticated internal networks.',
      tags: ['php', 'debug', 'diagnostics']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'word',
        part: 'body',
        condition: 'and',
        words: ['phpinfo()', 'PHP Version']
      }
    ]
  },
  {
    id: 'spring-actuator-exposure',
    mode: 'passive',
    info: {
      name: 'Spring Boot Actuator Diagnostic Exposure',
      severity: 'HIGH',
      category: 'ENDPOINT',
      cwe: 'CWE-200',
      cvss: 7.5,
      description: 'Spring Boot Actuator endpoints/metadata (_links / health / beans / env) detected in observable telemetry.',
      remediation: 'Restrict management.endpoints.web.exposure.include to health only and require authentication on all /actuator/* paths.',
      tags: ['spring', 'actuator', 'java']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'word',
        part: 'url',
        words: ['/actuator']
      },
      {
        type: 'word',
        part: 'body',
        condition: 'or',
        words: ['"_links"', '"propertySources"', '"contexts"']
      }
    ]
  },
  {
    id: 'swagger-openapi-public',
    mode: 'passive',
    info: {
      name: 'Public OpenAPI / Swagger Schema Exposed',
      severity: 'LOW',
      category: 'ENDPOINT',
      cwe: 'CWE-200',
      cvss: 3.1,
      description: 'A live OpenAPI/Swagger specification document was observed in HTTP responses, enumerating backend API endpoints and models.',
      remediation: 'Restrict interactive API docs (/swagger, /openapi.json) in production to authenticated developers or internal VPNs if APIs are private.',
      tags: ['openapi', 'swagger', 'schema']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'regex',
        part: 'body',
        regex: ['"(?:openapi|swagger)"\\s*:\\s*"[23]\\.']
      },
      {
        type: 'word',
        part: 'body',
        words: ['"paths"']
      }
    ]
  },
  {
    id: 'graphql-introspection-leak',
    mode: 'passive',
    info: {
      name: 'GraphQL Schema Introspection Telemetry Observed',
      severity: 'MEDIUM',
      category: 'ENDPOINT',
      cwe: 'CWE-200',
      cvss: 5.3,
      description: 'GraphQL response contains __schema or queryType/mutationType definitions indicating introspection queries succeeded.',
      remediation: 'Disable GraphQL schema introspection in production environments unless explicitly required for public partner APIs.',
      tags: ['graphql', 'introspection']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'word',
        part: 'body',
        condition: 'and',
        words: ['"__schema"', '"types"']
      }
    ]
  },
  {
    id: 'cors-null-origin-credentials',
    mode: 'passive',
    info: {
      name: 'Dangerous CORS Null Origin Trusted with Credentials',
      severity: 'HIGH',
      category: 'CORS',
      cwe: 'CWE-942',
      cvss: 7.4,
      description: 'Server reflects "Access-Control-Allow-Origin: null" alongside "Access-Control-Allow-Credentials: true", which sandboxed iframes on arbitrary attacker domains have.',
      remediation: 'Never allow Origin "null" in CORS allowlists; validate against explicit trusted HTTPS origins only.',
      tags: ['cors', 'misconfig']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'regex',
        part: 'header',
        regex: ['access-control-allow-origin:\\s*null\\b']
      },
      {
        type: 'regex',
        part: 'header',
        regex: ['access-control-allow-credentials:\\s*true\\b']
      }
    ]
  },
  {
    id: 'host-cookie-prefix-violation',
    mode: 'passive',
    info: {
      name: '__Host- Cookie Prefix Hardening Violation',
      severity: 'MEDIUM',
      category: 'COOKIES',
      cwe: 'CWE-614',
      cvss: 5.0,
      description: 'A cookie using the "__Host-" security prefix omits the mandatory Secure flag or Path=/ invariant, bypassing defense-in-depth browser isolation.',
      remediation: 'Ensure all __Host- cookies specify Secure, Path=/, and omit Domain attributes.',
      tags: ['cookie', 'prefix']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'word',
        part: 'cookie',
        words: ['__Host-']
      },
      {
        type: 'regex',
        part: 'cookie',
        regex: ['__Host-[^;\\n]+(?![^\\n]*\\bSecure\\b)']
      }
    ]
  },
  {
    id: 'authenticated-public-cache',
    mode: 'passive',
    info: {
      name: 'Public Proxy Caching Permitted on Authenticated API Response',
      severity: 'HIGH',
      category: 'SESSION',
      cwe: 'CWE-524',
      cvss: 6.5,
      description: 'Observed "Cache-Control: public" on an API response alongside authenticated session context, risking shared CDN caching of user data.',
      remediation: 'Set "Cache-Control: private, no-store" on all authenticated or user-specific JSON responses.',
      tags: ['cache', 'cdn', 'pii']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'regex',
        part: 'url',
        regex: ['/(?:api|graphql|v[1-9]|rest|account|user|profile|orders|actuator|admin)/']
      },
      {
        type: 'regex',
        part: 'header',
        regex: ['cache-control:[^\\n]*\\bpublic\\b']
      }
    ]
  },
  {
    id: 'nextjs-server-secret-hint',
    mode: 'passive',
    info: {
      name: 'Sensitive Key Pattern Inside Next.js __NEXT_DATA__ Props',
      severity: 'HIGH',
      category: 'LEAKS',
      cwe: 'CWE-200',
      cvss: 7.5,
      description: 'SSR __NEXT_DATA__ payload references internal key field names (databaseUrl, secretKey, privateKey, or jwtSecret).',
      remediation: 'Filter DTOs inside getServerSideProps/Server Components so only minimal public display properties serialize to HTML.',
      tags: ['nextjs', 'ssr', 'hydration']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'word',
        part: 'body',
        words: ['__NEXT_DATA__']
      },
      {
        type: 'regex',
        part: 'body',
        regex: ['"(?:databaseUrl|secretKey|privateKey|jwtSecret|serviceRoleKey)"\\s*:']
      }
    ]
  },
  {
    id: 'wordpress-rest-user-enum',
    mode: 'passive',
    info: {
      name: 'WordPress REST API User Enumeration Telemetry',
      severity: 'LOW',
      category: 'ENDPOINT',
      cwe: 'CWE-200',
      cvss: 3.7,
      description: 'Observed WordPress /wp-json/wp/v2/users endpoint returning author slugs and IDs.',
      remediation: 'Disable unauthenticated access to /wp/v2/users via rest_authentication_errors if usernames should remain private.',
      tags: ['wordpress', 'enumeration']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'word',
        part: 'url',
        words: ['/wp-json/wp/v2/users']
      },
      {
        type: 'word',
        part: 'body',
        words: ['"slug"']
      }
    ]
  },
  {
    id: 'debug-stacktrace-werkzeug-django',
    mode: 'passive',
    info: {
      name: 'Verbose Backend Framework Stack Trace / Debug Toolbar Exposed',
      severity: 'HIGH',
      category: 'LEAKS',
      cwe: 'CWE-209',
      cvss: 7.2,
      description: 'Observed verbose backend stack trace markers (Werkzeug Debugger, Django Exception, Express Trace, or Prisma Error) in HTTP responses.',
      remediation: 'Disable framework DEBUG mode in production and return generic correlation IDs instead of stack traces.',
      tags: ['stacktrace', 'debug']
    },
    'matchers-condition': 'or',
    matchers: [
      {
        type: 'word',
        part: 'body',
        words: ['Traceback (most recent call last):', 'Werkzeug powered traceback interpreter', 'PrismaClientKnownRequestError']
      }
    ]
  },
  {
    id: 'vercel-debug-header-exposure',
    mode: 'passive',
    info: {
      name: 'Technology Fingerprint & Runtime Debug Headers Exposed',
      severity: 'INFO',
      category: 'HEADERS',
      cwe: 'CWE-200',
      cvss: 0.0,
      description: 'Server emits explicit x-powered-by or runtime debug headers disclosing backend engine/version details.',
      remediation: 'Call app.disable("x-powered-by") in Express/Fastify or strip Server/X-Powered-By headers at the edge proxy.',
      tags: ['headers', 'fingerprint']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'regex',
        part: 'header',
        regex: ['x-powered-by:\\s*(?:Express|PHP/|ASP\\.NET|Next\\.js)']
      }
    ]
  },
  {
    id: 'csp-unsafe-inline-eval-wild',
    mode: 'passive',
    info: {
      name: 'Weak CSP Script Directive Allows unsafe-inline and unsafe-eval',
      severity: 'MEDIUM',
      category: 'CSP',
      cwe: 'CWE-693',
      cvss: 5.4,
      description: 'Content-Security-Policy combines both unsafe-inline and unsafe-eval script directives, substantially weakening XSS mitigation.',
      remediation: 'Replace unsafe-inline/unsafe-eval with cryptographic nonces and strict-dynamic script-src directives.',
      tags: ['csp', 'xss-defense']
    },
    'matchers-condition': 'and',
    matchers: [
      {
        type: 'regex',
        part: 'header',
        regex: ['content-security-policy:[^\\n]*unsafe-inline']
      },
      {
        type: 'regex',
        part: 'header',
        regex: ['content-security-policy:[^\\n]*unsafe-eval']
      }
    ]
  }
];
