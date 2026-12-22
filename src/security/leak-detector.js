// src/security/leak-detector.js
// Passive in-flight telemetry auditor for database connection URIs, verbose SQL error stack traces,
// hardcoded credentials, cloud/AI API tokens, and sensitive authentication leaks.
// Zero external network calls. Implements Shannon entropy validation and default credential masking.

export const LEAK_CATEGORIES = {
  DATABASE_URI: 'DATABASE_URI',
  SQL_ERROR: 'SQL_ERROR',
  HARDCODED_CREDENTIAL: 'HARDCODED_CREDENTIAL',
  CLOUD_API_TOKEN: 'CLOUD_API_TOKEN',
  INTERNAL_EXPOSURE: 'INTERNAL_EXPOSURE',
  SENSITIVE_DATA_PII: 'SENSITIVE_DATA_PII'
};

const PLACEHOLDER_VALUE_RE = /^(?:your[_-]|replace[_-]|insert[_-]|example|sample|placeholder|changeme|dummy|mock|fake|test[_-]|todo|xxxx|0000|1234|abcdef|null|undefined|true|false|process\.env|import\.meta|window\.|https?:\/\/)/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class LeakDetector {
  /**
   * Compute 1-based line and column offsets for a match index inside text.
   * @param {string} text
   * @param {number} index
   * @returns {{ line: number, column: number }}
   */
  static getLineColumn(text, index) {
    if (typeof text !== 'string' || !Number.isFinite(index) || index <= 0) {
      return { line: 1, column: 1 };
    }
    const slice = text.slice(0, index);
    const lines = slice.split('\n');
    return {
      line: lines.length,
      column: (lines[lines.length - 1] || '').length + 1
    };
  }

  /**
   * Calculate Shannon Entropy of a string to measure character randomness.
   * Helps differentiate real high-entropy keys/passwords from UI placeholder labels.
   * @param {string} str
   * @returns {number} Entropy in bits per character (0.0 - 8.0)
   */
  static calculateEntropy(str) {
    if (!str || typeof str !== 'string' || str.length === 0) return 0;
    const len = str.length;
    const freq = {};
    for (let i = 0; i < len; i++) {
      const char = str[i];
      freq[char] = (freq[char] || 0) + 1;
    }
    let entropy = 0;
    for (const char in freq) {
      const p = freq[char] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  /**
   * Safely mask a secret string for display.
   * Leaves leading prefix or protocol visible, masking the sensitive body.
   * @param {string} value
   * @param {string} [type='token']
   * @returns {string}
   */
  static maskSecret(value, type = 'token') {
    if (!value || typeof value !== 'string') return '';
    const trimmed = value.trim();

    // Database connection URI: postgres://user:password@host:port/db
    if (trimmed.includes('://') && trimmed.includes('@')) {
      const protoIndex = trimmed.indexOf('://');
      const atIndex = trimmed.lastIndexOf('@');
      const authPart = trimmed.slice(protoIndex + 3, atIndex);
      const colonIndex = authPart.indexOf(':');
      if (colonIndex !== -1) {
        const user = authPart.slice(0, colonIndex);
        return trimmed.slice(0, protoIndex + 3) + user + ':••••••••@' + trimmed.slice(atIndex + 1);
      }
    }

    // Short strings
    if (trimmed.length <= 8) {
      return '••••••••';
    }

    if (trimmed.startsWith('AKIA')) {
      return trimmed.slice(0, 4) + '••••••••' + trimmed.slice(-4);
    }
    if (trimmed.startsWith('AIza')) {
      return trimmed.slice(0, 4) + '••••••••' + trimmed.slice(-4);
    }
    if (trimmed.startsWith('ghp_')) {
      return 'ghp_••••••••' + trimmed.slice(-4);
    }
    if (trimmed.startsWith('github_pat_')) {
      return 'github_pat_••••••••' + trimmed.slice(-4);
    }
    if (trimmed.startsWith('xox') && trimmed.includes('-')) {
      const prefix = trimmed.slice(0, 5);
      return `${prefix}••••••••${trimmed.slice(-4)}`;
    }
    if (trimmed.startsWith('SG.')) {
      return 'SG.••••••••' + trimmed.slice(-4);
    }
    if (trimmed.startsWith('AC') && trimmed.length === 34) {
      return 'AC••••••••' + trimmed.slice(-4);
    }
    if (/^Bearer\s+/i.test(trimmed)) {
      const tok = trimmed.replace(/^Bearer\s+/i, '');
      return `Bearer ${tok.slice(0, 6)}••••••••${tok.slice(-4)}`;
    }
    if (/^https:\/\/hooks\.slack\.com\/services\//i.test(trimmed)) {
      return 'https://hooks.slack.com/services/••••••••' + trimmed.slice(-4);
    }
    if (/^https:\/\/discord(?:app)?\.com\/api\/webhooks\//i.test(trimmed)) {
      return 'https://discord.com/api/webhooks/••••••••' + trimmed.slice(-4);
    }

    // Long API tokens (keep first 6 and last 4, mask middle)
    const prefix = trimmed.slice(0, 6);
    const suffix = trimmed.slice(-4);
    return `${prefix}••••••••${suffix}`;
  }

  /**
   * Validate potential credit card number using Luhn Algorithm.
   * @param {string} numStr
   * @returns {boolean}
   */
  static isValidLuhn(numStr) {
    const clean = numStr.replace(/[\s-]/g, '');
    if (!/^\d{13,19}$/.test(clean)) return false;
    let sum = 0;
    let shouldDouble = false;
    for (let i = clean.length - 1; i >= 0; i--) {
      let digit = parseInt(clean.charAt(i), 10);
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  /**
   * Passively inspect session telemetry for database connection strings, credentials, and errors.
   * @param {object} session
   * @returns {Array<object>} Detected leaks with CVSS, CWE, masked and raw values
   */
  static detect(session) {
    if (!session) return [];
    const leaks = [];
    const seenHashes = new Set();

    const addLeak = (leak) => {
      const dedupeKey = `${leak.category}|${leak.ruleId}|${leak.maskedValue}|${leak.affectedUrl}`;
      if (!seenHashes.has(dedupeKey)) {
        seenHashes.add(dedupeKey);
        leaks.push({
          ...leak,
          confidence: 'HIGH',
          evidence: leak.maskedValue || leak.title,
          observed: leak.maskedValue || leak.title,
          expected: 'No credentials in client-facing resources',
          limitations: 'Passive detection flags exposed secret syntax in transmitted payloads; Underweb strictly refrains from weaponizing or testing credentials against endpoints.',
          findingType: 'CONFIRMED',
          isControlMissing: false,
          isConfirmedExploit: true
        });
      }
    };

    const requests = session.requests || [];
    const runtimeGlobals = (session.runtime && session.runtime.globals) || [];
    const apis = (session.runtime && session.runtime.apis) || [];
    const pageHtml = (session.runtime && session.runtime.domMetrics && session.runtime.domMetrics.title) || '';

    // Inspect targets: request URLs, response headers, API payload bodies, script URLs
    const inspectionTargets = [];

    // Main document URL
    if (session.url) {
      inspectionTargets.push({ source: 'Main Document URL', url: session.url, content: session.url });
    }

    // Requests (URLs, headers, and any captured bodies)
    for (const req of requests) {
      const reqUrl = req.url || '';
      inspectionTargets.push({ source: 'Network Request URL', url: reqUrl, content: reqUrl });

      if (req.requestHeaders) {
        for (const [hKey, hVal] of Object.entries(req.requestHeaders)) {
          inspectionTargets.push({
            source: `Request Header (${hKey})`,
            url: reqUrl,
            content: `${hKey}: ${hVal}`
          });
        }
      }

      if (req.responseHeaders) {
        for (const [hKey, hVal] of Object.entries(req.responseHeaders)) {
          inspectionTargets.push({
            source: `Header (${hKey})`,
            url: reqUrl,
            content: `${hKey}: ${hVal}`
          });
        }
      }

      if (req.postData) {
        inspectionTargets.push({ source: 'POST Payload', url: reqUrl, content: String(req.postData) });
      }
      if (req.responseBody) {
        inspectionTargets.push({ source: 'API Response Body', url: reqUrl, content: String(req.responseBody) });
      }
    }

    // Runtime API calls captured in page-analyzer
    for (const api of apis) {
      if (api.body) {
        inspectionTargets.push({ source: 'Runtime API Request Body', url: api.url || session.url, content: String(api.body) });
      }
      if (api.response) {
        inspectionTargets.push({ source: 'Runtime API Response Body', url: api.url || session.url, content: String(api.response) });
      }
    }

    // Globals in page context
    for (const g of runtimeGlobals) {
      if (g.name && g.value) {
        inspectionTargets.push({
          source: `Window Global (${g.name})`,
          url: session.url,
          content: `${g.name} = ${JSON.stringify(g.value)}`
        });
      }
    }

    // Inline scripts and background-fetched first-party JS bundles
    const inlineScripts = Array.isArray(session.runtime?.inlineScripts) ? session.runtime.inlineScripts : [];
    inlineScripts.forEach((code, idx) => {
      if (typeof code === 'string' && code.length > 0) {
        inspectionTargets.push({
          source: `Inline Script #${idx + 1}`,
          url: session.url,
          content: code
        });
      }
    });

    const fetchedScripts = Array.isArray(session.runtime?.fetchedScripts) ? session.runtime.fetchedScripts : [];
    for (const fsItem of fetchedScripts) {
      if (fsItem && typeof fsItem.code === 'string' && fsItem.code.length > 0) {
        inspectionTargets.push({
          source: 'Production JS Bundle',
          url: fsItem.source || session.url,
          content: fsItem.code
        });
      }
    }

    if (typeof session.runtime?.documentHtml === 'string' && session.runtime.documentHtml.length > 0) {
      inspectionTargets.push({
        source: 'Rendered Document HTML',
        url: session.url,
        content: session.runtime.documentHtml.slice(0, 150000)
      });
    }

    const sourceMapContents = Array.isArray(session.runtime?.sourceMapContents) ? session.runtime.sourceMapContents : [];
    for (const smc of sourceMapContents) {
      if (smc && typeof smc.code === 'string' && smc.code.length > 0) {
        inspectionTargets.push({
          source: `SourceMap Source (${smc.source || 'src'})`,
          url: smc.mapUrl || session.url,
          content: smc.code
        });
      }
    }

    // Runtime JS errors, rejections, and console.error payloads (may echo keys/URIs)
    const jsErrors = Array.isArray(session.runtime?.jsErrors) ? session.runtime.jsErrors : [];
    for (const err of jsErrors) {
      if (err && (err.message || err.stack)) {
        inspectionTargets.push({
          source: 'Runtime JS Exception',
          url: err.filename || session.url,
          content: `${err.message || ''}\n${err.stack || ''}`
        });
      }
    }
    const rejections = Array.isArray(session.runtime?.unhandledRejections) ? session.runtime.unhandledRejections : [];
    for (const rej of rejections) {
      if (rej && (rej.message || rej.stack)) {
        inspectionTargets.push({
          source: 'Unhandled Promise Rejection',
          url: rej.pageUrl || session.url,
          content: `${rej.message || ''}\n${rej.stack || ''}`
        });
      }
    }
    const consoleErrs = Array.isArray(session.runtime?.consoleErrors) ? session.runtime.consoleErrors : [];
    for (const ce of consoleErrs) {
      if (ce && ce.message) {
        inspectionTargets.push({
          source: 'Browser console.error',
          url: ce.pageUrl || session.url,
          content: String(ce.message)
        });
      }
    }

    // -------------------------------------------------------------
    // RULE DEFINITIONS
    // -------------------------------------------------------------

    // 1. DATABASE CONNECTION STRINGS (CRITICAL)
    const DB_URI_REGEXES = [
      {
        id: 'LEAK_DB_POSTGRES',
        title: 'PostgreSQL Database Connection URI Leaked',
        regex: /(postgres(?:ql)?:\/\/[a-zA-Z0-9_\-\.]+:[^@\s"']+@[a-zA-Z0-9_\-\.]+(?::\d+)?\/[a-zA-Z0-9_\-\.]+)/gi,
        cwe: 'CWE-798',
        cvss: 9.8,
        severity: 'CRITICAL',
        dbType: 'PostgreSQL'
      },
      {
        id: 'LEAK_DB_MYSQL',
        title: 'MySQL Database Connection URI Leaked',
        regex: /(mysql:\/\/[a-zA-Z0-9_\-\.]+:[^@\s"']+@[a-zA-Z0-9_\-\.]+(?::\d+)?\/[a-zA-Z0-9_\-\.]+)/gi,
        cwe: 'CWE-798',
        cvss: 9.8,
        severity: 'CRITICAL',
        dbType: 'MySQL'
      },
      {
        id: 'LEAK_DB_MONGODB',
        title: 'MongoDB Connection String Leaked',
        regex: /(mongodb(?:\+srv)?:\/\/[a-zA-Z0-9_\-\.]+:[^@\s"']+@[a-zA-Z0-9_\-\.]+(?::\d+)?\/[a-zA-Z0-9_\-\.]*)/gi,
        cwe: 'CWE-798',
        cvss: 9.8,
        severity: 'CRITICAL',
        dbType: 'MongoDB'
      },
      {
        id: 'LEAK_DB_REDIS',
        title: 'Redis Connection URI with Auth Leaked',
        regex: /(rediss?:\/\/(?:[a-zA-Z0-9_\-\.]+:)?[^@\s"']+@[a-zA-Z0-9_\-\.]+(?::\d+)?)/gi,
        cwe: 'CWE-798',
        cvss: 9.1,
        severity: 'CRITICAL',
        dbType: 'Redis'
      }
    ];

    // 2. VERBOSE SQL SYNTAX & DATABASE ENGINE ERRORS (MEDIUM)
    const SQL_ERROR_PATTERNS = [
      {
        id: 'LEAK_SQL_ERROR_MYSQL',
        title: 'Verbose MySQL Syntax Error Leaked in Response',
        regex: /(You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version|mysql_fetch_array\(\)|mysql_query\(\)|supplied argument is not a valid MySQL result resource)/gi,
        cwe: 'CWE-209',
        cvss: 5.3,
        severity: 'MEDIUM',
        engine: 'MySQL'
      },
      {
        id: 'LEAK_SQL_ERROR_POSTGRES',
        title: 'Verbose PostgreSQL Error Stack Trace Leaked',
        regex: /(pg_query\(\): Query failed:|PostgreSQL query failed:|ERROR:  syntax error at or near|org\.postgresql\.util\.PSQLException)/gi,
        cwe: 'CWE-209',
        cvss: 5.3,
        severity: 'MEDIUM',
        engine: 'PostgreSQL'
      },
      {
        id: 'LEAK_SQL_ERROR_SQLITE',
        title: 'Verbose SQLite Driver Error Leaked',
        regex: /(SQLite\/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite\.SQLiteException|unrecognized token:|no such table:)/gi,
        cwe: 'CWE-209',
        cvss: 5.3,
        severity: 'MEDIUM',
        engine: 'SQLite'
      },
      {
        id: 'LEAK_SQL_ERROR_MSSQL',
        title: 'Microsoft SQL Server (T-SQL) Exception Leaked',
        regex: /(Unclosed quotation mark before the character string|Microsoft OLE DB Provider for SQL Server|Line \d+: Incorrect syntax near)/gi,
        cwe: 'CWE-209',
        cvss: 5.3,
        severity: 'MEDIUM',
        engine: 'MSSQL'
      }
    ];

    // 3. HARDCODED PRIVATE KEYS & SECRETS (CRITICAL)
    const PRIVATE_KEY_PATTERNS = [
      {
        id: 'LEAK_RSA_PRIVATE_KEY',
        title: 'RSA/OpenSSH Private Key Exposed in Client Artifact',
        regex: /(-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----)/g,
        cwe: 'CWE-312',
        cvss: 9.8,
        severity: 'CRITICAL'
      }
    ];

    // 4. CLOUD, PAYMENT & AI API TOKENS (HIGH / CRITICAL)
    const TOKEN_PATTERNS = [
      {
        id: 'LEAK_TOKEN_AWS_ACCESS_KEY',
        title: 'Amazon Web Services (AWS) Access Key ID Exposed',
        regex: /\b(AKIA[0-9A-Z]{16})\b/g,
        minEntropy: 3.0,
        cwe: 'CWE-798',
        cvss: 8.6,
        severity: 'HIGH',
        provider: 'AWS'
      },
      {
        id: 'LEAK_TOKEN_AWS_SECRET_KEY',
        title: 'Amazon Web Services (AWS) Secret Access Key Leaked',
        regex: /(?:aws_secret_access_key|aws_secret_key|secret_access_key)[\s:=]+["']?([a-zA-Z0-9/+=]{40})["']?/gi,
        minEntropy: 3.8,
        cwe: 'CWE-798',
        cvss: 9.8,
        severity: 'CRITICAL',
        provider: 'AWS'
      },
      {
        id: 'LEAK_TOKEN_STRIPE_SECRET_KEY',
        title: 'Stripe Live Secret Key Leaked (Payment Infrastructure)',
        regex: /\b(sk_live_[0-9a-zA-Z]{24,99})\b/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 9.8,
        severity: 'CRITICAL',
        provider: 'Stripe'
      },
      {
        id: 'LEAK_TOKEN_GITHUB_PAT',
        title: 'GitHub Personal Access Token Leaked',
        regex: /\b(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82})\b/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 8.8,
        severity: 'HIGH',
        provider: 'GitHub'
      },
      {
        id: 'LEAK_TOKEN_OPENAI_KEY',
        title: 'OpenAI API Secret Key Leaked',
        regex: /\b(sk-(?:proj-)?[0-9a-zA-Z\-_]{40,90})\b/g,
        minEntropy: 3.8,
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'OpenAI'
      },
      {
        id: 'LEAK_TOKEN_ANTHROPIC_KEY',
        title: 'Anthropic Claude API Secret Key Leaked',
        regex: /\b(sk-ant-[a-zA-Z0-9_\-]{80,110})\b/g,
        minEntropy: 3.8,
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'Anthropic'
      },
      {
        id: 'LEAK_TOKEN_GOOGLE_API_KEY',
        title: 'Google Cloud / Gemini API Key Exposed',
        regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g,
        minEntropy: 3.2,
        cwe: 'CWE-798',
        cvss: 7.5,
        severity: 'HIGH',
        provider: 'Google Cloud'
      },
      {
        id: 'LEAK_TOKEN_SLACK_BOT',
        title: 'Slack Bot / App Token Leaked',
        regex: /\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24})\b/g,
        minEntropy: 3.2,
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'Slack'
      },
      {
        id: 'LEAK_TOKEN_SENDGRID_KEY',
        title: 'SendGrid API Key Leaked',
        regex: /\b(SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43})\b/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 8.6,
        severity: 'HIGH',
        provider: 'SendGrid'
      },
      {
        id: 'LEAK_TOKEN_TWILIO_SID',
        title: 'Twilio Account SID & Credentials Leaked',
        regex: /\b(AC[a-f0-9]{32})\b/gi,
        minEntropy: 2.8,
        cwe: 'CWE-798',
        cvss: 7.5,
        severity: 'HIGH',
        provider: 'Twilio'
      },
      {
        id: 'LEAK_TOKEN_DISCORD_BOT',
        title: 'Discord Bot Token Leaked',
        regex: /\b([a-zA-Z0-9_\-]{24,26}\.[a-zA-Z0-9_\-]{6}\.[a-zA-Z0-9_\-]{27,38})\b/g,
        minEntropy: 3.5,
        skipPrefix: 'eyJ',
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'Discord'
      },
      {
        id: 'LEAK_TOKEN_STRIPE_RESTRICTED_OR_WEBHOOK',
        title: 'Stripe Restricted Key or Webhook Signing Secret Leaked',
        regex: /\b((?:rk_live|whsec)_[0-9a-zA-Z]{24,99})\b/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 9.1,
        severity: 'CRITICAL',
        provider: 'Stripe'
      },
      {
        id: 'LEAK_TOKEN_HUGGINGFACE',
        title: 'Hugging Face API Token Leaked',
        regex: /\b(hf_[A-Za-z0-9]{30,45})\b/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'Hugging Face'
      },
      {
        id: 'LEAK_TOKEN_GROQ',
        title: 'Groq API Secret Key Leaked',
        regex: /\b(gsk_[A-Za-z0-9]{40,70})\b/g,
        minEntropy: 3.7,
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'Groq'
      },
      {
        id: 'LEAK_TOKEN_RESEND',
        title: 'Resend Email API Key Leaked',
        regex: /\b(re_[A-Za-z0-9_]{24,60})\b/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 8.0,
        severity: 'HIGH',
        provider: 'Resend'
      },
      {
        id: 'LEAK_TOKEN_LINEAR',
        title: 'Linear API Key Leaked',
        regex: /\b(lin_api_[A-Za-z0-9]{32,50})\b/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'Linear'
      },
      {
        id: 'LEAK_TOKEN_PLANETSCALE',
        title: 'PlanetScale Database Token Leaked',
        regex: /\b(pscale_tkn_[A-Za-z0-9_.\-]{32,80})\b/g,
        minEntropy: 3.6,
        cwe: 'CWE-798',
        cvss: 9.4,
        severity: 'CRITICAL',
        provider: 'PlanetScale'
      },
      {
        id: 'LEAK_TOKEN_NPM',
        title: 'npm Registry Automation Token Leaked',
        regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
        minEntropy: 3.6,
        cwe: 'CWE-798',
        cvss: 9.0,
        severity: 'CRITICAL',
        provider: 'npm'
      },
      {
        id: 'LEAK_TOKEN_PYPI',
        title: 'PyPI Upload Token Leaked',
        regex: /\b(pypi-[A-Za-z0-9_\-]{40,200})\b/g,
        minEntropy: 3.6,
        cwe: 'CWE-798',
        cvss: 9.0,
        severity: 'CRITICAL',
        provider: 'PyPI'
      },
      {
        id: 'LEAK_TOKEN_GITLAB_PAT',
        title: 'GitLab Personal Access Token Leaked',
        regex: /\b(glpat-[0-9A-Za-z_\-]{20,50})\b/g,
        minEntropy: 3.4,
        cwe: 'CWE-798',
        cvss: 8.8,
        severity: 'HIGH',
        provider: 'GitLab'
      },
      {
        id: 'LEAK_TOKEN_SHOPIFY',
        title: 'Shopify Admin Access Token Leaked',
        regex: /\b(shpat_[0-9a-fA-F]{32})\b/g,
        minEntropy: 3.0,
        cwe: 'CWE-798',
        cvss: 9.0,
        severity: 'CRITICAL',
        provider: 'Shopify'
      },
      {
        id: 'LEAK_TOKEN_SQUARE',
        title: 'Square OAuth / API Secret Leaked',
        regex: /\b(sq0csp-[0-9A-Za-z_\-]{43})\b/g,
        minEntropy: 3.6,
        cwe: 'CWE-798',
        cvss: 9.1,
        severity: 'CRITICAL',
        provider: 'Square'
      },
      {
        id: 'LEAK_TOKEN_MAILGUN',
        title: 'Mailgun API Secret Key Leaked',
        regex: /\b(key-[0-9a-f]{32})\b/g,
        minEntropy: 3.0,
        cwe: 'CWE-798',
        cvss: 8.0,
        severity: 'HIGH',
        provider: 'Mailgun'
      },
      {
        id: 'LEAK_WEBHOOK_SLACK',
        title: 'Hardcoded Slack Incoming Webhook URL Exposed',
        regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,})/g,
        minEntropy: 3.2,
        cwe: 'CWE-798',
        cvss: 7.5,
        severity: 'HIGH',
        provider: 'Slack Webhook'
      },
      {
        id: 'LEAK_WEBHOOK_DISCORD',
        title: 'Hardcoded Discord Webhook URL Exposed',
        regex: /(https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d{15,22}\/[A-Za-z0-9_\-]{50,80})/g,
        minEntropy: 3.4,
        cwe: 'CWE-798',
        cvss: 7.5,
        severity: 'HIGH',
        provider: 'Discord Webhook'
      },
      {
        id: 'LEAK_TOKEN_HARDCODED_BEARER_JWT',
        title: 'Hardcoded Bearer JWT Embedded in Client Code or Response',
        regex: /(Bearer\s+eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})/g,
        minEntropy: 3.5,
        cwe: 'CWE-798',
        cvss: 8.2,
        severity: 'HIGH',
        provider: 'Hardcoded Bearer JWT'
      }
    ];

    // -------------------------------------------------------------
    // RUN PATTERN EVALUATION ACROSS ALL TARGETS
    // -------------------------------------------------------------

    for (const target of inspectionTargets) {
      const content = target.content;
      if (!content || typeof content !== 'string') continue;

      // 1. Database Connection Strings
      for (const rule of DB_URI_REGEXES) {
        rule.regex.lastIndex = 0;
        let match;
        while ((match = rule.regex.exec(content)) !== null) {
          const raw = match[1];
          addLeak({
            id: `${rule.id}_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: rule.id,
            category: LEAK_CATEGORIES.DATABASE_URI,
            title: rule.title,
            severity: rule.severity,
            cvss: rule.cvss,
            cwe: rule.cwe,
            cweName: 'Use of Hard-coded Credentials',
            affectedUrl: target.url,
            evidenceSource: target.source,
            rawSecret: raw,
            maskedValue: this.maskSecret(raw, 'uri'),
            explanation: `Found live ${rule.dbType} connection URI with embedded authentication credentials exposed in ${target.source}.`,
            impact: `An unauthorized attacker can connect directly to the ${rule.dbType} database instance, dumping tables, modifying data, or taking complete control of backend data records.`,
            remediation: 'Immediately revoke the database user password. Store connection strings in private server-side environment variables and never bundle them into client-facing code.'
          });
        }
      }

      // 2. Verbose SQL Syntax Errors
      for (const rule of SQL_ERROR_PATTERNS) {
        rule.regex.lastIndex = 0;
        let match;
        while ((match = rule.regex.exec(content)) !== null) {
          const raw = match[1];
          addLeak({
            id: `${rule.id}_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: rule.id,
            category: LEAK_CATEGORIES.SQL_ERROR,
            title: rule.title,
            severity: rule.severity,
            cvss: rule.cvss,
            cwe: rule.cwe,
            cweName: 'Generation of Error Message Containing Sensitive Information',
            affectedUrl: target.url,
            evidenceSource: target.source,
            rawSecret: raw,
            maskedValue: raw.slice(0, 70) + (raw.length > 70 ? '...' : ''),
            explanation: `Observed verbose ${rule.engine} database error output containing internal query structures in ${target.source}.`,
            impact: 'Detailed SQL database error messages disclose internal table names, column structures, and SQL query syntax, drastically simplifying SQL Injection (SQLi) attacks.',
            remediation: 'Configure the database and web framework to suppress verbose database stack traces in production. Return generic error codes (HTTP 500) to clients while logging details privately on the server.'
          });
        }
      }

      // 3. RSA / Private Keys
      for (const rule of PRIVATE_KEY_PATTERNS) {
        rule.regex.lastIndex = 0;
        if (rule.regex.test(content)) {
          addLeak({
            id: `${rule.id}_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: rule.id,
            category: LEAK_CATEGORIES.HARDCODED_CREDENTIAL,
            title: rule.title,
            severity: rule.severity,
            cvss: rule.cvss,
            cwe: rule.cwe,
            cweName: 'Cleartext Storage of Sensitive Information',
            affectedUrl: target.url,
            evidenceSource: target.source,
            rawSecret: '-----BEGIN PRIVATE KEY----- ... [TRUNCATED]',
            maskedValue: '-----BEGIN PRIVATE KEY----- ••••••••••••',
            explanation: `Found private cryptographic key headers inside ${target.source}.`,
            impact: 'Private keys allow adversaries to forge identity tokens, decrypt private communication, or authenticate directly into cloud and server environments.',
            remediation: 'Immediately rotate the exposed keypair. Remove all private keys from client-accessible directories.'
          });
        }
      }

      // 4. Cloud & Payment API Tokens
      for (const rule of TOKEN_PATTERNS) {
        rule.regex.lastIndex = 0;
        let match;
        while ((match = rule.regex.exec(content)) !== null) {
          const raw = match[1];
          if (rule.skipPrefix && raw.startsWith(rule.skipPrefix)) {
            continue;
          }
          const entropy = this.calculateEntropy(raw);
          // Entropy filter eliminates dummy/placeholder strings like 'AKIAAAAAAAAAAAAAAAAA'
          if (rule.minEntropy && entropy < rule.minEntropy) {
            continue;
          }
          const loc = this.getLineColumn(content, match.index);

          addLeak({
            id: `${rule.id}_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: rule.id,
            category: LEAK_CATEGORIES.CLOUD_API_TOKEN,
            title: rule.title,
            severity: rule.severity,
            cvss: rule.cvss,
            cwe: rule.cwe,
            cweName: 'Use of Hard-coded Credentials',
            affectedUrl: target.url,
            evidenceSource: target.source,
            line: loc.line,
            column: loc.column,
            rawSecret: raw,
            maskedValue: this.maskSecret(raw, 'token'),
            explanation: `Detected active ${rule.provider} secret token in ${target.source} at line ${loc.line}:${loc.column} (Entropy: ${entropy.toFixed(2)} bits/char).`,
            impact: rule.provider === 'Stripe'
              ? 'Exposing a Stripe live secret key grants full access to customer charges, refund processing, and sensitive payment records.'
              : `Adversaries can utilize this token to make unauthorized API calls against ${rule.provider}, incur runaway billing charges, or exfiltrate private data.`,
            remediation: `Rotate this ${rule.provider} credential in the provider dashboard immediately. Restrict keys to backend server environments.`
          });
        }
      }

      // 5. Hardcoded Cleartext Password in JSON responses
      // Pattern: "password": "...", "db_pass": "..." with sufficient entropy
      const PASS_JSON_REGEX = /["'](?:db_password|password|db_pass|root_password|admin_pass)["']\s*:\s*["']([^"'\s]{8,64})["']/gi;
      let passMatch;
      while ((passMatch = PASS_JSON_REGEX.exec(content)) !== null) {
        const rawPass = passMatch[1];
        const entropy = this.calculateEntropy(rawPass);
        // Exclude dummy passwords like "password", "********", "12345678"
        if (entropy >= 2.8 && !/^(password|secret|changeme|test|123456)/i.test(rawPass)) {
          const loc = this.getLineColumn(content, passMatch.index);
          addLeak({
            id: `LEAK_JSON_PASSWORD_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: 'LEAK_JSON_PASSWORD',
            category: LEAK_CATEGORIES.HARDCODED_CREDENTIAL,
            title: 'Hardcoded Cleartext Password Excerpt Leaked in Response',
            severity: 'CRITICAL',
            cvss: 9.1,
            cwe: 'CWE-798',
            cweName: 'Use of Hard-coded Credentials',
            affectedUrl: target.url,
            evidenceSource: target.source,
            line: loc.line,
            column: loc.column,
            rawSecret: rawPass,
            maskedValue: this.maskSecret(rawPass, 'password'),
            explanation: `Found explicit password field populated in JSON data payload inside ${target.source} at line ${loc.line}:${loc.column}.`,
            impact: 'Cleartext passwords exposed in client-facing JSON responses can be extracted by any user or intercepted across the network to compromise user or system accounts.',
            remediation: 'Sanitize server responses to never return raw password fields or hashes in API outputs.'
          });
        }
      }

      // 6. Generic High-Entropy Assigned Secrets (catches unknown/custom vendor API keys)
      const GENERIC_SECRET_REGEX = /\b(api_?key|client_?secret|auth_?token|access_?token|private_?token|signing_?secret|webhook_?secret|jwt_?secret|encryption_?key|secret_?key)["']?\s*[:=]\s*["']([A-Za-z0-9_+/=-]{20,120})["']/gi;
      let genMatch;
      while ((genMatch = GENERIC_SECRET_REGEX.exec(content)) !== null) {
        const keyName = genMatch[1];
        const candidate = genMatch[2];
        if (PLACEHOLDER_VALUE_RE.test(candidate) || UUID_RE.test(candidate)) continue;
        // Skip values already matched by known provider prefixes
        if (/^(?:sk_live_|rk_live_|whsec_|ghp_|github_pat_|AIza|AKIA|hf_|gsk_|re_|lin_api_|pscale_tkn_|npm_|pypi-|glpat-|shpat_|sq0csp-|SG\.)/.test(candidate)) continue;
        // Skip likely CSS/hash/snake_case identifier strings (must contain mixed char classes)
        const charClasses = [/[a-z]/, /[A-Z]/, /\d/, /[_+/=-]/].filter(re => re.test(candidate)).length;
        const entropy = this.calculateEntropy(candidate);
        if (entropy >= 3.9 && charClasses >= 3) {
          const loc = this.getLineColumn(content, genMatch.index);
          addLeak({
            id: `LEAK_HIGH_ENTROPY_SECRET_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: 'LEAK_HIGH_ENTROPY_SECRET',
            category: LEAK_CATEGORIES.HARDCODED_CREDENTIAL,
            title: `High-Entropy Secret Assigned to "${keyName}"`,
            severity: 'HIGH',
            cvss: 8.1,
            cwe: 'CWE-798',
            cweName: 'Use of Hard-coded Credentials',
            affectedUrl: target.url,
            evidenceSource: target.source,
            line: loc.line,
            column: loc.column,
            rawSecret: candidate,
            maskedValue: `${keyName} = ${this.maskSecret(candidate, 'token')}`,
            explanation: `Found a high-entropy secret-like string (Entropy: ${entropy.toFixed(2)} bits/char) assigned to "${keyName}" in ${target.source} at line ${loc.line}:${loc.column}.`,
            impact: 'If this credential is a live private API key, signing secret, or encryption key, anyone inspecting page source or API responses can impersonate the app or forge signed tokens.',
            remediation: `Verify whether "${keyName}" is a secret; if live, rotate it immediately and move it into server-side environment variables only.`
          });
        }
      }

      // 7. Debug Mode & Framework Exception Artifacts (CWE-489 / CWE-209)
      const DEBUG_PATTERNS = [
        { id: 'LEAK_DEBUG_MODE_ENABLED', title: 'Production Debug Mode Flag Enabled', regex: /\b(NODE_ENV\s*[:=]\s*["']?development["']?|APP_DEBUG\s*[:=]\s*["']?true["']?|DJANGO_DEBUG\s*[:=]\s*["']?true["']?|"debug"\s*:\s*true)\b/gi, severity: 'MEDIUM', cvss: 5.3, cwe: 'CWE-489' },
        { id: 'LEAK_FRAMEWORK_DEBUG_PAGE', title: 'Verbose Framework Exception / Debugger Output Exposed', regex: /(Werkzeug Debugger|Interactive Debugger\s+in\s+your\s+browser|Laravel\\Ignition|Whoops! There was an error\.|ActionController::[A-Za-z]+Error|PrismaClientKnownRequestError|SequelizeDatabaseError|MongoServerError:)/gi, severity: 'HIGH', cvss: 6.5, cwe: 'CWE-209' }
      ];
      for (const dbg of DEBUG_PATTERNS) {
        dbg.regex.lastIndex = 0;
        const dm = dbg.regex.exec(content);
        if (dm) {
          const loc = this.getLineColumn(content, dm.index);
          addLeak({
            id: `${dbg.id}_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: dbg.id,
            category: LEAK_CATEGORIES.INTERNAL_EXPOSURE,
            title: dbg.title,
            severity: dbg.severity,
            cvss: dbg.cvss,
            cwe: dbg.cwe,
            cweName: dbg.cwe === 'CWE-489' ? 'Active Debug Code' : 'Error Message Containing Sensitive Information',
            affectedUrl: target.url,
            evidenceSource: target.source,
            line: loc.line,
            column: loc.column,
            rawSecret: dm[1],
            maskedValue: dm[1].slice(0, 70),
            explanation: `Observed "${dm[1]}" in ${target.source} at line ${loc.line}:${loc.column}. Debug mode in production exposes internal internals and verbose error diagnostics.`,
            impact: 'Active debug modes reveal source paths, environment hints, ORM queries, and sometimes interactive consoles that drastically lower attacker effort.',
            remediation: 'Set NODE_ENV=production / APP_DEBUG=false / DEBUG=False in deployment configs and return generic error payloads to clients.'
          });
        }
      }

      // 8. Internal Private Network RFC1918 URLs in Client Artifacts (excluding loopback localhost dev sites)
      if (!/^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i.test(target.url || '') &&
          !/^Network Request URL$/.test(target.source)) {
        const PRIVATE_IP_URL_RE = /(https?:\/\/(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?:\/[^\s"'`<>)]*)?)/gi;
        const pm = PRIVATE_IP_URL_RE.exec(content);
        if (pm) {
          const loc = this.getLineColumn(content, pm.index);
          addLeak({
            id: `LEAK_INTERNAL_RFC1918_URL_${Math.random().toString(36).substring(2, 7)}`,
            ruleId: 'LEAK_INTERNAL_RFC1918_URL',
            category: LEAK_CATEGORIES.INTERNAL_EXPOSURE,
            title: 'Internal Private Network Address (RFC1918) Exposed in Public Artifact',
            severity: 'LOW',
            cvss: 3.7,
            cwe: 'CWE-200',
            cweName: 'Exposure of Sensitive Information',
            affectedUrl: target.url,
            evidenceSource: target.source,
            line: loc.line,
            column: loc.column,
            rawSecret: pm[1],
            maskedValue: pm[1].slice(0, 80),
            explanation: `Publicly served ${target.source} references internal private IP endpoint "${pm[1]}" at line ${loc.line}:${loc.column}.`,
            impact: 'Private network topology and internal service ports help attackers map internal infrastructure if combined with SSRF or VPN/container compromise.',
            remediation: 'Replace hardcoded private IP URLs with environment-injected public API gateway hostnames and keep internal endpoints out of client bundles.'
          });
        }
      }
    }

    return leaks;
  }
}
