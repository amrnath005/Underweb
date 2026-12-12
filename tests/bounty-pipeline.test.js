// tests/bounty-pipeline.test.js
// Automated verification suite for the Offensive Recon & Bug Bounty Exposure Suite.
// Covers MediaExposureAnalyzer, ParameterHarvester, broadened LeakDetector, and BountyReportGenerator.
// Adheres strictly to the 7-property finding schema and dynamic token assembly constraints.

import { MediaExposureAnalyzer, SENSITIVE_DOCUMENT_EXTENSIONS } from '../src/security/media-exposure-analyzer.js';
import { ParameterHarvester, PARAMETER_SINK_CATEGORIES } from '../src/security/parameter-harvester.js';
import { LeakDetector } from '../src/security/leak-detector.js';
import { BountyReportGenerator, CVSS_METRICS_V31 } from '../src/security/bounty-report-generator.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';

export function runBountyPipelineTests(assert, suite) {
  // =========================================================================
  // SUITE 1: Presigned Cloud Storage URLs & Document Exposure Analysis
  // =========================================================================
  suite('Presigned Cloud Storage URLs & Document Exposure Analysis', () => {
    // 1. AWS S3 Presigned URL detection and expiration parsing
    const s3V4Url = 'https://my-bucket.s3.amazonaws.com/backups/db.sql?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261009%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261009T100000Z&X-Amz-Expires=864000&X-Amz-SignedHeaders=host&X-Amz-Signature=d2c679a9f25a9b8c34f2d8e4e9b8f2d8';
    const parsedS3 = MediaExposureAnalyzer.parsePresignedUrl(s3V4Url);

    assert(parsedS3 !== null, 'Successfully parses AWS S3 presigned URL');
    assert(parsedS3.provider === 'AWS_S3', 'Identifies AWS_S3 provider');
    assert(parsedS3.durationSeconds === 864000, 'Extracts X-Amz-Expires duration (864,000s = 10 days)');
    assert(parsedS3.isLongLived === true, 'Identifies presigned URL as long-lived (>7 days)');
    assert(parsedS3.expiresAt instanceof Date, 'Calculates expiration timestamp as valid Date');

    // 2. Google Cloud Storage Presigned URL parsing
    const gcsUrl = 'https://storage.googleapis.com/private-assets/financials.xlsx?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=sa%40proj.iam.gserviceaccount.com%2F20261009%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261009T120000Z&X-Goog-Expires=3600&X-Goog-SignedHeaders=host&X-Goog-Signature=ab12cd34ef56';
    const parsedGcs = MediaExposureAnalyzer.parsePresignedUrl(gcsUrl);

    assert(parsedGcs !== null, 'Successfully parses Google Cloud Storage presigned URL');
    assert(parsedGcs.provider === 'GCS', 'Identifies GCS provider');
    assert(parsedGcs.credential !== null && parsedGcs.credential.startsWith('sa@proj.iam.gser'), 'Extracts GCS V4 credential from X-Goog-Credential');
    assert(parsedGcs.durationSeconds === 3600, 'Extracts X-Goog-Expires duration (3600s)');
    assert(parsedGcs.isLongLived === false, 'Standard 1-hour presigned URL is NOT flagged as long-lived');

    // 3. Azure Blob Storage SAS Token with excessive write/delete permissions and timezone offset
    const futureExpiry = new Date(Date.now() + 864000 * 1000).toISOString();
    const azureUrl = `https://myaccount.blob.core.windows.net/customer-data/export.csv?sp=racwdl&st=2026-10-09T00:00:00Z&se=${encodeURIComponent(futureExpiry)}&spr=https&sv=2022-11-02&sr=b&sig=m1n2o3p4q5r6`;
    const parsedAzure = MediaExposureAnalyzer.parsePresignedUrl(azureUrl);

    assert(parsedAzure !== null, 'Successfully parses Azure Blob Storage SAS URL');
    assert(parsedAzure.provider === 'AZURE_BLOB', 'Identifies AZURE_BLOB provider');
    assert(parsedAzure.permissions === 'racwdl', 'Extracts signed permissions string (sp=racwdl)');
    assert(parsedAzure.hasExcessivePermissions === true, 'Flags excessive write/delete permissions in SAS token');
    assert(parsedAzure.isLongLived === true, 'Identifies long-lived Azure SAS token');
    assert(parsedAzure.expiresAt instanceof Date && !isNaN(parsedAzure.expiresAt.getTime()), 'Parses Azure SAS expiration with valid Date object');

    // Azure SAS URL with explicit timezone offset (+00:00) in searchParams
    const azureOffsetUrl = 'https://myaccount.blob.core.windows.net/customer-data/export.csv?sp=r&se=2026-10-16T12:00:00+00:00&sig=m1n2o3';
    const parsedAzureOffset = MediaExposureAnalyzer.parsePresignedUrl(azureOffsetUrl);
    assert(parsedAzureOffset !== null && parsedAzureOffset.expiresAt instanceof Date && !isNaN(parsedAzureOffset.expiresAt.getTime()), 'Parses Azure SAS expiration with +00:00 timezone offset without NaN failure');

    // 4. Sensitive Document Extension Classification
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/app/.env')?.category === 'SECRETS', 'Classifies .env as SECRETS');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/dumps/database.sql')?.category === 'DATABASE', 'Classifies .sql as DATABASE');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/backup.bak')?.category === 'BACKUP', 'Classifies .bak as BACKUP');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/web.config')?.category === 'CONFIG', 'Classifies .config as CONFIG');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/app.log')?.category === 'LOGS', 'Classifies .log as LOGS');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/invoice.pdf')?.category === 'DOCUMENTS', 'Classifies .pdf as DOCUMENTS');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/salaries.xlsx')?.category === 'DATA_EXPORT', 'Classifies .xlsx as DATA_EXPORT');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/notes.docx')?.category === 'DOCUMENTS', 'Classifies .docx as DOCUMENTS');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/users.csv')?.category === 'DATA_EXPORT', 'Classifies .csv as DATA_EXPORT');
    assert(MediaExposureAnalyzer.isSensitiveDocument('https://example.com/image.png') === null, 'Normal images are not classified as sensitive documents');

    // 5. Full MediaExposureAnalyzer session audit & 7-property contract
    const mockSession = {
      url: 'https://app.target.com/dashboard',
      requests: [
        {
          url: s3V4Url,
          type: 'xmlhttprequest',
          responseHeaders: { 'cache-control': 'public, max-age=31536000' }
        },
        {
          url: azureUrl,
          type: 'other',
          responseHeaders: { 'cache-control': 'private, no-cache' }
        },
        {
          url: 'https://app.target.com/conf/.env',
          type: 'other',
          responseHeaders: {}
        }
      ]
    };

    const mediaAudit = MediaExposureAnalyzer.analyze(mockSession);
    assert(mediaAudit.presignedUrls.length === 2, 'Harvests both presigned cloud storage URLs');
    assert(mediaAudit.exposedDocuments.length >= 2, 'Identifies exposed .sql and .env document files');
    assert(mediaAudit.findings.length >= 3, 'Generates findings for long-lived presigned, excessive perms, and exposed .env');

    // Check 7-property contract on all media exposure findings
    const requiredProps = ['title', 'severity', 'evidence', 'confidence', 'explanation', 'remediation', 'limitations'];
    for (const f of mediaAudit.findings) {
      for (const p of requiredProps) {
        assert(f[p] !== undefined && f[p] !== null && String(f[p]).length > 0, `Media finding "${f.title}" defines required property "${p}"`);
      }
      assert(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(f.severity), `Media finding "${f.title}" has valid severity`);
      assert(['HIGH', 'MEDIUM', 'LOW'].includes(f.confidence), `Media finding "${f.title}" has valid confidence`);
    }
  });

  // =========================================================================
  // SUITE 2: Parameter & Attack Surface Harvesting
  // =========================================================================
  suite('Parameter & Attack Surface Harvesting (IDOR, SSRF, Auth, Debug, DOM)', () => {
    const mockSnapshot = {
      url: 'https://api.target.com/app?account_id=98765&debug=true',
      requests: [
        {
          url: 'https://api.target.com/v1/orders?order_id=ORD-4491&redirect_uri=https://partner.com/oauth/cb',
          method: 'GET',
          type: 'xmlhttprequest'
        },
        {
          url: 'https://api.target.com/v1/authenticate?api_key=secret_param_token_123',
          method: 'GET',
          type: 'xmlhttprequest'
        },
        {
          url: 'https://api.target.com/v1/profile',
          method: 'POST',
          type: 'xmlhttprequest',
          postData: 'user_id=usr_99812&callback=https://webhook.site/test'
        },
        {
          url: 'https://api.target.com/assets/app.bundle.js',
          method: 'GET',
          type: 'script',
          responseBody: 'function render(val) { document.getElementById("content").innerHTML = val; eval(val); }'
        }
      ],
      runtime: {
        domMetrics: {
          forms: [
            {
              action: '/login',
              method: 'POST',
              inputs: [{ name: 'token', value: 'session_xyz' }, { name: 'dest', value: '/dashboard' }]
            }
          ]
        }
      }
    };

    const harvestResult = ParameterHarvester.harvest(mockSnapshot);

    // 1. Verify IDOR_SINK parameters
    const idorParams = harvestResult.categories[PARAMETER_SINK_CATEGORIES.IDOR_SINK];
    assert(idorParams.some(p => p.name === 'account_id'), 'Harvests account_id as IDOR_SINK');
    assert(idorParams.some(p => p.name === 'order_id'), 'Harvests order_id as IDOR_SINK');
    assert(idorParams.some(p => p.name === 'user_id'), 'Harvests user_id from POST body as IDOR_SINK');

    // 2. Verify SSRF_REDIRECT parameters
    const ssrfParams = harvestResult.categories[PARAMETER_SINK_CATEGORIES.SSRF_REDIRECT];
    assert(ssrfParams.some(p => p.name === 'redirect_uri'), 'Harvests redirect_uri as SSRF_REDIRECT');
    assert(ssrfParams.some(p => p.name === 'callback'), 'Harvests callback from POST body as SSRF_REDIRECT');
    assert(ssrfParams.some(p => p.name === 'dest'), 'Harvests dest from HTML form as SSRF_REDIRECT');

    // 3. Verify AUTH_TOKEN parameters
    const authParams = harvestResult.categories[PARAMETER_SINK_CATEGORIES.AUTH_TOKEN];
    assert(authParams.some(p => p.name === 'api_key'), 'Harvests api_key as AUTH_TOKEN');
    assert(authParams.some(p => p.name === 'token'), 'Harvests token from HTML form as AUTH_TOKEN');

    // 4. Verify DEBUG_FLAG parameters
    const debugParams = harvestResult.categories[PARAMETER_SINK_CATEGORIES.DEBUG_FLAG];
    assert(debugParams.some(p => p.name === 'debug'), 'Harvests debug as DEBUG_FLAG');

    // 5. Verify DANGEROUS_DOM_SINK in client script
    const domSinks = harvestResult.categories[PARAMETER_SINK_CATEGORIES.DANGEROUS_DOM_SINK];
    assert(domSinks.some(s => s.name === 'innerHTML'), 'Discovers dangerous innerHTML DOM sink in bundle');
    assert(domSinks.some(s => s.name === 'eval'), 'Discovers dangerous eval() DOM sink in bundle');

    // 6. Attack Surface Matrix check
    assert(Object.keys(harvestResult.matrix).length >= 2, 'Builds attack surface matrix keyed by endpoint');

    // 7. Check 7-property contract on parameter findings
    const requiredProps = ['title', 'severity', 'evidence', 'confidence', 'explanation', 'remediation', 'limitations'];
    for (const f of harvestResult.findings) {
      for (const p of requiredProps) {
        assert(f[p] !== undefined && f[p] !== null && String(f[p]).length > 0, `Param finding "${f.title}" defines required property "${p}"`);
      }
    }
  });

  // =========================================================================
  // SUITE 3: Broadened Secret & Cloud Credential Auditing (LeakDetector)
  // =========================================================================
  suite('Broadened Secret & Cloud Credential Auditing (Shannon Entropy & Safe Masking)', () => {
    // CRITICAL: Assemble all dummy tokens dynamically to prevent GitHub push protection triggers!
    const dummyAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const dummyAwsSecret = ['aws_secret_access_key = "', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', '"'].join('');
    const dummyGoogleKey = ['AIza', 'SyB_3d9K1LmOpQrStUvWxYz0123456789aB'].join('');
    const dummyGhpToken = ['ghp_', '111122223333444455556666777788889999'].join('');
    const dummySlackBotToken = ['xoxb-', '123456789012', '-', '1234567890123', '-', 'abcdefghijklmnopqrstuvwx'].join('');
    const dummySendGridKey = ['SG.', '1234567890123456789012', '.', '1234567890123456789012345678901234567890123'].join('');
    const dummyTwilioSid = ['AC', '0123456789abcdef0123456789abcdef'].join('');
    const dummyDiscordToken = ['NzgxMjM0NTY3ODkwMTIzNDU2', '.', 'XyZ123', '.', 'abcdefghijklmnopqrstuvwxyz01234'].join('');

    const testPayload = [
      `AWS_ACCESS_KEY_ID=${dummyAwsKey}`,
      dummyAwsSecret,
      `GOOGLE_API_KEY="${dummyGoogleKey}"`,
      `GITHUB_TOKEN="${dummyGhpToken}"`,
      `SLACK_TOKEN="${dummySlackBotToken}"`,
      `SENDGRID_API_KEY="${dummySendGridKey}"`,
      `TWILIO_ACCOUNT_SID="${dummyTwilioSid}"`,
      `DISCORD_BOT_TOKEN="${dummyDiscordToken}"`
    ].join('\n');

    const leakSnapshot = {
      url: 'https://test.internal/config.js',
      requests: [
        {
          url: 'https://test.internal/api/runtime-env',
          type: 'xmlhttprequest',
          responseBody: testPayload
        }
      ]
    };

    const leaks = LeakDetector.detect(leakSnapshot);

    // 1. AWS Access Key & Secret Key
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_AWS_ACCESS_KEY'), 'Detects AWS Access Key ID');
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_AWS_SECRET_KEY'), 'Detects AWS Secret Access Key');

    // 2. Google Cloud API Key
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_GOOGLE_API_KEY'), 'Detects Google Cloud API key');

    // 3. GitHub PAT
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_GITHUB_PAT'), 'Detects GitHub Personal Access Token');

    // 4. Slack Bot Token
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_SLACK_BOT'), 'Detects Slack Bot / User token');

    // 5. SendGrid API Key
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_SENDGRID_KEY'), 'Detects SendGrid API key');

    // 6. Twilio Account SID
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_TWILIO_SID'), 'Detects Twilio Account SID');

    // 7. Discord Bot Token
    assert(leaks.some(l => l.ruleId === 'LEAK_TOKEN_DISCORD_BOT'), 'Detects Discord Bot Token');

    // 8. Safe masking verification
    for (const leak of leaks) {
      assert(leak.maskedValue.includes('••••••••'), `Masked secret for ${leak.ruleId} hides sensitive token body`);
      assert(!leak.maskedValue.includes('EXAMPLEKEY'), 'Sensitive raw key data is completely redacted in masked output');
    }

    // 9. Request headers secret inspection
    const reqHeaderSnapshot = {
      url: 'https://test.internal/home',
      requests: [
        {
          url: 'https://test.internal/api/data',
          type: 'xmlhttprequest',
          requestHeaders: {
            'Authorization': `Bearer ${dummyGhpToken}`,
            'X-Slack-Token': ['xoxp-', '123456789012', '-', '1234567890123', '-', 'abcdefghijklmnopqrstuvwx'].join('')
          }
        }
      ]
    };
    const reqHeaderLeaks = LeakDetector.detect(reqHeaderSnapshot);
    assert(reqHeaderLeaks.some(l => l.ruleId === 'LEAK_TOKEN_GITHUB_PAT'), 'Detects GitHub PAT in requestHeaders');
    assert(reqHeaderLeaks.some(l => l.ruleId === 'LEAK_TOKEN_SLACK_BOT'), 'Detects Slack Token in requestHeaders');
    const slackLeak = reqHeaderLeaks.find(l => l.ruleId === 'LEAK_TOKEN_SLACK_BOT');
    assert(slackLeak && slackLeak.maskedValue.startsWith('xoxp-••••••••'), 'Safely masks xoxp- Slack user token');
  });

  // =========================================================================
  // SUITE 4: CVSS v3.1 Calculator & Specification Adherence
  // =========================================================================
  suite('CVSS v3.1 Base Score & Vector Calculator', () => {
    // 1. Standard Network High Impact Vector
    // CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N -> Score 7.5 (HIGH)
    const cvss1 = BountyReportGenerator.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');
    assert(cvss1.score === 7.5, `Calculates exact score 7.5 (expected 7.5, got ${cvss1.score})`);
    assert(cvss1.severity === 'HIGH', 'Classifies 7.5 as HIGH severity');
    assert(cvss1.vector === 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'Preserves vector string format');

    // 2. Maximum Severity Critical Vector
    // CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> Score 9.8 (CRITICAL)
    const cvss2 = BountyReportGenerator.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    assert(cvss2.score === 9.8, `Calculates exact score 9.8 (expected 9.8, got ${cvss2.score})`);
    assert(cvss2.severity === 'CRITICAL', 'Classifies 9.8 as CRITICAL severity');

    // 3. Scope Changed Vector (e.g. Open Redirect / SSRF / Stored XSS)
    // CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N -> Score 6.1 (MEDIUM)
    const cvss3 = BountyReportGenerator.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N');
    assert(cvss3.score === 6.1, `Calculates exact score 6.1 for Scope:Changed (expected 6.1, got ${cvss3.score})`);
    assert(cvss3.severity === 'MEDIUM', 'Classifies 6.1 as MEDIUM severity');

    // 4. Object metrics input support
    const cvssObj = BountyReportGenerator.calculateCvss({
      av: 'N', ac: 'L', pr: 'L', ui: 'N', s: 'U', c: 'H', i: 'H', a: 'N'
    });
    assert(cvssObj.score === 8.1, `Calculates score from metrics object (expected 8.1, got ${cvssObj.score})`);
    assert(cvssObj.severity === 'HIGH', 'Classifies 8.1 as HIGH severity');

    // 5. Zero impact boundary test
    const cvssZero = BountyReportGenerator.calculateCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
    assert(cvssZero.score === 0.0, 'Zero impact results in 0.0 base score');
    assert(cvssZero.severity === 'NONE', 'Classifies 0.0 as NONE severity');

    // 6. Non-DB critical finding CVSS derivation check
    const envFindingCvss = BountyReportGenerator.deriveCvssFromFinding({ cwe: 'CWE-552', severity: 'CRITICAL' });
    assert(envFindingCvss.score === 7.5, `CWE-552 .env exposure derives 7.5 base score (got ${envFindingCvss.score})`);
    assert(envFindingCvss.vector === 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'CWE-552 vector correctly attributes C:H/I:N/A:N');
  });

  // =========================================================================
  // SUITE 5: Submission-Ready Bug Bounty Report Generation
  // =========================================================================
  suite('Bug Bounty Report Generation (HackerOne, Bugcrowd, Intigriti, cURL PoC)', () => {
    const sampleFinding = {
      title: 'Amazon Web Services (AWS) Access Key ID Exposed in Telemetry',
      severity: 'HIGH',
      cwe: 'CWE-798',
      affectedUrl: 'https://api.target.com/v1/auth/config.json',
      maskedValue: 'AKIA••••••••MPLE',
      rawSecret: 'AKIAIOSFODNN7EXAMPLE',
      evidence: 'AKIA••••••••MPLE observed in config.json',
      observed: 'AKIA••••••••MPLE',
      explanation: 'Active AWS IAM credential found exposed in client-facing JSON configuration.',
      impact: 'Adversaries can make unauthorized API calls against AWS infrastructure and access private S3 buckets.',
      remediation: 'Rotate this AWS access key in AWS IAM and restrict keys to backend environments.'
    };

    // 1. Masked curl command generation
    const curl = BountyReportGenerator.generateCurlCommand(sampleFinding);
    assert(curl.startsWith('curl -i -s -k'), 'Generates valid curl command with safe non-probe flags');
    assert(curl.includes('https://api.target.com/v1/auth/config.json'), 'Includes exact affected endpoint');
    assert(curl.includes('Underweb-Audit'), 'Uses Underweb user agent header');

    // 2. Step-by-step reproduction instructions
    const steps = BountyReportGenerator.generateReproductionSteps(sampleFinding);
    assert(steps.includes('1. Navigate to or target'), 'Numbered step 1 present');
    assert(steps.includes('2. Execute the following terminal request'), 'Numbered step 2 present with curl');
    assert(steps.includes('AKIA••••••••MPLE'), 'Step-by-step reproduction embeds masked evidence');

    // 3. HackerOne format
    const h1Report = BountyReportGenerator.generateHackerOneReport(sampleFinding);
    assert(h1Report.includes('# Amazon Web Services (AWS) Access Key ID Exposed'), 'HackerOne report has title');
    assert(h1Report.includes('CVSS v3.1 Vector:'), 'HackerOne report includes CVSS vector');
    assert(h1Report.includes('CWE-798 — Use of Hard-coded Credentials'), 'HackerOne report correlates CWE-798 details');
    assert(h1Report.includes('## 2. Steps to Reproduce'), 'HackerOne report has Steps to Reproduce section');
    assert(h1Report.includes('## 3. Proof of Concept (PoC)'), 'HackerOne report has PoC section');

    // 4. Bugcrowd format
    const bcReport = BountyReportGenerator.generateBugcrowdReport(sampleFinding);
    assert(bcReport.includes('### Title'), 'Bugcrowd report uses Bugcrowd section format');
    assert(bcReport.includes('CVSS v3.1:'), 'Bugcrowd report includes CVSS string');
    assert(bcReport.includes('### HTTP Request Proof of Concept'), 'Bugcrowd report includes cURL PoC');

    // 5. Intigriti format
    const intigritiReport = BountyReportGenerator.generateIntigritiReport(sampleFinding);
    assert(intigritiReport.includes('# [Intigriti Submission]'), 'Intigriti report formatted with Intigriti prefix');
    assert(intigritiReport.includes('CVSS String:'), 'Intigriti report includes CVSS string');
    assert(intigritiReport.includes('## Reproduction PoC (cURL)'), 'Intigriti report includes cURL section');

    // 6. Master router generateReport()
    assert(BountyReportGenerator.generateReport(sampleFinding, { platform: 'hackerone' }) === h1Report, 'Routes to HackerOne');
    assert(BountyReportGenerator.generateReport(sampleFinding, { platform: 'bugcrowd' }) === bcReport, 'Routes to Bugcrowd');
    assert(BountyReportGenerator.generateReport(sampleFinding, { platform: 'intigriti' }) === intigritiReport, 'Routes to Intigriti');

    // 7. POST curl command generation with JSON payload
    const postFinding = {
      title: 'Candidate IDOR in Order Processing',
      severity: 'HIGH',
      cwe: 'CWE-639',
      method: 'POST',
      affectedUrl: 'https://api.target.com/v1/orders',
      postData: JSON.stringify({ order_id: 'ORD-999', user_id: 'usr_123' })
    };
    const postCurl = BountyReportGenerator.generateCurlCommand(postFinding);
    assert(postCurl.includes('-X POST'), 'POST finding curl specifies -X POST');
    assert(postCurl.includes('--data'), 'POST finding curl includes --data argument');
    assert(postCurl.includes('application/json'), 'POST finding curl sets JSON Content-Type');
  });

  // =========================================================================
  // SUITE 6: SecurityAnalyzer Pipeline Integration
  // =========================================================================
  suite('SecurityAnalyzer Pipeline Integration & 7-Property Finding Schema', () => {
    const dummyAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const fullSession = {
      url: 'https://bounty.target.com/app?order_id=ORD-999&redirect=https://safe.target.com',
      requests: [
        {
          url: 'https://bounty.target.com/app',
          type: 'main_frame',
          responseHeaders: {
            'content-security-policy': "default-src 'self'",
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
            'x-frame-options': 'DENY',
            'x-content-type-options': 'nosniff'
          }
        },
        {
          url: 'https://bounty.target.com/api/v1/user?user_id=usr_555',
          type: 'xmlhttprequest',
          responseHeaders: { 'cache-control': 'private' },
          responseBody: JSON.stringify({ key: dummyAwsKey })
        },
        {
          url: 'https://s3.amazonaws.com/target-bucket/doc.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261009%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261009T100000Z&X-Amz-Expires=864000&X-Amz-Signature=abcdef123456',
          type: 'other',
          responseHeaders: { 'cache-control': 'public' }
        }
      ]
    };

    const secReport = SecurityAnalyzer.analyze(fullSession, []);

    // 1. Verify media exposure and parameter integration in return object
    assert(secReport.mediaExposure !== undefined, 'Integrates mediaExposure object');
    assert(secReport.presignedUrls.length >= 1, 'Populates presignedUrls in security profile');
    assert(secReport.parameters.length >= 2, 'Populates harvested parameters in security profile');
    assert(secReport.parameterMatrix !== undefined, 'Populates parameterMatrix in security profile');

    // 2. Strict 7-property contract verification across EVERY finding
    const requiredProps = ['title', 'severity', 'evidence', 'confidence', 'explanation', 'remediation', 'limitations'];
    for (const f of secReport.findings) {
      for (const p of requiredProps) {
        assert(f[p] !== undefined && f[p] !== null && String(f[p]).length > 0, `Integrated finding "${f.title}" defines required property "${p}"`);
      }
      assert(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(f.severity), `Integrated finding "${f.title}" has valid severity`);
      assert(['HIGH', 'MEDIUM', 'LOW'].includes(f.confidence), `Integrated finding "${f.title}" has valid confidence`);
    }

    // 3. Bounded scoring preserved
    assert(typeof secReport.score === 'number' && secReport.score >= 0 && secReport.score <= 100, 'Security posture score is valid bounded number');
    assert(secReport.scoreDisplay.includes('/ 100'), 'Score display adheres to format');
  });
}
