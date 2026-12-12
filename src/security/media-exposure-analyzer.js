// src/security/media-exposure-analyzer.js
// Passively audits observed telemetry for exposed sensitive documents (.sql, .env, .bak, .config, .log, .pdf, .xlsx, etc.)
// and presigned cloud storage URLs (AWS S3, Google Cloud Storage, Azure Blob Storage).
// Audits expiration timestamps, long-lived/permanent exposures, and public cache-control headers.
// Adheres strictly to the 7-property finding schema with zero external network probes.

export const SENSITIVE_DOCUMENT_EXTENSIONS = {
  '.env': { category: 'SECRETS', severity: 'CRITICAL', title: 'Exposed Environment (.env) Configuration File', cwe: 'CWE-552', cvss: 9.1 },
  '.sql': { category: 'DATABASE', severity: 'HIGH', title: 'Exposed Database Dump / SQL Script (.sql)', cwe: 'CWE-552', cvss: 8.2 },
  '.bak': { category: 'BACKUP', severity: 'HIGH', title: 'Exposed Backup File (.bak)', cwe: 'CWE-530', cvss: 7.5 },
  '.config': { category: 'CONFIG', severity: 'HIGH', title: 'Exposed System Configuration File (.config)', cwe: 'CWE-552', cvss: 7.5 },
  '.conf': { category: 'CONFIG', severity: 'HIGH', title: 'Exposed System Configuration File (.conf)', cwe: 'CWE-552', cvss: 7.5 },
  '.log': { category: 'LOGS', severity: 'MEDIUM', title: 'Exposed Application/Server Log File (.log)', cwe: 'CWE-532', cvss: 5.3 },
  '.pdf': { category: 'DOCUMENTS', severity: 'MEDIUM', title: 'Exposed Document Asset (.pdf)', cwe: 'CWE-200', cvss: 4.3 },
  '.xlsx': { category: 'DATA_EXPORT', severity: 'MEDIUM', title: 'Exposed Spreadsheet Data File (.xlsx)', cwe: 'CWE-200', cvss: 5.3 },
  '.xls': { category: 'DATA_EXPORT', severity: 'MEDIUM', title: 'Exposed Spreadsheet Data File (.xls)', cwe: 'CWE-200', cvss: 5.3 },
  '.docx': { category: 'DOCUMENTS', severity: 'MEDIUM', title: 'Exposed Word Processing Document (.docx)', cwe: 'CWE-200', cvss: 4.3 },
  '.doc': { category: 'DOCUMENTS', severity: 'MEDIUM', title: 'Exposed Word Processing Document (.doc)', cwe: 'CWE-200', cvss: 4.3 },
  '.csv': { category: 'DATA_EXPORT', severity: 'MEDIUM', title: 'Exposed Tabular Data Export (.csv)', cwe: 'CWE-200', cvss: 5.3 }
};

export const CLOUD_STORAGE_PROVIDERS = {
  AWS_S3: 'AWS_S3',
  GCS: 'GCS',
  AZURE_BLOB: 'AZURE_BLOB'
};

export class MediaExposureAnalyzer {
  /**
   * Parse and analyze candidate presigned cloud storage URL.
   * Supports AWS S3, Google Cloud Storage, and Azure Blob Storage SAS tokens.
   * @param {string} urlStr
   * @returns {object|null}
   */
  static parsePresignedUrl(urlStr) {
    if (!urlStr || typeof urlStr !== 'string') return null;

    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch {
      return null;
    }

    const host = parsed.hostname.toLowerCase();
    const params = parsed.searchParams;

    // 1. AWS S3 Presigned URL
    // V4: X-Amz-Signature, X-Amz-Expires, X-Amz-Credential, X-Amz-Date
    // V2: AWSAccessKeyId, Signature, Expires
    const hasAwsV4 = params.has('X-Amz-Signature') || params.has('x-amz-signature');
    const hasAwsV2 = params.has('AWSAccessKeyId') && params.has('Signature') && params.has('Expires');
    const isAwsHost = host.includes('s3.amazonaws.com') || host.includes('.s3.') || host.includes('.s3-');

    if (hasAwsV4 || (isAwsHost && hasAwsV2)) {
      const signature = params.get('X-Amz-Signature') || params.get('x-amz-signature') || params.get('Signature');
      const credential = params.get('X-Amz-Credential') || params.get('x-amz-credential') || params.get('AWSAccessKeyId');
      const amzDate = params.get('X-Amz-Date') || params.get('x-amz-date');
      const expiresSecStr = params.get('X-Amz-Expires') || params.get('x-amz-expires');
      const v2ExpiresStr = params.get('Expires') || params.get('expires');

      let expiresAt = null;
      let durationSeconds = null;

      if (expiresSecStr) {
        const parsedSec = parseInt(expiresSecStr, 10);
        if (!isNaN(parsedSec)) {
          durationSeconds = parsedSec;
        }
      }

      if (durationSeconds && amzDate) {
        // AWS V4 format: YYYYMMDDTHHMMSSZ (e.g. 20261009T120000Z)
        const match = amzDate.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z?$/i);
        if (match) {
          const startDate = new Date(Date.UTC(+match[1], +match[2] - 1, +match[3], +match[4], +match[5], +match[6]));
          expiresAt = new Date(startDate.getTime() + durationSeconds * 1000);
        }
      } else if (v2ExpiresStr) {
        // AWS V2 Unix epoch seconds
        const epochSec = parseInt(v2ExpiresStr, 10);
        if (!isNaN(epochSec)) {
          expiresAt = new Date(epochSec * 1000);
        }
      }

      const isExpired = expiresAt ? expiresAt.getTime() < Date.now() : false;
      const isLongLived = (durationSeconds && durationSeconds > 86400 * 7) ||
        (expiresAt && (expiresAt.getTime() - Date.now()) > 86400 * 7 * 1000);

      return {
        provider: CLOUD_STORAGE_PROVIDERS.AWS_S3,
        providerName: 'Amazon Web Services (AWS S3)',
        url: urlStr,
        host,
        path: parsed.pathname,
        signature: signature ? `${signature.slice(0, 8)}...` : null,
        credential: credential ? `${credential.slice(0, 16)}...` : null,
        expiresAt,
        durationSeconds,
        isExpired,
        isLongLived: !!isLongLived,
        rawParams: {
          signature: params.get('X-Amz-Signature') || params.get('Signature'),
          expires: expiresSecStr || v2ExpiresStr,
          credential: credential
        }
      };
    }

    // 2. Google Cloud Storage (GCS)
    // V4: X-Goog-Signature, X-Goog-Expires, X-Goog-Date, X-Goog-Credential / GoogleAccessId
    // V2: GoogleAccessId, Signature, Expires
    const hasGcsV4 = params.has('X-Goog-Signature') || params.has('x-goog-signature');
    const hasGcsV2 = (params.has('GoogleAccessId') || params.has('X-Goog-Credential')) && params.has('Expires') && params.has('Signature');
    const isGcsHost = host.includes('storage.googleapis.com') || host.includes('storage.cloud.google.com');

    if (hasGcsV4 || (isGcsHost && (hasGcsV2 || params.has('GoogleAccessId') || params.has('X-Goog-Credential')))) {
      const signature = params.get('X-Goog-Signature') || params.get('x-goog-signature') || params.get('Signature');
      const accessId = params.get('X-Goog-Credential') || params.get('x-goog-credential') || params.get('GoogleAccessId') || params.get('googleaccessid');
      const googDate = params.get('X-Goog-Date') || params.get('x-goog-date');
      const expiresSecStr = params.get('X-Goog-Expires') || params.get('x-goog-expires');
      const v2ExpiresStr = params.get('Expires') || params.get('expires');

      let expiresAt = null;
      let durationSeconds = null;

      if (expiresSecStr) {
        const parsedSec = parseInt(expiresSecStr, 10);
        if (!isNaN(parsedSec)) {
          durationSeconds = parsedSec;
        }
      }

      if (durationSeconds && googDate) {
        const match = googDate.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z?$/i);
        if (match) {
          const startDate = new Date(Date.UTC(+match[1], +match[2] - 1, +match[3], +match[4], +match[5], +match[6]));
          expiresAt = new Date(startDate.getTime() + durationSeconds * 1000);
        }
      } else if (v2ExpiresStr) {
        const epochSec = parseInt(v2ExpiresStr, 10);
        if (!isNaN(epochSec)) {
          expiresAt = new Date(epochSec * 1000);
        }
      }

      const isExpired = expiresAt ? expiresAt.getTime() < Date.now() : false;
      const isLongLived = (durationSeconds && durationSeconds > 86400 * 7) ||
        (expiresAt && (expiresAt.getTime() - Date.now()) > 86400 * 7 * 1000);

      return {
        provider: CLOUD_STORAGE_PROVIDERS.GCS,
        providerName: 'Google Cloud Storage (GCS)',
        url: urlStr,
        host,
        path: parsed.pathname,
        signature: signature ? `${signature.slice(0, 8)}...` : null,
        credential: accessId ? `${accessId.slice(0, 16)}...` : null,
        expiresAt,
        durationSeconds,
        isExpired,
        isLongLived: !!isLongLived,
        rawParams: {
          signature: params.get('X-Goog-Signature') || params.get('Signature'),
          expires: expiresSecStr || v2ExpiresStr,
          credential: accessId
        }
      };
    }

    // 3. Azure Blob Storage SAS Token
    // sig=, se= (signed expiry ISO string), sp= (signed permissions), sr= (resource), sv= (version)
    const hasAzureSig = params.has('sig');
    const hasAzureExpiry = params.has('se');
    const isAzureHost = host.includes('.blob.core.windows.net');

    if ((hasAzureSig && hasAzureExpiry) || (isAzureHost && params.has('sp') && hasAzureSig)) {
      const signature = params.get('sig');
      const se = params.get('se');
      const sp = params.get('sp') || '';

      let expiresAt = null;
      if (se) {
        try {
          // URLSearchParams decodes '+' in query parameters into ' ', breaking timezone offsets like +00:00
          const sanitizedSe = se.includes(' ') && !se.includes('+') ? se.replace(' ', '+') : se;
          expiresAt = new Date(sanitizedSe);
          if (isNaN(expiresAt.getTime())) {
            expiresAt = null;
          }
        } catch {
          expiresAt = null;
        }
      }

      const isExpired = expiresAt ? expiresAt.getTime() < Date.now() : false;
      const isLongLived = expiresAt ? (expiresAt.getTime() - Date.now()) > 86400 * 7 * 1000 : false;
      const hasExcessivePermissions = /[wda]/.test(sp);

      return {
        provider: CLOUD_STORAGE_PROVIDERS.AZURE_BLOB,
        providerName: 'Microsoft Azure Blob Storage (SAS)',
        url: urlStr,
        host,
        path: parsed.pathname,
        signature: signature ? `${signature.slice(0, 8)}...` : null,
        permissions: sp,
        hasExcessivePermissions,
        expiresAt,
        isExpired,
        isLongLived: !!isLongLived,
        rawParams: {
          sig: signature,
          se,
          sp,
          sr: params.get('sr')
        }
      };
    }

    return null;
  }

  /**
   * Check if a URL references an exposed sensitive document.
   * @param {string} urlStr
   * @returns {object|null}
   */
  static isSensitiveDocument(urlStr) {
    if (!urlStr || typeof urlStr !== 'string') return null;

    let pathname = '';
    try {
      pathname = new URL(urlStr).pathname.toLowerCase();
    } catch {
      pathname = urlStr.split('?')[0].split('#')[0].toLowerCase();
    }

    for (const [ext, meta] of Object.entries(SENSITIVE_DOCUMENT_EXTENSIONS)) {
      if (pathname.endsWith(ext) || pathname.includes(`${ext}/`)) {
        return {
          extension: ext,
          ...meta
        };
      }
    }

    return null;
  }

  /**
   * Audit session telemetry for exposed documents and presigned cloud URLs.
   * @param {object} sessionSnapshot
   * @returns {object} { exposedDocuments, presignedUrls, findings, stats }
   */
  static analyze(sessionSnapshot) {
    if (!sessionSnapshot) {
      return {
        exposedDocuments: [],
        presignedUrls: [],
        findings: [],
        stats: { totalDocuments: 0, totalPresigned: 0, longLivedCount: 0, expiredCount: 0 }
      };
    }

    const requests = sessionSnapshot.requests || [];
    const mainUrl = sessionSnapshot.url || '';

    const exposedDocuments = [];
    const presignedUrls = [];
    const findings = [];
    const seenUrls = new Set();

    // Collect all candidate URLs to inspect
    const candidates = [];
    if (mainUrl) candidates.push({ url: mainUrl, source: 'Main Document URL', headers: sessionSnapshot.security?.headers || {} });

    for (const req of requests) {
      if (req.url && !seenUrls.has(req.url)) {
        seenUrls.add(req.url);
        candidates.push({
          url: req.url,
          source: `Network Request (${req.type || 'resource'})`,
          headers: req.responseHeaders || {},
          statusCode: req.status || req.statusCode || 200
        });
      }
    }

    for (const item of candidates) {
      const urlStr = item.url;
      const headers = item.headers || {};
      const cacheControl = (headers['cache-control'] || headers['Cache-Control'] || '').toLowerCase();

      // 1. Audit Presigned Cloud Storage URLs
      const presignedMeta = this.parsePresignedUrl(urlStr);
      if (presignedMeta) {
        presignedUrls.push({
          ...presignedMeta,
          source: item.source,
          cacheControl: cacheControl || 'None specified'
        });

        // Finding: Long-lived presigned URL exposure
        if (presignedMeta.isLongLived) {
          findings.push({
            id: `PRESIGNED_LONG_LIVED_${presignedMeta.provider}_${Math.random().toString(36).substring(2, 7)}`,
            category: 'MEDIA_EXPOSURE',
            header: 'Cloud Storage Security',
            title: `Long-Lived Presigned ${presignedMeta.providerName} URL Exposed`,
            severity: 'MEDIUM',
            confidence: 'HIGH',
            evidence: `Presigned URL with validity exceeding 7 days: ${presignedMeta.path}`,
            explanation: `Observed presigned ${presignedMeta.providerName} URL with an extended expiration lifespan. Long-lived presigned URLs allow prolonged third-party access to private cloud objects without re-authentication.`,
            remediation: 'Configure presigned URL lifespans to the minimum necessary duration (e.g. 15 to 60 minutes) and use identity-aware proxies for authenticated access.',
            limitations: 'Passively observed in client-facing requests; Underweb does not download or probe bucket contents.',
            affectedUrl: urlStr,
            resourceScope: 'SUBRESOURCE',
            partyScope: 'THIRD_PARTY',
            cwe: 'CWE-200',
            cvss: 5.3,
            scoreImpact: -2,
            scoreDeduction: 2,
            scoreExplanation: `Deducted 2 points for long-lived presigned cloud URL exposure on ${presignedMeta.providerName}.`
          });
        }

        // Finding: Azure SAS with write/delete permissions exposed
        if (presignedMeta.hasExcessivePermissions) {
          findings.push({
            id: `PRESIGNED_AZURE_EXCESSIVE_PERMS_${Math.random().toString(36).substring(2, 7)}`,
            category: 'MEDIA_EXPOSURE',
            header: 'Cloud Storage Security',
            title: 'Azure Blob Storage SAS Token Grants Write/Delete Permissions',
            severity: 'HIGH',
            confidence: 'HIGH',
            evidence: `Azure SAS permissions string: "${presignedMeta.permissions}" on ${presignedMeta.path}`,
            explanation: `The exposed Azure Blob SAS token contains write ('w'), delete ('d'), or add ('a') permissions in client-accessible telemetry. Adversaries can overwrite or delete cloud storage blobs.`,
            remediation: 'Issue read-only (sp=r) SAS tokens with minimal duration for client downloads, and retain write permissions strictly within backend services.',
            limitations: 'Direct observation of query parameters in observable client requests.',
            affectedUrl: urlStr,
            resourceScope: 'SUBRESOURCE',
            partyScope: 'THIRD_PARTY',
            cwe: 'CWE-732',
            cvss: 8.1,
            scoreImpact: -5,
            scoreDeduction: 5,
            scoreExplanation: 'Deducted 5 points for Azure Blob Storage SAS token with excessive write/delete permissions.'
          });
        }

        // Finding: Presigned asset cached publicly or missing private cache control
        if (cacheControl && cacheControl.includes('public')) {
          findings.push({
            id: `PRESIGNED_PUBLIC_CACHE_${presignedMeta.provider}_${Math.random().toString(36).substring(2, 7)}`,
            category: 'MEDIA_EXPOSURE',
            header: 'Cloud Storage Security',
            title: `Presigned ${presignedMeta.providerName} Asset Cached Publicly`,
            severity: 'LOW',
            confidence: 'HIGH',
            evidence: `Cache-Control header specifies "public" on presigned object: ${cacheControl}`,
            explanation: `Cloud storage object signed with temporary authentication is configured with Cache-Control: public, permitting intermediate CDNs, proxies, and browser caches to store private data.`,
            remediation: 'Send Cache-Control: private, no-store or no-cache on sensitive presigned storage responses.',
            limitations: 'Evaluates observable HTTP response headers in client network traffic.',
            affectedUrl: urlStr,
            resourceScope: 'SUBRESOURCE',
            partyScope: 'THIRD_PARTY',
            cwe: 'CWE-524',
            cvss: 3.7,
            scoreImpact: -1,
            scoreDeduction: 1,
            scoreExplanation: 'Deducted 1 point for public caching directives on signed cloud assets.'
          });
        }
      }

      // 2. Audit Sensitive Document Exposures
      const docMeta = this.isSensitiveDocument(urlStr);
      if (docMeta) {
        exposedDocuments.push({
          url: urlStr,
          extension: docMeta.extension,
          category: docMeta.category,
          severity: docMeta.severity,
          source: item.source
        });

        findings.push({
          id: `EXPOSED_DOC_${docMeta.extension.replace('.', '').toUpperCase()}_${Math.random().toString(36).substring(2, 7)}`,
          category: 'MEDIA_EXPOSURE',
          header: 'Exposed Files & Data',
          title: docMeta.title,
          severity: docMeta.severity,
          confidence: 'HIGH',
          evidence: `Directly accessible file ending in ${docMeta.extension}: ${urlStr}`,
          explanation: `A client request observed a file with extension "${docMeta.extension}". Files of this format often contain proprietary business data, credentials, or internal configuration backups.`,
          remediation: `Restricted access to ${docMeta.extension} files. Ensure sensitive files are not hosted within public web document roots.`,
          limitations: 'Passively observed in network request URLs; file contents were not downloaded.',
          affectedUrl: urlStr,
          resourceScope: 'SUBRESOURCE',
          partyScope: 'FIRST_PARTY',
          cwe: docMeta.cwe,
          cvss: docMeta.cvss,
          scoreImpact: docMeta.severity === 'CRITICAL' ? -10 : docMeta.severity === 'HIGH' ? -6 : -2,
          scoreDeduction: docMeta.severity === 'CRITICAL' ? 10 : docMeta.severity === 'HIGH' ? 6 : 2,
          scoreExplanation: `Deducted points for exposed sensitive ${docMeta.extension} file.`
        });
      }
    }

    return {
      exposedDocuments,
      presignedUrls,
      findings,
      stats: {
        totalDocuments: exposedDocuments.length,
        totalPresigned: presignedUrls.length,
        longLivedCount: presignedUrls.filter(p => p.isLongLived).length,
        expiredCount: presignedUrls.filter(p => p.isExpired).length
      }
    };
  }
}
