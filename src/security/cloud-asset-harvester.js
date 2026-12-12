// src/security/cloud-asset-harvester.js
// Passive Cloud Storage Bucket, Subdomain & Webhook Asset Harvester.
// Scans observed requests, CSP headers, inline scripts, and fetched JS bundles
// for S3/GCS/Azure/DO cloud buckets, subdomains of the primary apex, and webhook URLs.

import { FindingModel, FINDING_CATEGORIES, SEVERITY_LEVELS, VERIFICATION_STATUS, CONFIDENCE_LEVELS } from './finding-model.js';
import { DomainUtils } from '../utils/domain-utils.js';

const CLOUD_PATTERNS = [
  { provider: 'AWS S3', regex: /https?:\/\/[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:\/[^\s"'`<>]*)?|https?:\/\/s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\/[a-z0-9.-]+/gi },
  { provider: 'Google Cloud Storage', regex: /https?:\/\/storage\.googleapis\.com\/[a-z0-9._-]+(?:\/[^\s"'`<>]*)?/gi },
  { provider: 'Azure Blob Storage', regex: /https?:\/\/[a-z0-9-]+\.blob\.core\.windows\.net(?:\/[^\s"'`<>]*)?/gi },
  { provider: 'DigitalOcean Spaces', regex: /https?:\/\/[a-z0-9.-]+\.[a-z0-9-]+\.digitaloceanspaces\.com(?:\/[^\s"'`<>]*)?/gi }
];

const WEBHOOK_REGEX = /https?:\/\/(?:hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+|discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+)/gi;

export class CloudAssetHarvester {
  /**
   * Passively harvest cloud buckets, subdomains, and webhooks from session telemetry.
   * @param {object} sessionSnapshot
   * @returns {object} { cloudBuckets, subdomains, webhooks, findings, stats }
   */
  static harvest(sessionSnapshot = {}) {
    const findings = [];
    const targetUrl = sessionSnapshot.url || '';
    let primaryApex = sessionSnapshot.primaryApex || '';
    if (!primaryApex && targetUrl) {
      try {
        primaryApex = DomainUtils.getApexDomain(new URL(targetUrl).hostname);
      } catch {}
    }

    const requests = Array.isArray(sessionSnapshot.requests) ? sessionSnapshot.requests : [];
    const runtime = sessionSnapshot.runtime || {};
    const inlineScripts = Array.isArray(runtime.inlineScripts) ? runtime.inlineScripts : [];
    const fetchedScripts = Array.isArray(runtime.fetchedScripts) ? runtime.fetchedScripts.map(s => s && s.code).filter(Boolean) : [];
    const domScripts = (runtime.domMetrics && Array.isArray(runtime.domMetrics.scripts)) ? runtime.domMetrics.scripts : [];

    const textCorpus = [
      ...requests.map(r => r && r.url).filter(Boolean),
      ...domScripts,
      ...inlineScripts,
      ...fetchedScripts
    ];

    // Include CSP header string if present
    const headers = (sessionSnapshot.security && sessionSnapshot.security.headers) || {};
    if (headers['content-security-policy']) {
      textCorpus.push(headers['content-security-policy']);
    }

    const bucketMap = new Map();
    const subdomainSet = new Set();
    const webhookSet = new Set();

    const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const subRegex = primaryApex
      ? new RegExp(`(?:[a-z0-9-]+\\.)+${escapeRegex(primaryApex)}`, 'gi')
      : null;

    for (const chunk of textCorpus) {
      if (typeof chunk !== 'string' || !chunk) continue;

      // 1. Cloud Buckets
      for (const cp of CLOUD_PATTERNS) {
        cp.regex.lastIndex = 0;
        let m;
        while ((m = cp.regex.exec(chunk)) !== null) {
          const url = m[0];
          if (!bucketMap.has(url)) {
            bucketMap.set(url, { provider: cp.provider, url });
          }
        }
      }

      // 2. Subdomains
      if (subRegex) {
        subRegex.lastIndex = 0;
        let sm;
        while ((sm = subRegex.exec(chunk)) !== null) {
          subdomainSet.add(sm[0].toLowerCase());
        }
      }

      // 3. Exposed Webhooks
      WEBHOOK_REGEX.lastIndex = 0;
      let wm;
      while ((wm = WEBHOOK_REGEX.exec(chunk)) !== null) {
        webhookSet.add(wm[0]);
      }
    }

    const cloudBuckets = Array.from(bucketMap.values()).slice(0, 50);
    const subdomains = Array.from(subdomainSet).slice(0, 100);
    const webhooks = Array.from(webhookSet).slice(0, 20);

    if (webhooks.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'CLOUD_EXPOSED_WEBHOOK_URL',
        title: `Exposed ChatOps Webhook URL Detected (${webhooks.length})`,
        category: FINDING_CATEGORIES.LEAKS,
        severity: SEVERITY_LEVELS.HIGH,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: webhooks[0].slice(0, 40) + '...',
        evidence: `Observed ${webhooks.length} Slack/Discord webhook URL(s) in client-side telemetry.`,
        explanation: 'Publicly exposed Slack or Discord incoming webhooks allow anyone to post spoofed messages or phish team channels.',
        remediation: 'Move webhook URLs strictly to backend services and rotate the exposed webhook immediately.',
        limitations: 'Observed in client-side telemetry.',
        cwe: 'CWE-798',
        cvss: 6.5
      }));
    }

    if (cloudBuckets.length > 0) {
      findings.push(FindingModel.normalize({
        id: 'CLOUD_STORAGE_ASSETS_OBSERVED',
        title: `${cloudBuckets.length} Cloud Storage Bucket Reference(s) Mapped`,
        category: FINDING_CATEGORIES.ENDPOINT,
        severity: SEVERITY_LEVELS.INFO,
        confidence: CONFIDENCE_LEVELS.HIGH,
        verificationStatus: VERIFICATION_STATUS.OBSERVED,
        affectedUrl: targetUrl,
        parameter: cloudBuckets[0].url,
        evidence: `Mapped ${cloudBuckets.length} cloud bucket URL(s) (${[...new Set(cloudBuckets.map(b => b.provider))].join(', ')}).`,
        explanation: 'Client-side references to S3/GCS/Azure buckets should be audited for unintended public listing, sensitive object exposure, or unclaimed bucket takeover.',
        remediation: 'Enforce private bucket ACLs, block public access, and serve public assets behind a CDN.',
        limitations: 'Passive asset discovery only; does not probe bucket permissions.',
        cwe: 'CWE-200',
        cvss: 0.0
      }));
    }

    return {
      cloudBuckets,
      subdomains,
      webhooks,
      findings,
      stats: {
        bucketsCount: cloudBuckets.length,
        subdomainsCount: subdomains.length,
        webhooksCount: webhooks.length
      }
    };
  }
}
