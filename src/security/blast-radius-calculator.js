// src/security/blast-radius-calculator.js
// Calculates the worst-case compromise blast radius if client-side JavaScript execution (XSS)
// occurs on the active origin. Synthesizes cookie HttpOnly gaps, readable storage tokens,
// SSR hydration PII/secrets, mutating endpoints, and CSP exfiltration permissiveness.

export class BlastRadiusCalculator {
  /**
   * Calculate XSS / client-compromise blast radius across a completed security report.
   * @param {object} report
   * @param {object} [sessionSnapshot={}]
   * @param {Array<object>} [rawCookies=[]]
   * @returns {object} Blast-radius assessment
   */
  static calculate(report = {}, sessionSnapshot = {}, rawCookies = []) {
    const cookies = Array.isArray(rawCookies) ? rawCookies : [];
    const sensitiveCookieRegex = /(?:sess|session|token|jwt|auth|sid|jsessionid|phpsessid|connect\.sid)/i;

    const exposedCookies = cookies
      .filter(c => c && c.name && sensitiveCookieRegex.test(c.name) && !c.httpOnly)
      .map(c => c.name);

    const storageKeys = (report.storageAudit && report.storageAudit.storageKeys) || [];
    const exposedStorageSecrets = storageKeys
      .filter(k => k && k.isSensitive)
      .map(k => `${k.storageType}:${k.key}`);

    const exposedJwts = (report.storageAudit && report.storageAudit.tokens) || [];
    const readableJwtsCount = exposedJwts.filter(t => t && t.source !== 'HttpOnly Cookie').length;

    const hydration = (report.hydrationAudit && report.hydrationAudit.leakedPaths) || [];
    const exposedHydrationSecrets = hydration.filter(h => h.type === 'SECRET_KEY' || h.type === 'PRIVILEGE_FLAG').length;
    const exposedHydrationPii = hydration.filter(h => h.type === 'PII_DATA').length;

    const gqlMutations = (report.graphql && report.graphql.stats && report.graphql.stats.mutationCount) || 0;
    const idorMutations = (report.idorStudio && report.idorStudio.stats && report.idorStudio.stats.mutatingCount) || 0;
    const reachableMutations = gqlMutations + idorMutations;

    const baseline = report.baseline || {};
    const cspWeakOrMissing = !baseline.cspActive || ((report.cspAnalysis && report.cspAnalysis.resilienceScore) || 0) < 50;

    let blastScore = 0;
    blastScore += Math.min(30, exposedCookies.length * 15);
    blastScore += Math.min(30, (exposedStorageSecrets.length + readableJwtsCount) * 15);
    blastScore += Math.min(20, (exposedHydrationSecrets * 10) + (exposedHydrationPii * 4));
    blastScore += Math.min(10, reachableMutations * 5);
    if (cspWeakOrMissing) blastScore += 10;
    blastScore = Math.min(100, blastScore);

    let riskTier = 'CONTAINED';
    if (blastScore >= 65) riskTier = 'SEVERE';
    else if (blastScore >= 40) riskTier = 'ELEVATED';
    else if (blastScore >= 15) riskTier = 'MODERATE';

    const impactBullets = [];
    if (exposedCookies.length > 0) {
      impactBullets.push(`${exposedCookies.length} sensitive session cookie(s) missing HttpOnly (${exposedCookies.slice(0, 3).join(', ')}) are readable via document.cookie.`);
    }
    if (exposedStorageSecrets.length > 0 || readableJwtsCount > 0) {
      impactBullets.push(`${exposedStorageSecrets.length} sensitive localStorage/sessionStorage key(s) & ${readableJwtsCount} JS-readable JWT(s) can be read directly.`);
    }
    if (exposedHydrationSecrets > 0 || exposedHydrationPii > 0) {
      impactBullets.push(`${exposedHydrationSecrets} secret/privilege flag(s) and ${exposedHydrationPii} PII field(s) sit in SSR hydration state.`);
    }
    if (reachableMutations > 0) {
      impactBullets.push(`${reachableMutations} mutating REST/GraphQL action(s) run inside the victim's authenticated origin.`);
    }
    if (cspWeakOrMissing) {
      impactBullets.push('Weak or absent Content-Security-Policy allows unrestricted inline script execution & exfiltration.');
    }

    return {
      blastScore,
      riskTier,
      cspWeakOrMissing,
      counts: {
        exposedCookies: exposedCookies.length,
        exposedStorageSecrets: exposedStorageSecrets.length,
        readableJwtsCount,
        exposedHydrationSecrets,
        exposedHydrationPii,
        reachableMutations
      },
      exposedCookies: exposedCookies.slice(0, 10),
      exposedStorageSecrets: exposedStorageSecrets.slice(0, 10),
      impactBullets
    };
  }
}
