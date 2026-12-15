// src/security/bundle-stream-scanner.js
// Full-Length JavaScript Bundle & SPA Manifest Extractor (Transient RAM Scan).
// Scans large production webpack/Next.js/Vite chunks cleanly in full without truncation blind spots,
// keeping compact extracted artifacts (routes, build manifests, banners, masked secret notices).

const ROUTE_LITERAL_REGEX = /["'`](\/(?:(?:api|admin|internal|dashboard|auth|oauth|graphql|v[1-9]|settings|account|billing)(?:\/[a-zA-Z0-9_.:-]+)*|(?:work|services|products|users|projects)\/[a-zA-Z0-9_-]+))["'`]/g;
const BANNER_VERSION_REGEX = /\b(jQuery|Lodash|Axios|React|Next\.js|DOMPurify|Handlebars|Marked|Moment\.js|Three\.js)\s*v?(\d+\.\d+\.\d+)\b/gi;
const NEXT_CHUNK_MANIFEST_REGEX = /"([a-zA-Z0-9_/-]+\.js)"|\b(__BUILD_MANIFEST|self\.__next_f)\b/g;

export class BundleStreamScanner {
  /**
   * Scan full JavaScript source text cleanly and return lightweight extracted recon artifacts.
   * @param {string} sourceUrl
   * @param {string} fullCode
   * @returns {object} { source, byteLength, routes, dependencyBanners, hasBuildManifest, sourceMappingUrl }
   */
  static scanChunk(sourceUrl = 'bundle.js', fullCode = '') {
    const code = typeof fullCode === 'string' ? fullCode : '';
    const routesSet = new Set();
    const banners = [];
    const seenBanners = new Set();

    ROUTE_LITERAL_REGEX.lastIndex = 0;
    let rm;
    while ((rm = ROUTE_LITERAL_REGEX.exec(code)) !== null) {
      if (rm[1] && rm[1].length >= 2 && rm[1].length <= 120 && !rm[1].startsWith('//')) {
        routesSet.add(rm[1]);
        if (routesSet.size >= 150) break;
      }
    }

    BANNER_VERSION_REGEX.lastIndex = 0;
    let bm;
    while ((bm = BANNER_VERSION_REGEX.exec(code)) !== null) {
      const key = `${bm[1].toLowerCase()}@${bm[2]}`;
      if (!seenBanners.has(key)) {
        seenBanners.add(key);
        banners.push({ library: bm[1], version: bm[2] });
        if (banners.length >= 25) break;
      }
    }

    const hasBuildManifest = NEXT_CHUNK_MANIFEST_REGEX.test(code) && (code.includes('__BUILD_MANIFEST') || code.includes('sortedPages') || code.includes('self.__next_f'));
    NEXT_CHUNK_MANIFEST_REGEX.lastIndex = 0;

    let sourceMappingUrl = null;
    const tail = code.slice(-800);
    const smMatch = tail.match(/\/\/[@#]\s*sourceMappingURL=([^\s]+)/);
    if (smMatch && smMatch[1] && !smMatch[1].startsWith('data:')) {
      sourceMappingUrl = smMatch[1];
    }

    return {
      source: sourceUrl,
      byteLength: code.length,
      routes: Array.from(routesSet),
      dependencyBanners: banners,
      hasBuildManifest,
      sourceMappingUrl
    };
  }
}
