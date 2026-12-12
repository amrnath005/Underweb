// src/security/js-lexer-deobfuscator.js
// Zero-dependency JavaScript Lexer & Constant String-Concatenation Deobfuscator.
// Safely resolves hex/unicode escape sequences, folds concatenated string literals
// (e.g. "/api/" + "v1/" + "admin" -> "/api/v1/admin"), and decodes static atob("...")
// payloads purely statically without ever executing untrusted code.

export class JsLexerDeobfuscator {
  /**
   * Unescape \xNN, \uNNNN, and \u{N...} sequences in a string literal body.
   * @param {string} raw
   * @returns {string}
   */
  static unescapeLiteral(raw = '') {
    return String(raw)
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\(['"\\])/g, '$1');
  }

  /**
   * Decode a base64 string safely in browser/Node without executing anything.
   * @param {string} b64
   * @returns {string|null}
   */
  static safeBase64Decode(b64 = '') {
    try {
      if (typeof atob === 'function') {
        return atob(b64);
      }
      if (typeof Buffer !== 'undefined') {
        return Buffer.from(b64, 'base64').toString('utf8');
      }
    } catch {}
    return null;
  }

  /**
   * Tokenize and fold string concatenations, escape sequences, and static atob("...") calls.
   * @param {string} code
   * @returns {object} { deobfuscatedCode, decodedStrings, foldedLiterals }
   */
  static deobfuscate(code = '') {
    if (!code || typeof code !== 'string') {
      return { deobfuscatedCode: '', decodedStrings: [], foldedLiterals: [] };
    }

    const bounded = code.slice(0, 120000);
    const decodedStrings = [];
    const foldedLiterals = [];

    // 1. Lex quoted string literals and fold adjacent "a" + "b" + "c" chains
    const concatRegex = /(['"`])((?:\\.|(?!\1)[^\\])*)\1(?:\s*\+\s*(['"`])((?:\\.|(?!\3)[^\\])*)\3)+/g;
    let transformed = bounded.replace(concatRegex, (fullMatch) => {
      const partRegex = /(['"`])((?:\\.|(?!\1)[^\\])*)\1/g;
      let combined = '';
      let pm;
      while ((pm = partRegex.exec(fullMatch)) !== null) {
        combined += this.unescapeLiteral(pm[2]);
      }
      if (combined.length > 0 && combined.length < 300) {
        foldedLiterals.push(combined);
      }
      return JSON.stringify(combined);
    });

    // 2. Unescape standalone hex/unicode encoded string literals
    const escapedStrRegex = /(['"])((?:\\.|(?!\1)[^\\])*(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})(?:\\.|(?!\1)[^\\])*)\1/g;
    transformed = transformed.replace(escapedStrRegex, (_, _quote, body) => {
      const decoded = this.unescapeLiteral(body);
      if (decoded.length > 0 && decoded.length < 300 && /[\x20-\x7E]/.test(decoded)) {
        decodedStrings.push({ kind: 'ESCAPED_STRING', value: decoded });
      }
      return JSON.stringify(decoded);
    });

    // 3. Statically decode atob("...") base64 payloads
    const atobRegex = /\batob\s*\(\s*(['"])([A-Za-z0-9+/=]{4,500})\1\s*\)/g;
    transformed = transformed.replace(atobRegex, (full, _q, b64) => {
      const decoded = this.safeBase64Decode(b64);
      if (decoded && /^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded)) {
        decodedStrings.push({ kind: 'BASE64_ATOB', value: decoded.slice(0, 200) });
        return JSON.stringify(decoded);
      }
      return full;
    });

    return {
      deobfuscatedCode: transformed,
      decodedStrings: decodedStrings.slice(0, 50),
      foldedLiterals: [...new Set(foldedLiterals)].slice(0, 50)
    };
  }
}
