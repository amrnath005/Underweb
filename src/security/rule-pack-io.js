// src/security/rule-pack-io.js
// Portable local JSON serializer & validator for custom passive Underweb rule packs
// (customTemplates + customSecListWords). Strictly size-bounded and passive.

import { TemplateEngine } from './template-engine.js';

const MAX_PACK_BYTES = 256 * 1024;
const MAX_WORDS = 500;

export class RulePackIO {
  /**
   * Export current raw template text and SecList words into a shareable JSON rule pack.
   * @param {string} rawTemplates
   * @param {string} rawSecListWords
   * @returns {string} Pretty JSON rule pack
   */
  static exportPack(rawTemplates = '', rawSecListWords = '') {
    const parsed = rawTemplates ? TemplateEngine.parseCustomTemplates(rawTemplates) : { templates: [], errors: [] };
    const words = String(rawSecListWords || '')
      .split(/[\r\n,]+/)
      .map(w => w.trim())
      .filter(Boolean)
      .slice(0, MAX_WORDS);

    return JSON.stringify({
      schema: 'underweb-rule-pack',
      version: '1.4.0',
      exportedAt: new Date().toISOString(),
      templates: parsed.templates || [],
      secListWords: words
    }, null, 2);
  }

  /**
   * Parse and validate an imported JSON rule pack string.
   * @param {string} rawJson
   * @returns {{ ok: boolean, templates: Array<object>, secListWords: Array<string>, rawTemplates: string, rawSecListWords: string, errors: Array<string> }}
   */
  static importPack(rawJson = '') {
    const text = String(rawJson || '');
    if (!text.trim()) {
      return { ok: false, templates: [], secListWords: [], rawTemplates: '', rawSecListWords: '', errors: ['Empty rule pack file'] };
    }
    if (text.length > MAX_PACK_BYTES) {
      return { ok: false, templates: [], secListWords: [], rawTemplates: '', rawSecListWords: '', errors: ['Rule pack exceeds 256 KB limit'] };
    }

    let obj;
    try {
      obj = JSON.parse(text);
    } catch {
      return { ok: false, templates: [], secListWords: [], rawTemplates: '', rawSecListWords: '', errors: ['Invalid JSON syntax in rule pack'] };
    }
    if (!obj || typeof obj !== 'object') {
      return { ok: false, templates: [], secListWords: [], rawTemplates: '', rawSecListWords: '', errors: ['Rule pack root must be a JSON object'] };
    }

    const templateInput = Array.isArray(obj.templates) ? JSON.stringify(obj.templates, null, 2) : '';
    const parsedTpl = templateInput ? TemplateEngine.parseCustomTemplates(templateInput) : { templates: [], errors: [] };
    const words = Array.isArray(obj.secListWords)
      ? obj.secListWords.map(w => String(w || '').trim()).filter(Boolean).slice(0, MAX_WORDS)
      : [];

    const errors = [...(parsedTpl.errors || [])];
    return {
      ok: errors.length === 0,
      templates: parsedTpl.templates || [],
      secListWords: words,
      rawTemplates: parsedTpl.templates?.length ? JSON.stringify(parsedTpl.templates, null, 2) : '',
      rawSecListWords: words.join(', '),
      errors
    };
  }
}
