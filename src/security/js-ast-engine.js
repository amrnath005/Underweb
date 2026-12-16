// src/security/js-ast-engine.js
// Zero-dependency JavaScript Lexer, Fault-Tolerant AST Parser, and Intraprocedural Taint Engine.
// Tracks multi-hop Source -> Sanitizer/Guard -> Sink data flows with exact 1-based line:column coordinates
// (Semgrep-inspired static AST auditing without external runtime dependencies or eval execution).

const MAX_AST_CODE_CHARS = 300000;

const KEYWORDS = new Set([
  'const', 'let', 'var', 'function', 'return', 'if', 'else', 'for', 'while', 'do',
  'switch', 'case', 'default', 'break', 'continue', 'try', 'catch', 'finally',
  'throw', 'new', 'typeof', 'void', 'delete', 'in', 'of', 'await', 'async',
  'true', 'false', 'null', 'undefined', 'this', 'import', 'export', 'from', 'as', 'class', 'extends'
]);

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return', 'throw', 'case', 'in', 'of', 'typeof', 'void', 'delete', 'await', 'else'
]);

const REGEX_PRECEDING_PUNCTS = new Set([
  '=', '(', '[', '{', ',', ';', ':', '?', '!', '&', '|', '^', '~', '+', '-', '*', '/', '%', '<', '>', '=>'
]);

const SOURCE_MEMBER_CHAINS = [
  { match: /^(?:window\.|document\.)?location\.search$/i, name: 'location.search', category: 'URL_QUERY' },
  { match: /^(?:window\.|document\.)?location\.hash$/i, name: 'location.hash', category: 'URL_FRAGMENT' },
  { match: /^(?:window\.|document\.)?location\.href$/i, name: 'location.href', category: 'URL_FULL' },
  { match: /^(?:window\.|document\.)?location\.pathname$/i, name: 'location.pathname', category: 'URL_PATH' },
  { match: /^document\.URL$/i, name: 'document.URL', category: 'URL_FULL' },
  { match: /^document\.documentURI$/i, name: 'document.documentURI', category: 'URL_FULL' },
  { match: /^document\.referrer$/i, name: 'document.referrer', category: 'REFERRER' },
  { match: /^window\.name$/i, name: 'window.name', category: 'WINDOW_NAME' },
  { match: /^document\.cookie$/i, name: 'document.cookie', category: 'COOKIE' },
  { match: /^(?:req|request|ctx)\.(?:query|params|body)(?:\.|$)/i, name: 'server.request.input', category: 'REQUEST_INPUT' },
  { match: /^searchParams$/i, name: 'searchParams', category: 'URL_QUERY' }
];

const SANITIZER_CALLS = [
  /^DOMPurify\.sanitize$/i,
  /^sanitizeHtml$/i,
  /^escapeHtml$/i,
  /^validator\.escape$/i,
  /^xssFilters\.[a-zA-Z0-9_]+$/i,
  /^sanitize$/i
];

const URL_ENCODING_CALLS = [
  /^encodeURIComponent$/i,
  /^encodeURI$/i
];

const GUARD_FN_REGEX = /(?:isSafe|validate|sanitize|allow|checkOrigin|verifyOrigin|isTrusted|isRelative)/i;
const DANGEROUS_HTML_SINKS = new Set(['innerHTML', 'outerHTML', 'dangerouslySetInnerHTML']);
const DANGEROUS_ATTRS = new Set(['src', 'href', 'srcdoc', 'data', 'action', 'formaction']);

export class JsAstEngine {
  /**
   * Tokenize JavaScript code while tracking exact 1-based line and column offsets.
   * Strips comments safely and expands template literal interpolations `${expr}` into `+ (expr) +`
   * so template-injected tainted variables flow naturally through binary expressions.
   * @param {string} rawCode
   * @returns {Array<object>}
   */
  static tokenize(rawCode = '') {
    const code = typeof rawCode === 'string' ? rawCode.slice(0, MAX_AST_CODE_CHARS) : '';
    const tokens = [];
    const n = code.length;
    let i = 0;
    let line = 1;
    let col = 1;
    const templateBraceStack = [];

    const advance = (count = 1) => {
      for (let k = 0; k < count && i < n; k++) {
        if (code[i] === '\n') {
          line++;
          col = 1;
        } else {
          col++;
        }
        i++;
      }
    };

    const prevAllowsRegex = () => {
      if (tokens.length === 0) return true;
      const prev = tokens[tokens.length - 1];
      if (prev.type === 'Keyword') return REGEX_PRECEDING_KEYWORDS.has(prev.value);
      if (prev.type === 'Punct') return REGEX_PRECEDING_PUNCTS.has(prev.value);
      return false;
    };

    while (i < n) {
      const ch = code[i];
      const startLine = line;
      const startCol = col;

      // Whitespace
      if (/\s/.test(ch)) {
        advance(1);
        continue;
      }

      // Line comment
      if (ch === '/' && code[i + 1] === '/') {
        while (i < n && code[i] !== '\n') advance(1);
        continue;
      }

      // Block comment
      if (ch === '/' && code[i + 1] === '*') {
        advance(2);
        while (i < n && !(code[i] === '*' && code[i + 1] === '/')) {
          advance(1);
        }
        if (i < n) advance(2);
        continue;
      }

      // String literal (' or ")
      if (ch === '\'' || ch === '"') {
        const quote = ch;
        let val = '';
        advance(1);
        while (i < n && code[i] !== quote && code[i] !== '\n') {
          if (code[i] === '\\' && i + 1 < n) {
            val += code[i] + code[i + 1];
            advance(2);
          } else {
            val += code[i];
            advance(1);
          }
        }
        if (i < n && code[i] === quote) advance(1);
        tokens.push({ type: 'String', value: val, line: startLine, col: startCol });
        continue;
      }

      // Template literal start or continuation after `${...}`
      if (ch === '`') {
        advance(1);
        let chunk = '';
        let hitInterpolation = false;
        while (i < n && code[i] !== '`') {
          if (code[i] === '$' && code[i + 1] === '{') {
            hitInterpolation = true;
            break;
          }
          if (code[i] === '\\' && i + 1 < n) {
            chunk += code[i] + code[i + 1];
            advance(2);
          } else {
            chunk += code[i];
            advance(1);
          }
        }
        tokens.push({ type: 'String', value: chunk, isTemplatePart: true, line: startLine, col: startCol });
        if (hitInterpolation) {
          tokens.push({ type: 'Punct', value: '+', line, col });
          tokens.push({ type: 'Punct', value: '(', line, col });
          advance(2); // consume ${
          templateBraceStack.push(0);
        } else if (i < n && code[i] === '`') {
          advance(1);
        }
        continue;
      }

      // Track braces inside active template interpolation `${ ... }`
      if (templateBraceStack.length > 0) {
        if (ch === '{') {
          templateBraceStack[templateBraceStack.length - 1]++;
        } else if (ch === '}') {
          if (templateBraceStack[templateBraceStack.length - 1] === 0) {
            templateBraceStack.pop();
            tokens.push({ type: 'Punct', value: ')', line: startLine, col: startCol });
            tokens.push({ type: 'Punct', value: '+', line: startLine, col: startCol });
            advance(1);
            // Immediately continue reading remainder of template literal until next ${ or `
            let chunk = '';
            const contLine = line;
            const contCol = col;
            let hitInterpolation = false;
            while (i < n && code[i] !== '`') {
              if (code[i] === '$' && code[i + 1] === '{') {
                hitInterpolation = true;
                break;
              }
              if (code[i] === '\\' && i + 1 < n) {
                chunk += code[i] + code[i + 1];
                advance(2);
              } else {
                chunk += code[i];
                advance(1);
              }
            }
            tokens.push({ type: 'String', value: chunk, isTemplatePart: true, line: contLine, col: contCol });
            if (hitInterpolation) {
              tokens.push({ type: 'Punct', value: '+', line, col });
              tokens.push({ type: 'Punct', value: '(', line, col });
              advance(2);
              templateBraceStack.push(0);
            } else if (i < n && code[i] === '`') {
              advance(1);
            }
            continue;
          } else {
            templateBraceStack[templateBraceStack.length - 1]--;
          }
        }
      }

      // Regex literal heuristic
      if (ch === '/' && prevAllowsRegex()) {
        let pattern = '/';
        advance(1);
        let inClass = false;
        while (i < n && code[i] !== '\n') {
          if (code[i] === '\\' && i + 1 < n) {
            pattern += code[i] + code[i + 1];
            advance(2);
            continue;
          }
          if (code[i] === '[') inClass = true;
          if (code[i] === ']') inClass = false;
          pattern += code[i];
          if (code[i] === '/' && !inClass) {
            advance(1);
            while (i < n && /[a-z]/i.test(code[i])) {
              pattern += code[i];
              advance(1);
            }
            break;
          }
          advance(1);
        }
        tokens.push({ type: 'Regex', value: pattern, line: startLine, col: startCol });
        continue;
      }

      // Numbers
      if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(code[i + 1] || ''))) {
        let num = '';
        while (i < n && /[0-9a-fA-FxXoObBn._]/.test(code[i])) {
          num += code[i];
          advance(1);
        }
        tokens.push({ type: 'Number', value: num, line: startLine, col: startCol });
        continue;
      }

      // Identifiers & Keywords
      if (/[a-zA-Z_$]/.test(ch)) {
        let ident = '';
        while (i < n && /[a-zA-Z0-9_$]/.test(code[i])) {
          ident += code[i];
          advance(1);
        }
        tokens.push({
          type: KEYWORDS.has(ident) ? 'Keyword' : 'Identifier',
          value: ident,
          line: startLine,
          col: startCol
        });
        continue;
      }

      // Multi-char operators
      const three = code.slice(i, i + 3);
      if (three === '===' || three === '!==' || three === '...' || three === '>>>') {
        tokens.push({ type: 'Punct', value: three, line: startLine, col: startCol });
        advance(3);
        continue;
      }
      const two = code.slice(i, i + 2);
      if (['=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '<<', '>>', '**'].includes(two)) {
        tokens.push({ type: 'Punct', value: two, line: startLine, col: startCol });
        advance(2);
        continue;
      }

      // Single-char punctuator
      tokens.push({ type: 'Punct', value: ch, line: startLine, col: startCol });
      advance(1);
    }

    return tokens;
  }

  /**
   * Parse token stream into a fault-tolerant Program AST.
   * @param {string} code
   * @returns {object} Program AST node
   */
  static parse(code = '') {
    const tokens = this.tokenize(code);
    let pos = 0;

    const peek = (offset = 0) => tokens[pos + offset] || null;
    const next = () => tokens[pos++] || null;
    const isVal = (val, offset = 0) => {
      const t = peek(offset);
      return !!t && t.value === val;
    };
    const isType = (type, offset = 0) => {
      const t = peek(offset);
      return !!t && t.type === type;
    };

    const synchronize = () => {
      let safety = 0;
      while (pos < tokens.length && safety++ < 200) {
        const t = peek();
        if (!t) break;
        if (t.value === ';') {
          next();
          break;
        }
        if (t.value === '}') break;
        if (t.type === 'Keyword' && ['const', 'let', 'var', 'function', 'if', 'return', 'for', 'while'].includes(t.value)) {
          break;
        }
        next();
      }
    };

    function parseStatementList(stopVal = null) {
      const body = [];
      let guard = 0;
      while (pos < tokens.length && guard++ < 50000) {
        if (stopVal && isVal(stopVal)) break;
        const startPos = pos;
        try {
          const stmt = parseStatement();
          if (stmt) body.push(stmt);
        } catch {
          synchronize();
        }
        if (pos === startPos) {
          next();
        }
      }
      return body;
    }

    function parseBlock() {
      const open = next(); // {
      const body = parseStatementList('}');
      if (isVal('}')) next();
      return {
        type: 'BlockStatement',
        line: open ? open.line : 1,
        col: open ? open.col : 1,
        body
      };
    }

    function parseStatement() {
      const t = peek();
      if (!t) return null;

      if (t.value === ';') {
        next();
        return null;
      }

      if (t.value === '{') {
        return parseBlock();
      }

      if (t.type === 'Keyword' && (t.value === 'const' || t.value === 'let' || t.value === 'var')) {
        return parseVariableDeclaration();
      }

      if (t.type === 'Keyword' && t.value === 'function') {
        return parseFunctionDeclaration();
      }

      if (t.type === 'Keyword' && t.value === 'async' && isVal('function', 1)) {
        next(); // async
        return parseFunctionDeclaration(true);
      }

      if (t.type === 'Keyword' && t.value === 'if') {
        return parseIfStatement();
      }

      if (t.type === 'Keyword' && t.value === 'return') {
        const retTok = next();
        let argument = null;
        if (!isVal(';') && !isVal('}') && peek() && peek().line === retTok.line) {
          argument = parseExpression();
        }
        if (isVal(';')) next();
        return {
          type: 'ReturnStatement',
          argument,
          line: retTok.line,
          col: retTok.col
        };
      }

      if (t.type === 'Keyword' && (t.value === 'try' || t.value === 'else' || t.value === 'finally')) {
        next();
        if (isVal('{')) return parseBlock();
        return null;
      }

      if (t.type === 'Keyword' && t.value === 'catch') {
        next();
        if (isVal('(')) skipBalanced('(', ')');
        if (isVal('{')) return parseBlock();
        return null;
      }

      if (t.type === 'Keyword' && (t.value === 'for' || t.value === 'while' || t.value === 'switch')) {
        const kw = next();
        let headerExpr = null;
        if (isVal('(')) {
          next();
          headerExpr = parseExpression();
          if (isVal(')')) next();
        }
        const body = isVal('{') ? parseBlock() : parseStatement();
        return {
          type: 'ControlStatement',
          keyword: kw.value,
          test: headerExpr,
          body,
          line: kw.line,
          col: kw.col
        };
      }

      if (t.type === 'Keyword' && (t.value === 'import' || t.value === 'export')) {
        next();
        if (t.value === 'export' && isType('Keyword') && ['const', 'let', 'var', 'function', 'async'].includes(peek().value)) {
          return parseStatement();
        }
        synchronize();
        return null;
      }

      const expr = parseExpression();
      if (isVal(';')) next();
      return expr ? { type: 'ExpressionStatement', expression: expr, line: expr.line, col: expr.col } : null;
    }

    function skipBalanced(openChar, closeChar) {
      if (!isVal(openChar)) return;
      let depth = 0;
      while (pos < tokens.length) {
        const tok = next();
        if (tok.value === openChar) depth++;
        else if (tok.value === closeChar) {
          depth--;
          if (depth <= 0) break;
        }
      }
    }

    function parseBindingPattern() {
      const t = peek();
      if (!t) return null;
      if (t.type === 'Identifier') {
        next();
        return { type: 'Identifier', name: t.value, line: t.line, col: t.col };
      }
      if (t.value === '{') {
        const open = next();
        const properties = [];
        while (pos < tokens.length && !isVal('}')) {
          if (isVal('...')) next();
          const keyTok = peek();
          if (!keyTok) break;
          if (keyTok.type === 'Identifier' || keyTok.type === 'Keyword' || keyTok.type === 'String') {
            next();
            let valueNode = { type: 'Identifier', name: keyTok.value, line: keyTok.line, col: keyTok.col };
            if (isVal(':')) {
              next();
              valueNode = parseBindingPattern() || valueNode;
            }
            if (isVal('=')) {
              next();
              parseAssignmentExpression();
            }
            properties.push({ key: keyTok.value, value: valueNode });
          } else {
            next();
          }
          if (isVal(',')) next();
        }
        if (isVal('}')) next();
        return { type: 'ObjectPattern', properties, line: open.line, col: open.col };
      }
      if (t.value === '[') {
        const open = next();
        const elements = [];
        while (pos < tokens.length && !isVal(']')) {
          if (isVal(',')) {
            elements.push(null);
            next();
            continue;
          }
          if (isVal('...')) next();
          const elem = parseBindingPattern();
          elements.push(elem);
          if (isVal('=')) {
            next();
            parseAssignmentExpression();
          }
          if (isVal(',')) next();
          else if (!isVal(']')) next();
        }
        if (isVal(']')) next();
        return { type: 'ArrayPattern', elements, line: open.line, col: open.col };
      }
      return null;
    }

    function parseVariableDeclaration() {
      const kindTok = next();
      const declarations = [];
      while (pos < tokens.length) {
        const id = parseBindingPattern();
        if (!id) break;
        let init = null;
        if (isVal('=')) {
          next();
          init = parseAssignmentExpression();
        }
        declarations.push({ type: 'VariableDeclarator', id, init, line: id.line, col: id.col });
        if (isVal(',')) next();
        else break;
      }
      if (isVal(';')) next();
      return {
        type: 'VariableDeclaration',
        kind: kindTok.value,
        declarations,
        line: kindTok.line,
        col: kindTok.col
      };
    }

    function parseParamList() {
      const params = [];
      if (!isVal('(')) return params;
      next();
      while (pos < tokens.length && !isVal(')')) {
        if (isVal('...')) next();
        const p = parseBindingPattern();
        if (p) params.push(p);
        if (isVal('=')) {
          next();
          parseAssignmentExpression();
        }
        if (isVal(',')) next();
        else if (!isVal(')')) next();
      }
      if (isVal(')')) next();
      return params;
    }

    function parseFunctionDeclaration(isAsync = false) {
      const fnTok = next(); // function
      if (isVal('*')) next();
      let id = null;
      if (isType('Identifier')) {
        const nameTok = next();
        id = { type: 'Identifier', name: nameTok.value, line: nameTok.line, col: nameTok.col };
      }
      const params = parseParamList();
      const body = isVal('{') ? parseBlock() : null;
      return {
        type: 'FunctionDeclaration',
        id,
        params,
        body,
        async: isAsync,
        line: fnTok.line,
        col: fnTok.col
      };
    }

    function parseIfStatement() {
      const ifTok = next();
      let test = null;
      if (isVal('(')) {
        next();
        test = parseExpression();
        if (isVal(')')) next();
      }
      const consequent = isVal('{') ? parseBlock() : parseStatement();
      let alternate = null;
      if (isType('Keyword') && peek().value === 'else') {
        next();
        alternate = isVal('{') ? parseBlock() : parseStatement();
      }
      return {
        type: 'IfStatement',
        test,
        consequent,
        alternate,
        line: ifTok.line,
        col: ifTok.col
      };
    }

    function parseExpression() {
      return parseAssignmentExpression();
    }

    function parseAssignmentExpression() {
      // Detect arrow function: (a, b) => ... or ident => ...
      const arrow = tryParseArrowFunction();
      if (arrow) return arrow;

      const left = parseConditionalExpression();
      if (!left) return null;

      if (peek() && ['=', '+=', '-='].includes(peek().value)) {
        const op = next();
        const right = parseAssignmentExpression();
        return {
          type: 'AssignmentExpression',
          operator: op.value,
          left,
          right,
          line: left.line,
          col: left.col
        };
      }
      return left;
    }

    function tryParseArrowFunction() {
      const saved = pos;
      let isAsync = false;
      if (isType('Keyword') && peek().value === 'async') {
        isAsync = true;
        pos++;
      }

      // Single-identifier arrow: x => ...
      if (isType('Identifier') && isVal('=>', 1)) {
        const pTok = next();
        next(); // =>
        const body = isVal('{') ? parseBlock() : parseAssignmentExpression();
        return {
          type: 'ArrowFunctionExpression',
          async: isAsync,
          params: [{ type: 'Identifier', name: pTok.value, line: pTok.line, col: pTok.col }],
          body,
          line: pTok.line,
          col: pTok.col
        };
      }

      // Parenthesized arrow: (a, b) => ...
      if (isVal('(')) {
        let depth = 0;
        let scan = pos;
        while (scan < tokens.length) {
          if (tokens[scan].value === '(') depth++;
          else if (tokens[scan].value === ')') {
            depth--;
            if (depth === 0) break;
          }
          scan++;
        }
        if (tokens[scan + 1] && tokens[scan + 1].value === '=>') {
          const startTok = peek();
          const params = parseParamList();
          if (isVal('=>')) next();
          const body = isVal('{') ? parseBlock() : parseAssignmentExpression();
          return {
            type: 'ArrowFunctionExpression',
            async: isAsync,
            params,
            body,
            line: startTok.line,
            col: startTok.col
          };
        }
      }

      pos = saved;
      return null;
    }

    function parseConditionalExpression() {
      const test = parseLogicalExpression();
      if (test && isVal('?')) {
        next();
        const consequent = parseAssignmentExpression();
        if (isVal(':')) next();
        const alternate = parseAssignmentExpression();
        return {
          type: 'ConditionalExpression',
          test,
          consequent,
          alternate,
          line: test.line,
          col: test.col
        };
      }
      return test;
    }

    function parseLogicalExpression() {
      let left = parseEqualityExpression();
      while (peek() && (peek().value === '&&' || peek().value === '||' || peek().value === '??')) {
        const op = next();
        const right = parseEqualityExpression();
        left = { type: 'LogicalExpression', operator: op.value, left, right, line: left.line, col: left.col };
      }
      return left;
    }

    function parseEqualityExpression() {
      let left = parseAdditiveExpression();
      while (peek() && ['===', '!==', '==', '!=', '<', '>', '<=', '>='].includes(peek().value)) {
        const op = next();
        const right = parseAdditiveExpression();
        left = { type: 'BinaryExpression', operator: op.value, left, right, line: left.line, col: left.col };
      }
      return left;
    }

    function parseAdditiveExpression() {
      let left = parseUnaryExpression();
      while (peek() && ['+', '-', '*', '/', '%'].includes(peek().value)) {
        const op = next();
        const right = parseUnaryExpression();
        left = { type: 'BinaryExpression', operator: op.value, left, right, line: left.line, col: left.col };
      }
      return left;
    }

    function parseUnaryExpression() {
      if (peek() && ['!', 'typeof', 'void', 'await', '-', '+'].includes(peek().value)) {
        const op = next();
        const argument = parseUnaryExpression();
        return { type: 'UnaryExpression', operator: op.value, argument, line: op.line, col: op.col };
      }
      return parseCallMemberExpression();
    }

    function parseCallMemberExpression() {
      let isNew = false;
      let newTok = null;
      if (isType('Keyword') && peek().value === 'new') {
        isNew = true;
        newTok = next();
      }

      let expr = parsePrimaryExpression();
      if (!expr) return null;

      let guard = 0;
      while (pos < tokens.length && guard++ < 500) {
        if (isVal('.') || isVal('?.')) {
          next();
          const propTok = peek();
          if (!propTok) break;
          next();
          expr = {
            type: 'MemberExpression',
            object: expr,
            property: { type: 'Identifier', name: propTok.value, line: propTok.line, col: propTok.col },
            computed: false,
            line: expr.line,
            col: expr.col
          };
          continue;
        }
        if (isVal('[')) {
          next();
          const property = parseExpression();
          if (isVal(']')) next();
          expr = {
            type: 'MemberExpression',
            object: expr,
            property,
            computed: true,
            line: expr.line,
            col: expr.col
          };
          continue;
        }
        if (isVal('(')) {
          next();
          const args = [];
          while (pos < tokens.length && !isVal(')')) {
            if (isVal('...')) next();
            const arg = parseAssignmentExpression();
            if (arg) args.push(arg);
            if (isVal(',')) next();
            else if (!isVal(')')) next();
          }
          if (isVal(')')) next();
          if (isNew) {
            expr = {
              type: 'NewExpression',
              callee: expr,
              arguments: args,
              line: newTok.line,
              col: newTok.col
            };
            isNew = false;
          } else {
            expr = {
              type: 'CallExpression',
              callee: expr,
              arguments: args,
              line: expr.line,
              col: expr.col
            };
          }
          continue;
        }
        break;
      }

      if (isNew) {
        expr = {
          type: 'NewExpression',
          callee: expr,
          arguments: [],
          line: newTok.line,
          col: newTok.col
        };
      }
      return expr;
    }

    function parsePrimaryExpression() {
      const t = peek();
      if (!t) return null;

      if (t.type === 'Keyword' && t.value === 'function') {
        return parseFunctionDeclaration(false);
      }

      if (t.type === 'Keyword' && t.value === 'async' && isVal('function', 1)) {
        next();
        return parseFunctionDeclaration(true);
      }

      if (t.type === 'Identifier' || (t.type === 'Keyword' && ['this', 'true', 'false', 'null', 'undefined'].includes(t.value))) {
        next();
        if (t.type === 'Keyword' && t.value !== 'this') {
          const litVal = t.value === 'true' ? true : (t.value === 'false' ? false : (t.value === 'null' ? null : undefined));
          return { type: 'Literal', value: litVal, raw: t.value, line: t.line, col: t.col };
        }
        return { type: 'Identifier', name: t.value, line: t.line, col: t.col };
      }

      if (t.type === 'String' || t.type === 'Number' || t.type === 'Regex') {
        next();
        return { type: 'Literal', value: t.value, rawType: t.type, line: t.line, col: t.col };
      }

      if (t.value === '(') {
        next();
        let inner = parseExpression();
        while (isVal(',')) {
          next();
          const seqNext = parseAssignmentExpression();
          if (seqNext) inner = seqNext;
        }
        if (isVal(')')) next();
        return inner;
      }

      if (t.value === '[') {
        const open = next();
        const elements = [];
        while (pos < tokens.length && !isVal(']')) {
          if (isVal('...')) next();
          const el = parseAssignmentExpression();
          if (el) elements.push(el);
          if (isVal(',')) next();
          else if (!isVal(']')) next();
        }
        if (isVal(']')) next();
        return { type: 'ArrayExpression', elements, line: open.line, col: open.col };
      }

      if (t.value === '{') {
        const open = next();
        const properties = [];
        while (pos < tokens.length && !isVal('}')) {
          if (isVal('...')) next();
          const kTok = peek();
          if (!kTok || kTok.value === '}') break;
          if (kTok.type === 'Identifier' || kTok.type === 'String' || kTok.type === 'Keyword' || kTok.type === 'Number') {
            next();
            let valNode = { type: 'Identifier', name: kTok.value, line: kTok.line, col: kTok.col };
            if (isVal(':')) {
              next();
              valNode = parseAssignmentExpression() || valNode;
            }
            properties.push({ key: kTok.value, value: valNode, line: kTok.line, col: kTok.col });
          } else {
            next();
          }
          if (isVal(',')) next();
        }
        if (isVal('}')) next();
        return { type: 'ObjectExpression', properties, line: open.line, col: open.col };
      }

      return null;
    }

    const body = parseStatementList();
    return { type: 'Program', body, line: 1, col: 1 };
  }

  /**
   * Resolve MemberExpression or Identifier chain into dotted text (e.g. "window.location.search").
   */
  static memberToString(node) {
    if (!node) return '';
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'MemberExpression' && !node.computed) {
      const objStr = this.memberToString(node.object);
      const propStr = node.property ? node.property.name : '';
      return objStr ? `${objStr}.${propStr}` : propStr;
    }
    if (node.type === 'NewExpression') {
      return `new ${this.memberToString(node.callee)}`;
    }
    return '';
  }

  /**
   * Perform intraprocedural Semgrep-style AST taint analysis and declarative AST rule evaluation.
   * @param {string} code
   * @param {string} [sourceUrl='inline-script']
   * @returns {object} { taintFlows, astRuleHits, lineCount }
   */
  static analyze(code = '', sourceUrl = 'inline-script', crossChunkContext = {}) {
    if (!code || typeof code !== 'string') {
      return { taintFlows: [], astRuleHits: [], lineCount: 0 };
    }

    const exportedSanitizers = crossChunkContext?.exportedSanitizers instanceof Set
      ? crossChunkContext.exportedSanitizers
      : new Set();
    const exportedDangerSinks = crossChunkContext?.exportedDangerSinks instanceof Map
      ? crossChunkContext.exportedDangerSinks
      : new Map();
    const exportedTaintedSources = crossChunkContext?.exportedTaintedSources instanceof Map
      ? crossChunkContext.exportedTaintedSources
      : new Map();

    const getBaseSymbol = (calleeName = '') => {
      const parts = String(calleeName).split('.');
      return parts[parts.length - 1] || calleeName;
    };

    const ast = this.parse(code);
    const lines = code.split('\n');
    const taintFlows = [];
    const astRuleHits = [];
    const seenFlows = new Set();

    const cloneEnv = (env) => {
      const nextEnv = new Map();
      for (const [k, v] of env.entries()) {
        nextEnv.set(k, {
          ...v,
          hops: [...(v.hops || [])],
          sanitizedBy: [...(v.sanitizedBy || [])]
        });
      }
      return nextEnv;
    };

    const getSnippetAtLine = (lineNum) => {
      const raw = lines[(lineNum || 1) - 1] || '';
      return raw.trim().slice(0, 140);
    };

    const classifyExprTaint = (expr, env) => {
      if (!expr) return null;

      if (expr.type === 'Literal') return null;

      if (expr.type === 'Identifier') {
        return env.get(expr.name) || null;
      }

      if (expr.type === 'MemberExpression') {
        const chain = this.memberToString(expr);
        for (const srcDef of SOURCE_MEMBER_CHAINS) {
          if (srcDef.match.test(chain)) {
            return {
              source: srcDef.name,
              sourceCategory: srcDef.category,
              sourceLine: expr.line,
              sourceCol: expr.col,
              hops: [chain],
              sanitizedBy: [],
              urlGuarded: false,
              prototypeGuarded: false,
              isSearchParamsContainer: false
            };
          }
        }
        // Property lookup on tainted object (e.g., e.data or searchParams.get or parsedQuery.next)
        const baseTaint = classifyExprTaint(expr.object, env);
        if (baseTaint) {
          return {
            ...baseTaint,
            hops: [...baseTaint.hops, chain || `${baseTaint.source}[...]`]
          };
        }
        return null;
      }

      if (expr.type === 'NewExpression') {
        const calleeName = this.memberToString(expr.callee);
        if (/URLSearchParams/i.test(calleeName)) {
          const argTaint = expr.arguments && expr.arguments[0]
            ? classifyExprTaint(expr.arguments[0], env)
            : null;
          if (argTaint) {
            return {
              ...argTaint,
              isSearchParamsContainer: true,
              hops: [...argTaint.hops, 'URLSearchParams']
            };
          }
        }
        if (/^URL$/i.test(calleeName) && expr.arguments && expr.arguments[0]) {
          const argTaint = classifyExprTaint(expr.arguments[0], env);
          if (argTaint) {
            return {
              ...argTaint,
              hops: [...argTaint.hops, 'new URL(...)']
            };
          }
        }
        return null;
      }

      if (expr.type === 'CallExpression') {
        const calleeName = this.memberToString(expr.callee);

        // Storage getters
        if (/^(?:window\.)?(localStorage|sessionStorage)\.getItem$/i.test(calleeName)) {
          const storageKind = /sessionStorage/i.test(calleeName) ? 'sessionStorage' : 'localStorage';
          return {
            source: storageKind,
            sourceCategory: 'STORAGE',
            sourceLine: expr.line,
            sourceCol: expr.col,
            hops: [calleeName],
            sanitizedBy: [],
            urlGuarded: false,
            prototypeGuarded: false
          };
        }

        // URLSearchParams.get() or object property .get()
        if (expr.callee.type === 'MemberExpression' && expr.callee.property && expr.callee.property.name === 'get') {
          const baseTaint = classifyExprTaint(expr.callee.object, env);
          if (baseTaint) {
            const paramKey = expr.arguments[0] && expr.arguments[0].type === 'Literal' ? expr.arguments[0].value : '';
            return {
              ...baseTaint,
              hops: [...baseTaint.hops, paramKey ? `.get("${paramKey}")` : '.get(...)'],
              paramHint: paramKey || baseTaint.paramHint
            };
          }
        }

        // Known Sanitizers (local or cross-chunk exported)
        const baseCallee = getBaseSymbol(calleeName);
        if (exportedSanitizers.has(baseCallee)) {
          const inner = expr.arguments[0] ? classifyExprTaint(expr.arguments[0], env) : null;
          if (inner) {
            return {
              ...inner,
              urlGuarded: true,
              sanitizedBy: [...inner.sanitizedBy, `crossChunk:${baseCallee}`],
              hops: [...inner.hops, `${calleeName}(...)`]
            };
          }
        }
        for (const sanRe of SANITIZER_CALLS) {
          if (sanRe.test(calleeName)) {
            const inner = expr.arguments[0] ? classifyExprTaint(expr.arguments[0], env) : null;
            if (inner) {
              return {
                ...inner,
                sanitizedBy: [...inner.sanitizedBy, calleeName],
                hops: [...inner.hops, `${calleeName}(...)`]
              };
            }
            return null;
          }
        }

        // Cross-chunk exported taint readers (e.g. readQuery('next'))
        if (exportedTaintedSources.has(baseCallee)) {
          const info = exportedTaintedSources.get(baseCallee);
          return {
            source: `crossChunk:${baseCallee}`,
            sourceCategory: info.sourceKind || 'URL_QUERY',
            sourceLine: expr.line,
            sourceCol: expr.col,
            hops: [`${calleeName}(...)`],
            sanitizedBy: [],
            urlGuarded: false,
            prototypeGuarded: false
          };
        }

        // URL encoders
        for (const urlEnc of URL_ENCODING_CALLS) {
          if (urlEnc.test(calleeName)) {
            const inner = expr.arguments[0] ? classifyExprTaint(expr.arguments[0], env) : null;
            if (inner) {
              return {
                ...inner,
                urlGuarded: true,
                sanitizedBy: [...inner.sanitizedBy, calleeName],
                hops: [...inner.hops, `${calleeName}(...)`]
              };
            }
            return null;
          }
        }

        // Generic transform calls preserve taint (e.g., val.trim(), JSON.parse(val), atob(val))
        if (expr.callee.type === 'MemberExpression') {
          const recvTaint = classifyExprTaint(expr.callee.object, env);
          if (recvTaint && ['trim', 'toLowerCase', 'toUpperCase', 'slice', 'substring', 'split', 'replace'].includes(expr.callee.property?.name)) {
            return {
              ...recvTaint,
              hops: [...recvTaint.hops, `.${expr.callee.property.name}()`]
            };
          }
        }
        if (/^(?:JSON\.parse|atob|decodeURIComponent|String)$/i.test(calleeName) && expr.arguments[0]) {
          const argT = classifyExprTaint(expr.arguments[0], env);
          if (argT) {
            return {
              ...argT,
              hops: [...argT.hops, `${calleeName}(...)`]
            };
          }
        }
        return null;
      }

      if (expr.type === 'BinaryExpression') {
        const lt = classifyExprTaint(expr.left, env);
        const rt = classifyExprTaint(expr.right, env);
        return lt || rt || null;
      }

      if (expr.type === 'LogicalExpression') {
        const lt = classifyExprTaint(expr.left, env);
        const rt = classifyExprTaint(expr.right, env);
        return lt || rt || null;
      }

      if (expr.type === 'ConditionalExpression') {
        const ct = classifyExprTaint(expr.consequent, env);
        const at = classifyExprTaint(expr.alternate, env);
        return ct || at || null;
      }

      if (expr.type === 'UnaryExpression') {
        return classifyExprTaint(expr.argument, env);
      }

      return null;
    };

    const inspectGuardCondition = (testExpr, env, targetEnv, negatedMode = false) => {
      if (!testExpr) return;

      const markVarGuarded = (varName, kind) => {
        if (!varName || !targetEnv.has(varName)) return;
        const cur = targetEnv.get(varName);
        if (kind === 'URL') {
          targetEnv.set(varName, { ...cur, urlGuarded: true });
        } else if (kind === 'PROTOTYPE') {
          targetEnv.set(varName, { ...cur, prototypeGuarded: true });
        } else if (kind === 'SANITIZER') {
          targetEnv.set(varName, { ...cur, sanitizedBy: [...cur.sanitizedBy, 'allowlistGuard'] });
        }
      };

      const walkCond = (node, insideNegation = false) => {
        if (!node) return;
        if (node.type === 'UnaryExpression' && node.operator === '!') {
          walkCond(node.argument, !insideNegation);
          return;
        }
        if (node.type === 'LogicalExpression') {
          walkCond(node.left, insideNegation);
          walkCond(node.right, insideNegation);
          return;
        }
        if (node.type === 'BinaryExpression') {
          // Prototype guard: k !== '__proto__' && k !== 'constructor'
          if (node.left?.type === 'Identifier' && node.right?.type === 'Literal' &&
              ['__proto__', 'constructor', 'prototype'].includes(String(node.right.value))) {
            markVarGuarded(node.left.name, 'PROTOTYPE');
          }
          // new URL(v).origin === window.location.origin
          const leftChain = this.memberToString(node.left);
          if (/\.origin$/i.test(leftChain) && node.left.object?.type === 'NewExpression') {
            const urlArg = node.left.object.arguments?.[0];
            if (urlArg?.type === 'Identifier') {
              markVarGuarded(urlArg.name, 'URL');
            }
          }
        }
        if (node.type === 'CallExpression') {
          const calleeName = this.memberToString(node.callee);
          const effectiveGuard = negatedMode ? insideNegation : !insideNegation;
          // v.startsWith('/') without !startsWith('//')
          if (/\.startsWith$/i.test(calleeName) && node.callee.object?.type === 'Identifier') {
            const firstArg = node.arguments[0];
            if (firstArg?.type === 'Literal' && firstArg.value === '/' && effectiveGuard) {
              markVarGuarded(node.callee.object.name, 'URL');
            }
          }
          // ALLOWED_ORIGINS.has(v) or ALLOWLIST.includes(v)
          if (/\.(?:has|includes)$/i.test(calleeName) && /(?:ALLOW|TRUSTED|SAFE|VALID|WHITE)/i.test(calleeName)) {
            const arg0 = node.arguments[0];
            if (arg0?.type === 'Identifier' && effectiveGuard) {
              markVarGuarded(arg0.name, 'URL');
              markVarGuarded(arg0.name, 'SANITIZER');
            }
          }
          // Named validator helper or regex .test(v)
          if (GUARD_FN_REGEX.test(calleeName) && node.arguments[0]?.type === 'Identifier' && effectiveGuard) {
            markVarGuarded(node.arguments[0].name, 'URL');
            markVarGuarded(node.arguments[0].name, 'SANITIZER');
          }
          if (/\.test$/i.test(calleeName) && node.arguments[0]?.type === 'Identifier' && effectiveGuard) {
            markVarGuarded(node.arguments[0].name, 'URL');
          }
        }
      };

      walkCond(testExpr, false);
    };

    const recordSinkFlow = (sinkName, sinkContext, node, taint, extra = {}) => {
      if (!taint) return;
      const sanitized = (taint.sanitizedBy && taint.sanitizedBy.length > 0) ||
        (sinkContext === 'URL_NAVIGATION' && taint.urlGuarded);

      const flowKey = `${taint.source}->${sinkName}:${node.line}:${node.col}`;
      if (seenFlows.has(flowKey)) return;
      seenFlows.add(flowKey);

      const flow = {
        source: taint.source,
        sourceCategory: taint.sourceCategory,
        sourceLine: taint.sourceLine || node.line,
        sourceCol: taint.sourceCol || 1,
        sink: sinkName,
        sinkContext,
        sinkLine: node.line || 1,
        sinkCol: node.col || 1,
        sanitized,
        sanitizedBy: taint.sanitizedBy || [],
        urlGuarded: !!taint.urlGuarded,
        trace: [...(taint.hops || []), sinkName],
        snippet: getSnippetAtLine(node.line),
        scriptUrl: sourceUrl,
        ...extra
      };
      taintFlows.push(flow);

      // Map into high-precision Semgrep-style AST rules
      if (sinkContext === 'JAVASCRIPT_CODE' && !sanitized) {
        astRuleHits.push({
          ruleId: 'AST_DYNAMIC_EVAL_TAINTED',
          title: `Tainted Dynamic Code Execution (${sinkName})`,
          severity: 'HIGH',
          cwe: 'CWE-95',
          line: flow.sinkLine,
          column: flow.sinkCol,
          source: flow.source,
          sink: sinkName,
          trace: flow.trace.join(' -> '),
          snippet: flow.snippet,
          scriptUrl: sourceUrl
        });
      } else if ((sinkContext === 'HTML_BODY' || sinkContext === 'HTML_ATTRIBUTE') && !sanitized) {
        astRuleHits.push({
          ruleId: 'AST_DOM_XSS_UNSANITIZED',
          title: `AST Data-Flow: ${flow.source} -> ${sinkName}`,
          severity: 'HIGH',
          cwe: 'CWE-79',
          line: flow.sinkLine,
          column: flow.sinkCol,
          source: flow.source,
          sink: sinkName,
          trace: flow.trace.join(' -> '),
          snippet: flow.snippet,
          scriptUrl: sourceUrl
        });
      } else if (sinkContext === 'URL_NAVIGATION' && !sanitized) {
        astRuleHits.push({
          ruleId: 'AST_OPEN_REDIRECT_TAINTED',
          title: `Unguarded Tainted Redirect (${flow.source} -> ${sinkName})`,
          severity: 'MEDIUM',
          cwe: 'CWE-601',
          line: flow.sinkLine,
          column: flow.sinkCol,
          source: flow.source,
          sink: sinkName,
          trace: flow.trace.join(' -> '),
          snippet: flow.snippet,
          scriptUrl: sourceUrl
        });
      } else if (sinkContext === 'PROTOTYPE_GADGET' && !taint.prototypeGuarded) {
        astRuleHits.push({
          ruleId: 'AST_PROTOTYPE_DYNAMIC_KEY',
          title: `AST Tainted Dynamic Object Key Assignment`,
          severity: 'HIGH',
          cwe: 'CWE-1321',
          line: flow.sinkLine,
          column: flow.sinkCol,
          source: flow.source,
          sink: sinkName,
          trace: flow.trace.join(' -> '),
          snippet: flow.snippet,
          scriptUrl: sourceUrl
        });
      }
    };

    const bindPatternTaint = (pattern, taint, env) => {
      if (!pattern || !taint) return;
      if (pattern.type === 'Identifier') {
        env.set(pattern.name, {
          ...taint,
          hops: [...(taint.hops || []), pattern.name]
        });
      } else if (pattern.type === 'ObjectPattern') {
        for (const prop of pattern.properties || []) {
          bindPatternTaint(prop.value, {
            ...taint,
            hops: [...(taint.hops || []), `.${prop.key}`]
          }, env);
        }
      } else if (pattern.type === 'ArrayPattern') {
        for (const elem of pattern.elements || []) {
          if (elem) bindPatternTaint(elem, taint, env);
        }
      }
    };

    const hasEarlyExit = (stmt) => {
      if (!stmt) return false;
      if (stmt.type === 'ReturnStatement') return true;
      if (stmt.type === 'BlockStatement') {
        return stmt.body.some(s => s && s.type === 'ReturnStatement');
      }
      return false;
    };

    const walkExpr = (expr, env) => {
      if (!expr) return;

      if (expr.type === 'AssignmentExpression') {
        walkExpr(expr.right, env);
        const rhsTaint = classifyExprTaint(expr.right, env);

        if (expr.left?.type === 'Identifier') {
          if (rhsTaint) {
            env.set(expr.left.name, { ...rhsTaint, hops: [...rhsTaint.hops, expr.left.name] });
          } else {
            // Reassigned to clean literal/expression clears taint
            env.delete(expr.left.name);
          }
          if (/^location$/i.test(expr.left.name) && rhsTaint) {
            recordSinkFlow('location', 'URL_NAVIGATION', expr, rhsTaint);
          }
        } else if (expr.left?.type === 'MemberExpression') {
          const leftChain = this.memberToString(expr.left);
          const propName = !expr.left.computed && expr.left.property ? expr.left.property.name : '';

          if (DANGEROUS_HTML_SINKS.has(propName) && rhsTaint) {
            recordSinkFlow(propName, 'HTML_BODY', expr, rhsTaint);
          } else if (/^(?:window\.|document\.)?location\.href$/i.test(leftChain) && rhsTaint) {
            recordSinkFlow('location.href', 'URL_NAVIGATION', expr, rhsTaint);
          } else if (expr.left.computed && expr.left.property) {
            const keyTaint = classifyExprTaint(expr.left.property, env);
            if (keyTaint && !keyTaint.prototypeGuarded) {
              recordSinkFlow(`${leftChain || 'obj'}[...]`, 'PROTOTYPE_GADGET', expr, keyTaint);
            }
          }
        }
        return;
      }

      if (expr.type === 'CallExpression' || expr.type === 'NewExpression') {
        const calleeChain = this.memberToString(expr.callee);
        (expr.arguments || []).forEach(a => walkExpr(a, env));

        // 1. postMessage listener callback registration: inject event.data taint
        if (/addEventListener$/i.test(calleeChain) &&
            expr.arguments[0]?.type === 'Literal' &&
            expr.arguments[0].value === 'message' &&
            expr.arguments[1]) {
          const cb = expr.arguments[1];
          if ((cb.type === 'ArrowFunctionExpression' || cb.type === 'FunctionDeclaration') && cb.body) {
            const cbEnv = cloneEnv(env);
            const evParam = cb.params && cb.params[0];
            if (evParam && evParam.type === 'Identifier') {
              cbEnv.set(evParam.name, {
                source: 'postMessage',
                sourceCategory: 'POST_MESSAGE',
                sourceLine: cb.line,
                sourceCol: cb.col,
                hops: [`${evParam.name}.data`],
                sanitizedBy: [],
                urlGuarded: false,
                prototypeGuarded: false
              });
            }
            if (cb.body.type === 'BlockStatement') walkStmt(cb.body, cbEnv);
            else walkExpr(cb.body, cbEnv);
          }
        }

        // 2. Danger sinks
        if (/\.insertAdjacentHTML$/i.test(calleeChain) && expr.arguments[1]) {
          const t = classifyExprTaint(expr.arguments[1], env);
          if (t) recordSinkFlow('insertAdjacentHTML', 'HTML_BODY', expr, t);
        } else if (/^document\.write(?:ln)?$/i.test(calleeChain) && expr.arguments[0]) {
          const t = classifyExprTaint(expr.arguments[0], env);
          if (t) recordSinkFlow('document.write', 'HTML_BODY', expr, t);
        } else if (/^eval$/i.test(calleeChain) && expr.arguments[0]) {
          const t = classifyExprTaint(expr.arguments[0], env);
          if (t) recordSinkFlow('eval', 'JAVASCRIPT_CODE', expr, t);
        } else if (expr.type === 'NewExpression' && /^Function$/i.test(calleeChain) && expr.arguments.length > 0) {
          const lastArg = expr.arguments[expr.arguments.length - 1];
          const t = classifyExprTaint(lastArg, env);
          if (t) recordSinkFlow('new Function', 'JAVASCRIPT_CODE', expr, t);
        } else if (/^(?:window\.)?(?:setTimeout|setInterval)$/i.test(calleeChain) && expr.arguments[0]) {
          const fnKind = /setInterval/i.test(calleeChain) ? 'setInterval_string' : 'setTimeout_string';
          const t = classifyExprTaint(expr.arguments[0], env);
          if (t) recordSinkFlow(fnKind, 'JAVASCRIPT_CODE', expr, t);
        } else if (/^(?:window\.|document\.)?location\.(?:assign|replace)$/i.test(calleeChain) && expr.arguments[0]) {
          const t = classifyExprTaint(expr.arguments[0], env);
          if (t) recordSinkFlow('location.assign', 'URL_NAVIGATION', expr, t);
        } else if (/^(?:window\.)?open$/i.test(calleeChain) && expr.arguments[0]) {
          const t = classifyExprTaint(expr.arguments[0], env);
          if (t) recordSinkFlow('window.open', 'URL_NAVIGATION', expr, t);
        } else if (/\.setAttribute$/i.test(calleeChain) &&
                   expr.arguments[0]?.type === 'Literal' &&
                   DANGEROUS_ATTRS.has(String(expr.arguments[0].value).toLowerCase()) &&
                   expr.arguments[1]) {
          const t = classifyExprTaint(expr.arguments[1], env);
          if (t) recordSinkFlow('element.setAttribute', 'HTML_ATTRIBUTE', expr, t);
        } else {
          // Cross-chunk exported dangerous helper sinks (e.g. (0, utils.mountHtml)(el, taintedInput))
          const baseCallee = getBaseSymbol(calleeChain);
          if (exportedDangerSinks.has(baseCallee)) {
            const sinkInfo = exportedDangerSinks.get(baseCallee);
            for (const arg of (expr.arguments || [])) {
              const t = classifyExprTaint(arg, env);
              if (t) {
                recordSinkFlow(`crossChunk:${baseCallee}`, sinkInfo.sinkType || 'HTML_BODY', expr, t);
                break;
              }
            }
          }
        }
        return;
      }

      if (expr.type === 'ArrowFunctionExpression' || expr.type === 'FunctionDeclaration') {
        if (expr.body) {
          const fnEnv = cloneEnv(env);
          if (expr.body.type === 'BlockStatement') walkStmt(expr.body, fnEnv);
          else walkExpr(expr.body, fnEnv);
        }
        return;
      }

      if (expr.type === 'BinaryExpression' || expr.type === 'LogicalExpression') {
        walkExpr(expr.left, env);
        walkExpr(expr.right, env);
      } else if (expr.type === 'ConditionalExpression') {
        walkExpr(expr.test, env);
        walkExpr(expr.consequent, env);
        walkExpr(expr.alternate, env);
      } else if (expr.type === 'UnaryExpression') {
        walkExpr(expr.argument, env);
      } else if (expr.type === 'ObjectExpression') {
        for (const p of expr.properties || []) {
          // React dangerouslySetInnerHTML: { __html: taintedExpr }
          if (p.key === 'dangerouslySetInnerHTML' && p.value?.type === 'ObjectExpression') {
            const htmlProp = (p.value.properties || []).find(sub => sub.key === '__html');
            if (htmlProp && htmlProp.value) {
              const t = classifyExprTaint(htmlProp.value, env);
              if (t) recordSinkFlow('dangerouslySetInnerHTML', 'HTML_BODY', htmlProp, t);
            }
          }
          // Semgrep AST rule: hardcoded secret/private-key literal in AST ObjectProperty
          if (/^(?:jwtSecret|privateKey|apiSecret|clientSecret|serviceRoleKey|adminPassword)$/i.test(p.key || '') &&
              p.value?.type === 'Literal' && p.value.rawType === 'String' && String(p.value.value || '').length >= 12) {
            astRuleHits.push({
              ruleId: 'AST_HARDCODED_SENSITIVE_ASSIGN',
              title: `Hardcoded Credential Assignment ("${p.key}")`,
              severity: 'CRITICAL',
              cwe: 'CWE-798',
              line: p.line || expr.line,
              column: expr.col || 1,
              source: p.key,
              sink: 'ObjectLiteral',
              trace: `${p.key}: "<redacted>"`,
              snippet: `${p.key}: "[REDACTED]"`,
              scriptUrl: sourceUrl
            });
          }
          walkExpr(p.value, env);
        }
      } else if (expr.type === 'ArrayExpression') {
        for (const el of expr.elements || []) walkExpr(el, env);
      }
    };

    const walkStmt = (stmt, env) => {
      if (!stmt) return;
      if (stmt.type === 'BlockStatement') {
        const blockEnv = cloneEnv(env);
        for (const s of stmt.body || []) {
          walkStmt(s, blockEnv);
        }
        return;
      }

      if (stmt.type === 'VariableDeclaration') {
        for (const decl of stmt.declarations || []) {
          if (decl.init) walkExpr(decl.init, env);
          if (decl.id?.type === 'Identifier' &&
              /^(?:jwtSecret|privateKey|apiSecret|clientSecret|serviceRoleKey|adminPassword)$/i.test(decl.id.name) &&
              decl.init?.type === 'Literal' && decl.init.rawType === 'String' && String(decl.init.value || '').length >= 12) {
            astRuleHits.push({
              ruleId: 'AST_HARDCODED_SENSITIVE_ASSIGN',
              title: `Hardcoded Secret Variable ("${decl.id.name}")`,
              severity: 'CRITICAL',
              cwe: 'CWE-798',
              line: decl.line || stmt.line,
              column: stmt.col || 1,
              source: decl.id.name,
              sink: 'VariableDeclaration',
              trace: `const ${decl.id.name} = "<redacted>"`,
              snippet: `${decl.id.name} = "[REDACTED]"`,
              scriptUrl: sourceUrl
            });
          }
          const t = decl.init ? classifyExprTaint(decl.init, env) : null;
          if (t) bindPatternTaint(decl.id, t, env);
        }
        return;
      }

      if (stmt.type === 'ExpressionStatement') {
        walkExpr(stmt.expression, env);
        return;
      }

      if (stmt.type === 'FunctionDeclaration') {
        if (stmt.body) {
          const fnEnv = cloneEnv(env);
          walkStmt(stmt.body, fnEnv);
        }
        return;
      }

      if (stmt.type === 'IfStatement') {
        if (stmt.test) walkExpr(stmt.test, env);
        const thenEnv = cloneEnv(env);
        inspectGuardCondition(stmt.test, env, thenEnv, false);
        if (stmt.consequent) walkStmt(stmt.consequent, thenEnv);

        // Early-return negative guard pattern: if (!v.startsWith('/')) return; -> v is safe in remainder of current env!
        if (hasEarlyExit(stmt.consequent) && !stmt.alternate && stmt.test) {
          inspectGuardCondition(stmt.test, env, env, true);
        }

        if (stmt.alternate) {
          const elseEnv = cloneEnv(env);
          walkStmt(stmt.alternate, elseEnv);
        }
        return;
      }

      if (stmt.type === 'ControlStatement') {
        if (stmt.test) walkExpr(stmt.test, env);
        if (stmt.body) walkStmt(stmt.body, cloneEnv(env));
        return;
      }

      if (stmt.type === 'ReturnStatement') {
        if (stmt.argument) walkExpr(stmt.argument, env);
      }
    };

    const rootEnv = new Map();
    for (const stmt of ast.body || []) {
      walkStmt(stmt, rootEnv);
    }

    return {
      taintFlows,
      astRuleHits,
      lineCount: lines.length
    };
  }
}
