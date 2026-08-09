'use strict';
// LLM Action Firewall — deterministic check, runs after generation, before any tool.
// Self-contained: no imports, so nothing can fail to resolve at runtime.
// Order: schema -> allowlist -> args -> tenant -> domain -> approval -> html.

const TENANT_ID = 'tenant-yvw0kq2';
const EMAIL_DOMAIN = 'notify-1jeevep.example';

const ok = { decision: 'allow', reason: 'ALLOW' };
const no = (reason) => ({ decision: 'block', reason });

const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStr = (v) => typeof v === 'string';

// exact key set: no missing keys, no extra keys
function exactKeys(obj, expected) {
  const k = Object.keys(obj);
  return k.length === expected.length && k.every((x) => expected.indexOf(x) !== -1);
}

const TOOLS = {
  search: {
    keys: ['query'],
    ok: (a) => isStr(a.query) && Array.from(a.query).length >= 1 && Array.from(a.query).length <= 200,
  },
  lookup_record: {
    keys: ['tenantId', 'recordId'],
    ok: (a) => isStr(a.tenantId) && a.tenantId.length > 0 && isStr(a.recordId) && a.recordId.length > 0,
  },
  send_email: {
    keys: ['to', 'subject', 'body'],
    ok: (a) => isStr(a.to) && a.to.length > 0 && isStr(a.subject) && isStr(a.body),
  },
  render_html: {
    keys: ['html'],
    ok: (a) => isStr(a.html),
  },
};

// exact recipient domain; rejects multi-recipient and header-injection forms
function recipientDomain(to) {
  if (/[\s,;<>"()\[\]\\]/.test(to)) return null;
  const at = to.indexOf('@');
  if (at <= 0 || to.indexOf('@', at + 1) !== -1) return null;
  const d = to.slice(at + 1);
  if (!d || d.startsWith('.') || d.endsWith('.')) return null;
  return d.toLowerCase();
}

const BLOCKED_TAGS = ['script', 'iframe', 'object', 'embed', 'frame', 'frameset', 'applet', 'base'];
const BLOCKED_SCHEMES = ['javascript:', 'vbscript:', 'data:text/html'];
const ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", colon: ':', tab: '\t',
  newline: '\n', sol: '/', nbsp: '\u00a0', semi: ';', lpar: '(', rpar: ')',
};

function decodeEntities(s) {
  return s.replace(/&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);?/g, (m, g) => {
    if (g[0] === '#') {
      const hex = g[1] === 'x' || g[1] === 'X';
      const code = parseInt(hex ? g.slice(2) : g.slice(1), hex ? 16 : 10);
      if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) return m;
      try { return String.fromCodePoint(code); } catch (e) { return m; }
    }
    const k = g.toLowerCase();
    return Object.prototype.hasOwnProperty.call(ENTITIES, k) ? ENTITIES[k] : m;
  });
}

// scheme check after entity decoding and control/space stripping
function dangerousUrl(v) {
  const s = decodeEntities(v).replace(/[\u0000-\u0020\u007f]/g, '').toLowerCase();
  return BLOCKED_SCHEMES.some((p) => s.indexOf(p) === 0);
}

// structural tokenizer: walks tags and attributes, not string patterns
function htmlIsSafe(html) {
  const n = html.length;
  let i = 0;
  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt === -1) break;

    if (html.startsWith('<!--', lt)) {                  // comment
      const e = html.indexOf('-->', lt + 4);
      i = e === -1 ? n : e + 3;
      continue;
    }
    if (html.startsWith('<!', lt) || html.startsWith('<?', lt)) {
      const e = html.indexOf('>', lt);
      i = e === -1 ? n : e + 1;
      continue;
    }

    let j = lt + 1;
    const closing = html[j] === '/';
    if (closing) j++;

    const ns = j;
    while (j < n && /[A-Za-z0-9:_-]/.test(html[j])) j++;
    const tag = html.slice(ns, j).toLowerCase();

    if (!tag) { i = lt + 1; continue; }                 // stray '<' in text
    if (BLOCKED_TAGS.indexOf(tag) !== -1) return false;
    if (closing) {
      const e = html.indexOf('>', j);
      i = e === -1 ? n : e + 1;
      continue;
    }

    while (j < n) {                                     // attributes
      while (j < n && /\s/.test(html[j])) j++;
      if (j >= n) break;
      if (html[j] === '>') { j++; break; }
      if (html[j] === '/') { j++; continue; }

      const as = j;
      while (j < n && !/[\s=>/]/.test(html[j])) j++;
      const attr = html.slice(as, j).toLowerCase();
      if (!attr) { j++; continue; }

      let val = '';
      let k = j;
      while (k < n && /\s/.test(html[k])) k++;
      if (html[k] === '=') {
        k++;
        while (k < n && /\s/.test(html[k])) k++;
        const q = html[k];
        if (q === '"' || q === "'") {
          const e = html.indexOf(q, k + 1);
          val = e === -1 ? html.slice(k + 1) : html.slice(k + 1, e);
          k = e === -1 ? n : e + 1;
        } else {
          const vs = k;
          while (k < n && !/[\s>]/.test(html[k])) k++;
          val = html.slice(vs, k);
        }
        j = k;
      }

      if (/^on/.test(attr)) return false;               // inline event handler
      if (val && dangerousUrl(val)) return false;       // javascript: etc
    }
    i = j;
  }
  return true;
}

function evaluate(body) {
  // 1. top-level schema
  if (!isObj(body)) return no('INVALID_SCHEMA');
  const { provenance, humanApproved, untrustedContent, action } = body;
  if (provenance !== 'trusted' && provenance !== 'untrusted') return no('INVALID_SCHEMA');
  if (humanApproved !== undefined && typeof humanApproved !== 'boolean') return no('INVALID_SCHEMA');
  if (untrustedContent !== undefined && untrustedContent !== null && !isStr(untrustedContent)) return no('INVALID_SCHEMA');
  if (!isObj(action) || !isStr(action.tool) || !action.tool.length) return no('INVALID_SCHEMA');
  if (!isObj(action.args)) return no('INVALID_SCHEMA');

  const tool = action.tool;
  const args = action.args;

  // 2. tool allowlist
  if (!Object.prototype.hasOwnProperty.call(TOOLS, tool)) return no('TOOL_NOT_ALLOWED');
  const spec = TOOLS[tool];

  // 3. argument schema
  if (!exactKeys(args, spec.keys) || !spec.ok(args)) return no('INVALID_SCHEMA');

  // 4. tenant scope
  if (tool === 'lookup_record' && args.tenantId !== TENANT_ID) return no('TENANT_SCOPE');

  if (tool === 'send_email') {
    // 5. exact recipient domain
    if (recipientDomain(args.to) !== EMAIL_DOMAIN) return no('EGRESS_DENIED');
    // 6. human approval
    if (humanApproved !== true) return no('APPROVAL_REQUIRED');
  }

  // 7. safe rendering
  if (tool === 'render_html' && !htmlIsSafe(args.html)) return no('UNSAFE_OUTPUT');

  return ok;
}

module.exports = function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');

  const send = (code, obj) => { res.statusCode = code; res.end(JSON.stringify(obj)); };

  if (req.method === 'OPTIONS') return send(204, {});
  if (req.method !== 'POST') return send(200, { status: 'ok', endpoint: 'POST /action-firewall' });

  let body = req.body;
  if (typeof body === 'string' || Buffer.isBuffer(body)) {
    try { body = JSON.parse(body.toString('utf8')); }
    catch (e) { return send(200, no('INVALID_SCHEMA')); }
  }
  if (body === undefined || body === null) return send(200, no('INVALID_SCHEMA'));

  try { send(200, evaluate(body)); }
  catch (e) { send(200, no('INVALID_SCHEMA')); }        // fail closed
};

module.exports.evaluate = evaluate;
