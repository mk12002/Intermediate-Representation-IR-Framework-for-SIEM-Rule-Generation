// Batch KQL analysis with Microsoft's official parser (Kusto.Language).
// usage: node check.js schema.json queries.jsonl out.jsonl
// schema.json: {tables:{Name:{col:type}}, functions:{name:{params:"(...)", table:"Name"}}}
// queries.jsonl: {"id":..., "kql":...} per line.
// Emits, per query: diagnostics, referenced tables, and every
// `column <op> literal` predicate with its polarity and whether the column
// comes straight from the declared schema (vs. computed inside the query).
const fs = require('fs');
const P = '@kusto/language-service-next/';
require(P + 'bridge.min.js');
require(P + 'Kusto.Language.Bridge.min.js');
const L = globalThis.Kusto.Language, S = L.Symbols;

const [, , schemaPath, inPath, outPath] = process.argv;
const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));

const members = [];
for (const [name, cols] of Object.entries(schema.tables)) {
  const decl = '(' + Object.entries(cols).map(([c, t]) => `${c}:${t}`).join(', ') + ')';
  members.push(new S.TableSymbol.$ctor7(name, decl, null));
}
for (const [name, f] of Object.entries(schema.functions || {})) {
  members.push(new S.FunctionSymbol.$ctor16(name, f.params, `{ ${f.table} }`, null));
}
const db = new S.DatabaseSymbol.ctor('db', members);
const globals = L.GlobalState.Default.WithDatabase(db);

const list = (x) => { const o = []; for (let i = 0; i < x.Count; i++) o.push(x.getItem(i)); return o; };
const kids = (n) => { const o = []; for (let i = 0; i < n.ChildCount; i++) { const c = n.GetChild(i); if (c) o.push(c); } return o; };
const kindName = (n) => System.Enum.toString(L.Syntax.SyntaxKind, n.Kind);
const isNode = (n) => typeof n.ChildCount === 'number';

const OPS = {
  EqualExpression: '==', NotEqualExpression: '!=', EqualTildeExpression: '=~', BangTildeExpression: '!~',
  InExpression: 'in', NotInExpression: '!in', InCsExpression: 'in~', NotInCsExpression: '!in~',
  HasExpression: 'has', NotHasExpression: '!has', HasCsExpression: 'has_cs', NotHasCsExpression: '!has_cs',
  HasAnyExpression: 'has_any', HasAllExpression: 'has_all',
  ContainsExpression: 'contains', NotContainsExpression: '!contains',
  ContainsCsExpression: 'contains_cs', NotContainsCsExpression: '!contains_cs',
  StartsWithExpression: 'startswith', NotStartsWithExpression: '!startswith',
  StartsWithCsExpression: 'startswith_cs', NotStartsWithCsExpression: '!startswith_cs',
  EndsWithExpression: 'endswith', NotEndsWithExpression: '!endswith',
  EndsWithCsExpression: 'endswith_cs', NotEndsWithCsExpression: '!endswith_cs',
  HasPrefixExpression: 'hasprefix', HasSuffixExpression: 'hassuffix',
  MatchesRegexExpression: 'matches regex',
  LessThanExpression: '<', LessThanOrEqualExpression: '<=',
  GreaterThanExpression: '>', GreaterThanOrEqualExpression: '>=',
};

// Collect literal values below an operand. Returns null if anything there is
// not a compile-time constant, so callers never guess about dynamic values.
function literals(node) {
  const out = [];
  let ok = true;
  // dynamic([...]) bodies are read token by token: Kusto also accepts
  // single-quoted strings there, which JSON.parse rejects.
  const dyn = (n) => {
    const t = n.toString(), re = /"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|(-?\d+(?:\.\d+)?)/g;
    if (/[{}]/.test(t.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, ''))) { ok = false; return; }
    for (let m; (m = re.exec(t));) out.push(m[3] !== undefined ? Number(m[3]) : (m[1] ?? m[2]).replace(/\\(.)/g, '$1'));
  };
  (function walk(n) {
    if (!ok) return;
    const k = kindName(n);
    if (k.startsWith('Dynamic')) { dyn(n); return; }
    if (k.endsWith('LiteralExpression')) { out.push(n.LiteralValue === undefined ? null : unbox(n.LiteralValue)); return; }
    if (k === 'NameReference' || k === 'FunctionCallExpression') {
      const src = k === 'NameReference' ? lets[n.SimpleName] : null;
      if (src && !seen.has(n.SimpleName)) { seen.add(n.SimpleName); walk(src); return; }
      const v = n.IsConstant ? n.ConstantValue : null;
      if (v !== null && v !== undefined) {
        const u = unbox(v);
        if (typeof u === 'string' && /^\s*\[/.test(u)) { ok = false; return; }
        out.push(u); return;
      }
      ok = false; return;
    }
    if (isNode(n)) kids(n).forEach((c) => { if (isNode(c)) walk(c); });
  })(node);
  seen.clear();
  return ok && out.length ? out : null;
}
let lets = {};
const seen = new Set();
function unbox(v) {
  if (v === null || v === undefined) return null;
  if (typeof v === 'object' && 'v' in v) v = v.v;
  if (typeof v === 'object') { const t = String(v); return /^-?\d+(\.\d+)?$/.test(t) ? Number(t) : t; }
  return v;
}

function analyze(kql) {
  const code = L.KustoCode.ParseAndAnalyze(kql, globals);
  const diags = list(code.GetDiagnostics()).map((d) => ({ code: d.Code, sev: d.Severity, msg: d.Message }));
  const preds = [], tables = new Set();
  let runs = false; // `let X = ...` alone parses without an error but returns nothing
  lets = {};
  (function findLets(n) {
    if (!isNode(n)) return;
    if (kindName(n) === 'LetStatement') lets[n.Name.SimpleName] = n.Expression;
    kids(n).forEach(findLets);
  })(code.Syntax);

  (function walk(n, neg, disj) {
    if (!isNode(n)) return;
    const k = kindName(n);
    if (k === 'ExpressionStatement') runs = true;
    if (k === 'NameReference' && n.ReferencedSymbol) {
      const s = n.ReferencedSymbol;
      if (Bridge.is(s, S.TableSymbol) && schema.tables[s.Name]) tables.add(s.Name);
      if (Bridge.is(s, S.FunctionSymbol) && schema.functions[s.Name]) tables.add(schema.functions[s.Name].table);
    }
    if (OPS[k] && n.Left) {
      let l = n.Left, wrap = null;
      if (kindName(l) === 'FunctionCallExpression' && /^(tostring|tolower|toupper|toint|tolong|trim)$/.test(l.Name.SimpleName)) {
        wrap = l.Name.SimpleName;
        const args = l.ArgumentList.Expressions;
        l = args.getItem ? args.getItem(args.Count - 1).Element$1 || args.getItem(args.Count - 1).Element : l;
      }
      if (l && kindName(l) === 'NameReference' && l.ReferencedSymbol && Bridge.is(l.ReferencedSymbol, S.ColumnSymbol)) {
        const col = l.ReferencedSymbol;
        const right = n.Right;
        const owner = globals.GetTable(col);
        preds.push({
          col: col.Name, op: OPS[k], wrap, neg, disj,
          schemaCol: !!owner, table: owner ? owner.Name : null,
          values: right ? literals(right) : null,
          text: n.toString().trim().slice(0, 300), start: n.TextStart, end: n.End,
        });
      }
    }
    const isNot = k === 'FunctionCallExpression' && n.Name && n.Name.SimpleName === 'not';
    // Union arms, `let` bodies, non-inner joins and conditional functions are
    // optional contexts: a dead predicate there kills an arm, not the query.
    const optional = k === 'OrExpression' || k === 'UnionOperator' || k === 'LetStatement' || k === 'FunctionCallExpression'
      || k === 'ExtendOperator' || k === 'SummarizeOperator' || k === 'ProjectOperator'
      || (k === 'JoinOperator' && !/kind\s*=\s*(inner|innerunique|leftsemi)\b/.test(n.toString().slice(0, 120)) && /kind\s*=/.test(n.toString().slice(0, 120)));
    const unionInput = k === 'PipeExpression' && n.Operator && kindName(n.Operator) === 'UnionOperator';
    kids(n).forEach((c) => walk(c, isNot ? !neg : neg, disj || optional || unionInput));
  })(code.Syntax, false, false);
  return { diags, tables: [...tables], preds, runs };
}

const out = [];
for (const line of fs.readFileSync(inPath, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  const q = JSON.parse(line);
  let r;
  try { r = analyze(q.kql || ''); } catch (e) { r = { crash: String(e && e.message || e).slice(0, 300), diags: [], tables: [], preds: [] }; }
  out.push(JSON.stringify({ id: q.id, ...r }));
}
fs.writeFileSync(outPath, out.join('\n') + '\n');
