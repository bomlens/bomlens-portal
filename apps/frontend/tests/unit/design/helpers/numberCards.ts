// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Structural detector for number cards (design principle 1).
 *
 * A number card is a bordered box whose main content is one number. The
 * detector reads JSX with the TypeScript compiler API and never matches on
 * component names, so a card renamed from `KpiTile` to `Stat` is still a card
 * and a component called `Tile` that holds a table is not.
 *
 * Definitions, all evaluated inside one component body:
 *
 * - Bordered container: a `<Card>` element, a Primer `<Box>` with a border
 *   prop, or any element whose classes carry both `border` (or `border-N`)
 *   and a `rounded*` class.
 * - Value node: an element that holds a number as its content. Either its
 *   classes carry `tabular-nums`, or it is emphasised (`font-semibold`,
 *   `font-bold`, `font-mono` or `text-lg` and larger, and not muted) and its
 *   only child is one expression that reads as a number (an identifier such
 *   as `value` or `count`, or a formatting call such as `formatNumber(..)`).
 *   A same-file component whose root element is a value node counts as one
 *   where it is used (`<NumberDelta />`).
 * - Number card: the nearest bordered container above a value node, when
 *   that container holds no heading, table or list, and the value node sits
 *   no deeper than four elements below it and outside any table cell or list
 *   item. Headings (`h1`-`h6`, `PageTitle`, `SectionTitle`) are never value
 *   nodes.
 *
 * Each card is reported once, at the container's line, together with the
 * name of the component whose body draws it.
 */
import ts from "typescript";

export interface NumberCardHit {
  /** Path relative to apps/frontend, POSIX separators. */
  file: string;
  /** 1-based line of the bordered container. */
  line: number;
  /** Name of the component (or function) whose body renders the card. */
  component: string;
}

type JsxNode = ts.JsxElement | ts.JsxSelfClosingElement;

const HEADING_TAGS = new Set(["h1", "h2", "h3", "h4", "h5", "h6", "PageTitle", "SectionTitle"]);
/** A box holding any of these is a panel, a list or a fact sheet, not a card around one number. */
const BLOCKING_TAGS = new Set(["table", "thead", "tbody", "ul", "ol", "form", "dl"]);
const CELL_TAGS = new Set(["td", "th", "li"]);
const EMPHASIS = /^(?:font-semibold|font-bold|font-mono|text-(?:lg|[2-9]?xl))$/;
/** `tabular-nums` alone marks aligned digits in a row or a footnote; a card's number is also weighted or large. */
const WEIGHTED = /^(?:font-medium|font-semibold|font-bold|font-mono|text-(?:lg|[2-9]?xl))$/;
const NUMBERISH_NAME = /(?:value|count|total|score|delta|number|num|amount|percent|rate)$/i;
const NUMBER_FORMATTER = /^(?:format\w*|toFixed|toLocaleString|toString|String|Number)$/;
const MAX_DEPTH = 4;

function tagName(node: JsxNode): string {
  const opening = ts.isJsxElement(node) ? node.openingElement : node;
  return opening.tagName.getText();
}

function attributes(node: JsxNode): ts.JsxAttributes {
  return (ts.isJsxElement(node) ? node.openingElement : node).attributes;
}

function attribute(node: JsxNode, name: string): ts.JsxAttribute | undefined {
  for (const prop of attributes(node).properties) {
    if (ts.isJsxAttribute(prop) && prop.name.getText() === name) return prop;
  }
  return undefined;
}

/** Every string that can reach `className`, from literals, `cn(..)` args, ternaries and templates. */
function classTokens(node: JsxNode): Set<string> {
  const attr = attribute(node, "className");
  const tokens = new Set<string>();
  if (!attr?.initializer) return tokens;
  const add = (text: string) => {
    for (const t of text.split(/\s+/)) if (t) tokens.add(t);
  };
  const visit = (n: ts.Node) => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) add(n.text);
    else if (ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) add(n.text);
    n.forEachChild(visit);
  };
  const init = attr.initializer;
  // `className={className}`: follow a local variable to its initializer.
  if (ts.isJsxExpression(init) && init.expression && ts.isIdentifier(init.expression)) {
    const declaration = localDeclaration(node, init.expression.text);
    if (declaration?.initializer) visit(declaration.initializer);
  }
  visit(init);
  return tokens;
}

function enclosingFunction(node: ts.Node): ts.Node | undefined {
  for (let n = node.parent; n; n = n.parent) if (isFunctionBoundary(n)) return n;
  return undefined;
}

/** The `const name = ...` declared in the function around `node`, if any. */
function localDeclaration(node: ts.Node, name: string): ts.VariableDeclaration | undefined {
  const scope = enclosingFunction(node);
  if (!scope) return undefined;
  let found: ts.VariableDeclaration | undefined;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name) found = n;
    else n.forEachChild(visit);
  };
  scope.forEachChild(visit);
  return found;
}

/** `md:hover:font-semibold` -> `font-semibold`. Arbitrary values keep their brackets. */
function base(token: string): string {
  const parts = token.split(/:(?![^[]*\])/);
  return parts[parts.length - 1];
}

function hasClass(tokens: Set<string>, test: (t: string) => boolean): boolean {
  for (const t of tokens) if (test(base(t))) return true;
  return false;
}

function isBorderedContainer(node: JsxNode): boolean {
  const tag = tagName(node);
  if (tag === "Card") return true;
  if (tag === "Box" && (attribute(node, "borderWidth") || attribute(node, "borderStyle"))) return true;
  const tokens = classTokens(node);
  return (
    hasClass(tokens, (t) => t === "border" || /^border-\d$/.test(t)) &&
    hasClass(tokens, (t) => t === "rounded" || t.startsWith("rounded-"))
  );
}

function meaningfulChildren(node: JsxNode): ts.JsxChild[] {
  if (!ts.isJsxElement(node)) return [];
  return node.children.filter((c) => !(ts.isJsxText(c) && c.containsOnlyTriviaWhiteSpaces));
}

function isNumberish(expr: ts.Expression): boolean {
  if (ts.isParenthesizedExpression(expr)) return isNumberish(expr.expression);
  if (ts.isNumericLiteral(expr)) return true;
  if (ts.isIdentifier(expr)) return NUMBERISH_NAME.test(expr.text);
  if (ts.isPropertyAccessExpression(expr)) return NUMBERISH_NAME.test(expr.name.text);
  if (ts.isCallExpression(expr)) {
    const callee = expr.expression;
    const name = ts.isIdentifier(callee)
      ? callee.text
      : ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : "";
    return NUMBER_FORMATTER.test(name);
  }
  if (ts.isConditionalExpression(expr)) return isNumberish(expr.whenTrue) || isNumberish(expr.whenFalse);
  return false;
}

/** The value-node test on one element, without the same-file component lookup. */
function isPlainValueNode(node: JsxNode): boolean {
  if (HEADING_TAGS.has(tagName(node))) return false;
  const tokens = classTokens(node);
  if (hasClass(tokens, (t) => t === "tabular-nums")) return hasClass(tokens, (t) => WEIGHTED.test(t));
  if (!hasClass(tokens, (t) => EMPHASIS.test(t))) return false;
  if (hasClass(tokens, (t) => t === "text-muted-foreground")) return false;
  const children = meaningfulChildren(node);
  if (children.length !== 1) return false;
  const only = children[0];
  return ts.isJsxExpression(only) && only.expression !== undefined && isNumberish(only.expression);
}

/** The JSX a function-like returns at its top level (first `return` or the arrow body). */
function rootJsx(fn: ts.SignatureDeclaration): JsxNode | undefined {
  const unwrap = (e: ts.Node | undefined): JsxNode | undefined => {
    while (e && ts.isParenthesizedExpression(e)) e = e.expression;
    return e && (ts.isJsxElement(e) || ts.isJsxSelfClosingElement(e)) ? e : undefined;
  };
  const body = (fn as ts.FunctionLikeDeclarationBase).body;
  if (!body) return undefined;
  if (!ts.isBlock(body)) return unwrap(body);
  for (const statement of body.statements) {
    if (ts.isReturnStatement(statement)) return unwrap(statement.expression);
  }
  return undefined;
}

/** Name of the component a node belongs to: the nearest named function or variable. */
function componentName(node: ts.Node): string {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    if (ts.isFunctionDeclaration(n) && n.name) return n.name.text;
    if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && ts.isVariableDeclaration(n.parent)) {
      return n.parent.name.getText();
    }
    if (ts.isVariableDeclaration(n)) return n.name.getText();
  }
  return "<module>";
}

function isFunctionBoundary(n: ts.Node): boolean {
  return ts.isFunctionDeclaration(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n);
}

/** Same-file components whose root is a value node and not itself a bordered box. */
function valueComponents(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const visit = (n: ts.Node) => {
    let name: string | undefined;
    let fn: ts.SignatureDeclaration | undefined;
    if (ts.isFunctionDeclaration(n) && n.name) {
      name = n.name.text;
      fn = n;
    } else if (
      ts.isVariableDeclaration(n) &&
      n.initializer &&
      (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))
    ) {
      name = n.name.getText();
      fn = n.initializer;
    }
    if (name && fn && /^[A-Z]/.test(name)) {
      const root = rootJsx(fn);
      if (root && !isBorderedContainer(root) && isPlainValueNode(root)) names.add(name);
    }
    n.forEachChild(visit);
  };
  visit(sf);
  return names;
}

/** A `CardTitle` used as a title: not muted (a label) and not holding the number itself. */
function isTitle(node: JsxNode): boolean {
  if (tagName(node) !== "CardTitle") return false;
  const tokens = classTokens(node);
  return !hasClass(tokens, (t) => t === "text-muted-foreground") && !isPlainValueNode(node);
}

function jsxDescendants(node: JsxNode, out: JsxNode[] = []): JsxNode[] {
  const visit = (n: ts.Node) => {
    if (n !== node && (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n))) out.push(n);
    if (n !== node && isFunctionBoundary(n)) return;
    n.forEachChild(visit);
  };
  visit(node);
  return out;
}

/**
 * JSX ancestors of `node` up to (not including) the enclosing function. When
 * the walk leaves a local `const body = (<>...</>)`, it continues from the
 * first place `{body}` is rendered, so a box assembled from a fragment
 * variable is still seen as the box around its content.
 */
function jsxAncestors(node: ts.Node): JsxNode[] {
  const out: JsxNode[] = [];
  const visited = new Set<ts.Node>();
  let n: ts.Node | undefined = node.parent;
  while (n && !isFunctionBoundary(n) && !visited.has(n)) {
    visited.add(n);
    if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n)) out.push(n);
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
      const use = renderSite(n, n.name.text);
      if (use) {
        n = use;
        continue;
      }
    }
    n = n.parent;
  }
  return out;
}

/** The first `{name}` child expression in the function that declares `name`. */
function renderSite(declaration: ts.VariableDeclaration, name: string): ts.Node | undefined {
  const scope = enclosingFunction(declaration);
  if (!scope) return undefined;
  let found: ts.Node | undefined;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isJsxExpression(n) && n.expression && ts.isIdentifier(n.expression) && n.expression.text === name) {
      found = n;
    } else n.forEachChild(visit);
  };
  scope.forEachChild(visit);
  return found;
}

export function findNumberCards(source: string, file: string): NumberCardHit[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const local = valueComponents(sf);
  const isValueNode = (node: JsxNode) => isPlainValueNode(node) || local.has(tagName(node));

  const seen = new Set<JsxNode>();
  const hits: NumberCardHit[] = [];

  const visit = (n: ts.Node) => {
    if ((ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n)) && isValueNode(n)) {
      const ancestors = jsxAncestors(n);
      const depth = ancestors.findIndex(isBorderedContainer);
      if (depth >= 0 && depth < MAX_DEPTH) {
        const container = ancestors[depth];
        const between = ancestors.slice(0, depth);
        const inCell = [n, ...between].some((a) => CELL_TAGS.has(tagName(a)));
        const blocked = [container, ...jsxDescendants(container)].some((d) => {
          const tag = tagName(d);
          return HEADING_TAGS.has(tag) || BLOCKING_TAGS.has(tag) || isTitle(d);
        });
        if (!inCell && !blocked && !seen.has(container)) {
          seen.add(container);
          hits.push({
            file,
            line: sf.getLineAndCharacterOfPosition(container.getStart(sf)).line + 1,
            component: componentName(container),
          });
        }
      }
    }
    n.forEachChild(visit);
  };
  visit(sf);
  return hits;
}

export interface AllowlistEntry {
  /** Path relative to apps/frontend. */
  file: string;
  /** Component whose body draws the card. */
  component: string;
  /** One line: why it is still here and which step removes it. */
  reason: string;
}

export interface AllowlistCheck {
  /** Cards that no allowlist entry covers: new number cards. */
  unexpected: NumberCardHit[];
  /** Allowlist entries that no longer match any detected card. */
  stale: AllowlistEntry[];
}

export function checkAllowlist(hits: NumberCardHit[], allowlist: AllowlistEntry[]): AllowlistCheck {
  const covers = (e: AllowlistEntry, h: NumberCardHit) => e.file === h.file && e.component === h.component;
  return {
    unexpected: hits.filter((h) => !allowlist.some((e) => covers(e, h))),
    stale: allowlist.filter((e) => !hits.some((h) => covers(e, h))),
  };
}
