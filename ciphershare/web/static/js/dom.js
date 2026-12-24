// Small helpers for building the page. Text always goes in as text nodes,
// never as markup, so nothing a file or a key contains can become HTML.
const SVG_NS = 'http://www.w3.org/2000/svg';

// Set with setAttribute, because their properties do not take the same values.
const AS_ATTRIBUTE = new Set(['role', 'for', 'list', 'spellcheck', 'autocomplete', 'autocapitalize']);

function append(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name === 'class') node.className = value;
    else if (name === 'text') node.textContent = value;
    else if (name === 'dataset') Object.assign(node.dataset, value);
    else if (name.startsWith('on')) node.addEventListener(name.slice(2).toLowerCase(), value);
    else if (name.includes('-') || AS_ATTRIBUTE.has(name)) {
      node.setAttribute(name, value === true ? '' : value);
    } else node[name] = value;
  }
  return append(node, children);
}

export function svg(tag, attributes = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name === 'text') node.textContent = value;
    else if (name.startsWith('on')) node.addEventListener(name.slice(2).toLowerCase(), value);
    else node.setAttribute(name, value);
  }
  return append(node, children);
}

// Like node.append, but skips null and false instead of writing them out as text.
export function add(node, ...children) {
  return append(node, children);
}

export function clear(node) {
  node.replaceChildren();
  return node;
}

export function replace(node, ...children) {
  node.replaceChildren();
  return append(node, children);
}

let counter = 0;
export function uid(prefix = 'id') {
  counter += 1;
  return `${prefix}-${counter}`;
}
