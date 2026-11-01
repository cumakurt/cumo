// SPDX-License-Identifier: AGPL-3.0-only
// Opt-in runtime metadata only. Never inspect field values or page text.
(function () {
  const controls = [], roots = [{node: document, frames: [], shadow: []}];
  let complete = true, visited = 0;
  const bounded = (value, maximum) => Array.from(String(value || '').replace(/[\u0000-\u001f\u007f-\u009f]/g, '')).slice(0, maximum).join('');
  const visible = element => {
    if (!element.isConnected || !element.getClientRects().length) return false;
    const view = element.ownerDocument.defaultView, rect = element.getBoundingClientRect();
    if (rect.bottom <= 0 || rect.right <= 0 || rect.top >= view.innerHeight || rect.left >= view.innerWidth) return false;
    let ancestor = element;
    for (let depth = 0; ancestor && depth < 64; depth++) {
      const style = ancestor.ownerDocument.defaultView.getComputedStyle(ancestor);
      if (style.display === 'none' || ['hidden', 'collapse'].includes(style.visibility) || Number(style.opacity) === 0) return false;
      ancestor = ancestor.parentElement || ancestor.getRootNode().host;
    }
    return !ancestor;
  };
  const unique = (root, element) => {
    const valid = selector => selector.length <= 256 && !/[\u0000-\u001f\u007f-\u009f]/.test(selector)
      && root.querySelectorAll(selector).length === 1 && root.querySelector(selector) === element;
    if (element.id) {
      const selector = '#' + CSS.escape(element.id);
      if (valid(selector)) return selector;
    }
    const parts = [];
    let current = element;
    for (let depth = 0; current && depth < 64; depth++) {
      const tag = CSS.escape(current.localName);
      const siblings = current.parentNode && current.parentNode.children;
      if (!tag || !siblings) break;
      let ordinal = 0;
      for (const sibling of siblings) {
        if (sibling.localName === current.localName) ordinal++;
        if (sibling === current) break;
      }
      parts.unshift(tag + ':nth-of-type(' + ordinal + ')');
      const selector = parts.join(' > ');
      if (selector.length > 256) return null;
      if (valid(selector)) return selector;
      current = current.parentElement;
    }
    return null;
  };
  const queue = root => {
    if (roots.length >= 16) complete = false;
    else roots.push(root);
  };
  for (let index = 0; index < roots.length && complete; index++) {
    const {node, frames, shadow} = roots[index];
    // TreeWalker avoids allocating an unbounded querySelectorAll result for the page.
    const walker = node.ownerDocument ? node.ownerDocument.createTreeWalker(node, 1) : node.createTreeWalker(node, 1);
    for (let element = walker.nextNode(); element; element = walker.nextNode()) {
      if (++visited > 2048) { complete = false; break; }
      if (!visible(element)) continue;
      const tag = element.tagName;
      let selector;
      const locate = () => selector === undefined ? (selector = unique(node, element)) : selector;
      if (['INPUT', 'TEXTAREA', 'BUTTON', 'A', 'FORM'].includes(tag)) {
        if (controls.length >= 64 || !locate()) { complete = false; break; }
        const label = bounded(element.getAttribute('aria-label') || element.getAttribute('name') || element.getAttribute('id') || tag.toLowerCase(), 80);
        const kind = bounded(element.type || (tag === 'FORM' ? element.method : tag.toLowerCase()), 32);
        controls.push({element: {frames, shadow, selector}, tag, kind, label});
      }
      if (element.shadowRoot && shadow.length < 4) {
        if (!locate()) { complete = false; break; }
        queue({node: element.shadowRoot, frames, shadow: [...shadow, selector]});
      }
      // Locator resolves every frame before every shadow. Frames inside shadows
      // cannot be represented safely by that contract and are deliberately omitted.
      if (tag === 'IFRAME' && frames.length < 2 && shadow.length === 0) {
        let child;
        try {
          child = element.contentDocument;
          if (!child || child.location.origin !== location.origin) continue;
        } catch (_) { continue; }
        if (!locate()) { complete = false; break; }
        queue({node: child, frames: [...frames, selector], shadow: []});
      }
    }
  }
  return {controls, complete};
})()
