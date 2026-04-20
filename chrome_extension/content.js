/**
 * XPath Hunter Pro — Content Script
 * Injected into every page. Activates on toggle from popup.
 */

(function () {
  let active = false;
  let captured = [];
  let highlightEl = null;
  let overlayDiv = null;
  let tooltipDiv = null;

  // ── XPath generator ──────────────────────────────────────────────────────
  function getXPath(el) {
    if (!el || el.nodeType !== 1) return '';
    if (el.id && /^[a-zA-Z][a-zA-Z0-9_:-]*$/.test(el.id)) {
      return `//*[@id="${el.id}"]`;
    }
    const uniqueAttrs = ['data-testid', 'data-cy', 'data-id', 'name', 'aria-label', 'placeholder'];
    for (const attr of uniqueAttrs) {
      const val = el.getAttribute(attr);
      if (val) {
        const hits = document.querySelectorAll(`[${attr}]`);
        const matches = [...hits].filter(e => e.getAttribute(attr) === val);
        if (matches.length === 1) return `//${el.tagName.toLowerCase()}[@${attr}="${val}"]`;
      }
    }
    function path(node) {
      if (!node || node === document.documentElement) return '';
      const tag = node.tagName.toLowerCase();
      if (node.id && /^[a-zA-Z]/.test(node.id)) return `//*[@id="${node.id}"]`;
      const sibs = [...(node.parentNode?.children || [])].filter(s => s.tagName === node.tagName);
      const idx = sibs.length > 1 ? `[${sibs.indexOf(node) + 1}]` : '';
      return path(node.parentNode) + '/' + tag + idx;
    }
    return path(el);
  }

  function getCSSSelector(el) {
    if (el.id && /^[a-zA-Z]/.test(el.id)) return `#${el.id}`;
    function path(node) {
      if (!node || node.tagName === 'HTML') return 'html';
      if (node.id) return `#${node.id}`;
      const tag = node.tagName.toLowerCase();
      const sibs = [...(node.parentNode?.children || [])].filter(s => s.tagName === node.tagName);
      const nth = sibs.length > 1 ? `:nth-of-type(${sibs.indexOf(node) + 1})` : '';
      return path(node.parentNode) + ' > ' + tag + nth;
    }
    return path(el);
  }

  // ── Overlay helpers ───────────────────────────────────────────────────────
  function createOverlay() {
    const d = document.createElement('div');
    d.id = '__xph_overlay';
    Object.assign(d.style, {
      position: 'fixed', top: 0, left: 0, width: '100%', height: '100%',
      zIndex: 2147483645, pointerEvents: 'none'
    });
    document.body.appendChild(d);
    return d;
  }

  function createTooltip() {
    const t = document.createElement('div');
    t.id = '__xph_tooltip';
    Object.assign(t.style, {
      position: 'fixed', zIndex: 2147483647,
      background: '#0F1117', color: '#FF5722',
      fontFamily: 'Consolas, monospace', fontSize: '11px',
      padding: '6px 10px', borderRadius: '4px',
      border: '1px solid #FF5722', maxWidth: '400px',
      pointerEvents: 'none', display: 'none',
      lineHeight: '1.6', whiteSpace: 'pre'
    });
    document.body.appendChild(t);
    return t;
  }

  function highlightElement(el) {
    if (highlightEl === el) return;
    clearHighlight();
    highlightEl = el;
    const rect = el.getBoundingClientRect();
    if (!overlayDiv) overlayDiv = createOverlay();
    const box = document.createElement('div');
    box.className = '__xph_box';
    Object.assign(box.style, {
      position: 'fixed',
      top: rect.top + 'px', left: rect.left + 'px',
      width: rect.width + 'px', height: rect.height + 'px',
      outline: '2px solid #FF5722',
      background: 'rgba(255,87,34,0.08)',
      pointerEvents: 'none', transition: 'all 0.08s'
    });
    overlayDiv.appendChild(box);

    // Tooltip
    if (!tooltipDiv) tooltipDiv = createTooltip();
    const xpath = getXPath(el);
    const css = getCSSSelector(el);
    const tag = el.tagName.toLowerCase();
    const id = el.id ? `#${el.id}` : '';
    tooltipDiv.textContent = `<${tag}${id}>\nXPath: ${xpath}\nCSS:   ${css}`;
    let tx = rect.left, ty = rect.bottom + 6;
    if (ty + 80 > window.innerHeight) ty = rect.top - 86;
    if (tx + 420 > window.innerWidth) tx = window.innerWidth - 430;
    Object.assign(tooltipDiv.style, { top: ty + 'px', left: tx + 'px', display: 'block' });
  }

  function clearHighlight() {
    highlightEl = null;
    if (overlayDiv) [...overlayDiv.querySelectorAll('.__xph_box')].forEach(b => b.remove());
    if (tooltipDiv) tooltipDiv.style.display = 'none';
  }

  // ── Event handlers ────────────────────────────────────────────────────────
  function onMouseOver(e) {
    if (!active) return;
    highlightElement(e.target);
  }

  function onMouseOut(e) {
    if (!active) return;
    clearHighlight();
  }

  function onClick(e) {
    if (!active) return;
    e.preventDefault();
    e.stopPropagation();
    const el = e.target;
    const record = {
      tag: el.tagName.toLowerCase(),
      id: el.id || '',
      classes: el.className || '',
      text: (el.innerText || '').trim().slice(0, 80),
      xpath: getXPath(el),
      css: getCSSSelector(el),
      href: el.getAttribute('href') || '',
      name: el.getAttribute('name') || '',
      timestamp: new Date().toISOString(),
      url: location.href
    };
    captured.push(record);

    // Flash green
    const origOutline = el.style.outline;
    el.style.outline = '3px solid #4CAF50';
    setTimeout(() => { el.style.outline = origOutline; }, 500);

    // Notify popup / background
    chrome.runtime.sendMessage({ type: 'ELEMENT_CAPTURED', record });
  }

  // ── Activation toggle (called by popup) ──────────────────────────────────
  function activate() {
    active = true;
    document.addEventListener('mouseover', onMouseOver, true);
    document.addEventListener('mouseout', onMouseOut, true);
    document.addEventListener('click', onClick, true);
    document.body.style.cursor = 'crosshair';
  }

  function deactivate() {
    active = false;
    document.removeEventListener('mouseover', onMouseOver, true);
    document.removeEventListener('mouseout', onMouseOut, true);
    document.removeEventListener('click', onClick, true);
    document.body.style.cursor = '';
    clearHighlight();
  }

  // ── Message bridge (popup ↔ content) ─────────────────────────────────────
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg.type === 'TOGGLE') {
      if (active) { deactivate(); sendResponse({ active: false }); }
      else { activate(); sendResponse({ active: true }); }
    } else if (msg.type === 'GET_STATUS') {
      sendResponse({ active, count: captured.length });
    } else if (msg.type === 'GET_CAPTURED') {
      sendResponse({ captured });
    } else if (msg.type === 'CLEAR') {
      captured = [];
      sendResponse({ ok: true });
    }
    return true;
  });
})();
