/* PW Sentinel — shared layout helper. Pairs with sentinel.css.

   1. Wraps every <table> in <div class="sx"> so wide tables scroll inside
      their panel instead of squeezing their text columns or pushing the page
      sideways. Tables rendered later (several pages build whole tables with
      innerHTML) are caught by a MutationObserver.
   2. Gathers each run of consecutive header links into one <nav class="snav">
      so the page links wrap together as a group on a phone.

   Pure DOM, no dependencies, safe to load on any Sentinel page. */
(function () {
  'use strict';

  function wrap(t) {
    if (!t || !t.parentNode) return;
    var p = t.parentNode;
    if (p.classList && p.classList.contains('sx')) return;
    // Already inside something that scrolls sideways (e.g. Devices' .tab)? Leave it.
    for (var a = p; a && a !== document.body; a = a.parentNode) {
      if (a.nodeType !== 1) break;
      var ox = getComputedStyle(a).overflowX;
      if (ox === 'auto' || ox === 'scroll') return;
    }
    var box = document.createElement('div');
    box.className = 'sx';
    p.insertBefore(box, t);
    box.appendChild(t);
  }

  function wrapAll(root) {
    var list = (root || document).querySelectorAll ? (root || document).querySelectorAll('table') : [];
    for (var i = 0; i < list.length; i++) wrap(list[i]);
    if (root && root.tagName === 'TABLE') wrap(root);
  }

  function groupHeaderLinks() {
    var h = document.querySelector('body > header');
    if (!h || h.querySelector('.snav')) return;
    var kids = Array.prototype.slice.call(h.children), run = [];
    function flush() {
      if (run.length >= 2) {
        var nav = document.createElement('nav');
        nav.className = 'snav';
        nav.setAttribute('aria-label', 'Sentinel pages');
        h.insertBefore(nav, run[0]);
        run.forEach(function (el) { nav.appendChild(el); });
      }
      run = [];
    }
    kids.forEach(function (el) {
      var isLink = el.tagName === 'A' && (el.classList.contains('t') || el.classList.contains('back'));
      var isTheme = el.tagName === 'BUTTON' && /theme/i.test(el.id || '');
      if (isLink || (isTheme && run.length)) run.push(el); else flush();
    });
    flush();
  }

  function start() {
    groupHeaderLinks();
    wrapAll(document);
    if ('MutationObserver' in window) {
      new MutationObserver(function (muts) {
        for (var i = 0; i < muts.length; i++) {
          var added = muts[i].addedNodes;
          for (var j = 0; j < added.length; j++) {
            var n = added[j];
            if (n.nodeType === 1 && (n.tagName === 'TABLE' || n.querySelector && n.querySelector('table'))) wrapAll(n);
          }
        }
      }).observe(document.body, { childList: true, subtree: true });
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
