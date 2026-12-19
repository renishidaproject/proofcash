/**
 * ProofCash Protocol UI Interaction Primitives
 * Matte terminal motion & tactile feedback with prefers-reduced-motion compliance.
 */
(function (global) {
  'use strict';

  const WATCHLIST_KEY = 'proofcash_watchlist_v1';

  function injectStylesAndFilter() {
    if (document.getElementById('pc-protocol-ui-style')) return;

    const style = document.createElement('style');
    style.id = 'pc-protocol-ui-style';
    style.textContent = `
      @media (prefers-reduced-motion: reduce) {
        .pc-no-motion, .pc-heading-reveal, .pc-steel-sweep, .pc-standby-pulse, .pc-num-bump {
          animation: none !important;
          transition: none !important;
          transform: none !important;
        }
      }

      /* Surface depth pointer response */
      [data-depth-surface] {
        transform-style: preserve-3d;
        transition: transform 260ms cubic-bezier(0.22, 1, 0.36, 1), border-color 180ms ease;
        will-change: transform;
        position: relative;
      }
      [data-depth-surface]::after {
        content: "";
        position: absolute;
        inset: 0;
        border-radius: inherit;
        pointer-events: none;
        opacity: 0;
        background: radial-gradient(280px circle at var(--px, 50%) var(--py, 50%), rgba(255,255,255,0.045), transparent 65%);
        transition: opacity 220ms ease;
      }
      [data-depth-surface]:hover::after { opacity: 1; }

      /* Numeric tally settle */
      @keyframes pcNumBump {
        0% { transform: translateY(3px) scale(0.95); opacity: 0.65; }
        100% { transform: translateY(0) scale(1); opacity: 1; }
      }
      .pc-num-bump {
        display: inline-block;
        animation: pcNumBump 240ms cubic-bezier(0.22, 1, 0.36, 1);
      }

      /* Vertical label state crossfade */
      @keyframes pcSwapIn {
        0% { opacity: 0; transform: translateY(5px); filter: blur(1px); }
        100% { opacity: 1; transform: translateY(0); filter: blur(0); }
      }
      .pc-swap-in {
        display: inline-block;
        animation: pcSwapIn 200ms cubic-bezier(0.22, 1, 0.36, 1);
      }

      /* Heading mask reveal */
      @keyframes pcHeadingMask {
        0% { clip-path: inset(0 0 100% 0); opacity: 0; transform: translateY(6px); }
        100% { clip-path: inset(0 0 0 0); opacity: 1; transform: translateY(0); }
      }
      .pc-heading-reveal {
        animation: pcHeadingMask 380ms cubic-bezier(0.22, 1, 0.36, 1) both;
      }

      /* Subtle steel sweep on status headers */
      @keyframes pcSteelSweep {
        0%, 60% { background-position: 160% 0; }
        100% { background-position: -60% 0; }
      }
      .pc-steel-sweep {
        background: linear-gradient(110deg, #d4d4d8 0%, #d4d4d8 38%, #ffffff 50%, #d4d4d8 62%, #d4d4d8 100%);
        background-size: 240% 100%;
        -webkit-background-clip: text;
        background-clip: text;
        -webkit-text-fill-color: transparent;
        animation: pcSteelSweep 5.5s ease-in-out infinite;
      }

      /* Multi-phase ambient loading bar */
      @keyframes pcStandbyPulse {
        0% { opacity: 0.35; transform: scaleX(0.985); }
        45% { opacity: 0.72; transform: scaleX(1); }
        100% { opacity: 0.35; transform: scaleX(0.985); }
      }
      .pc-standby-pulse {
        animation: pcStandbyPulse 1.9s cubic-bezier(0.45, 0.05, 0.55, 0.95) infinite;
      }

      /* Staggered row reveal */
      @keyframes pcRowReveal {
        0% { opacity: 0; transform: translateY(4px); }
        100% { opacity: 1; transform: translateY(0); }
      }
      .pc-row-enter {
        animation: pcRowReveal 220ms cubic-bezier(0.22, 1, 0.36, 1) both;
      }

      /* Rejected input horizontal tremor */
      @keyframes pcRejectShake {
        0%, 100% { transform: translateX(0); }
        20% { transform: translateX(-5px); }
        40% { transform: translateX(5px); }
        60% { transform: translateX(-3px); }
        80% { transform: translateX(3px); }
      }
      .pc-reject-shake {
        animation: pcRejectShake 320ms cubic-bezier(0.36, 0.07, 0.19, 0.97) both !important;
        border-color: rgba(239, 68, 68, 0.75) !important;
      }

      /* Draw-in checkmark path */
      @keyframes pcCheckStroke {
        0% { stroke-dashoffset: 32; }
        100% { stroke-dashoffset: 0; }
      }
      .pc-check-draw path {
        stroke-dasharray: 32;
        stroke-dashoffset: 0;
        animation: pcCheckStroke 280ms cubic-bezier(0.22, 1, 0.36, 1) forwards;
      }

      /* Icon / compact badge crossfade helper */
      .pc-icon-pair {
        position: relative;
        display: inline-grid;
        place-items: center;
        min-width: 14px;
        min-height: 14px;
      }
      .pc-icon-pair .pc-icon-base,
      .pc-icon-pair .pc-icon-alt {
        grid-area: 1 / 1;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        white-space: nowrap;
        transition: opacity 180ms ease, transform 200ms cubic-bezier(0.22, 1, 0.36, 1);
      }
      .pc-icon-pair .pc-icon-alt {
        opacity: 0;
        transform: scale(0.82);
        pointer-events: none;
      }
      .pc-icon-pair.is-alt .pc-icon-base {
        opacity: 0;
        transform: scale(0.82);
        pointer-events: none;
      }
      .pc-icon-pair.is-alt .pc-icon-alt {
        opacity: 1;
        transform: scale(1);
      }

      /* Stacked identicon avatars */
      .pc-vault-stack {
        display: inline-flex;
        align-items: center;
      }
      .pc-vault-stack .pc-vault-chip {
        width: 24px;
        height: 24px;
        border-radius: 9999px;
        overflow: hidden;
        border: 1.5px solid #09090b;
        background: #111216;
        margin-left: -7px;
        transition: margin-left 220ms cubic-bezier(0.22, 1, 0.36, 1), transform 220ms cubic-bezier(0.22, 1, 0.36, 1), border-color 180ms ease;
        cursor: pointer;
        position: relative;
      }
      .pc-vault-stack .pc-vault-chip:first-child { margin-left: 0; }
      .pc-vault-stack:hover .pc-vault-chip { margin-left: 3px; }
      .pc-vault-stack:hover .pc-vault-chip:first-child { margin-left: 0; }
      .pc-vault-stack .pc-vault-chip:hover {
        transform: translateY(-2px) scale(1.08);
        border-color: #10b981;
        z-index: 10;
      }

      /* Layered card stack */
      .pc-layer-stack {
        position: relative;
      }
      .pc-layer-stack::before,
      .pc-layer-stack::after {
        content: "";
        position: absolute;
        inset: 0;
        border-radius: 0.5rem;
        border: 1px solid #23262e;
        background: #0d0e12;
        pointer-events: none;
        transition: transform 280ms cubic-bezier(0.22, 1, 0.36, 1), opacity 220ms ease;
      }
      .pc-layer-stack::before {
        z-index: 0;
        transform: translate(0, 4px) scale(0.985);
        opacity: 0.75;
      }
      .pc-layer-stack::after {
        z-index: -1;
        transform: translate(0, 8px) scale(0.97);
        opacity: 0.45;
      }
      .pc-layer-stack:hover::before {
        transform: translate(4px, 7px) scale(0.985);
        opacity: 0.9;
      }
      .pc-layer-stack:hover::after {
        transform: translate(8px, 13px) scale(0.97);
        opacity: 0.65;
      }
      .pc-layer-stack > * {
        position: relative;
        z-index: 1;
      }

      /* Input soft dissolve on clear */
      .pc-input-dissolve {
        transition: color 140ms ease, filter 140ms ease, opacity 140ms ease;
      }
      .pc-input-dissolve.is-clearing {
        color: transparent !important;
        filter: blur(2px);
        opacity: 0.3;
      }

      /* Expanding link affordance */
      .pc-action-link {
        position: relative;
        display: inline-flex;
        align-items: center;
        gap: 5px;
      }
      .pc-action-link::after {
        content: "";
        position: absolute;
        left: 0;
        right: 0;
        bottom: -2px;
        height: 1px;
        background: currentColor;
        transform: scaleX(0);
        transform-origin: left;
        transition: transform 220ms cubic-bezier(0.22, 1, 0.36, 1);
      }
      .pc-action-link:hover::after {
        transform: scaleX(1);
      }
      .pc-action-link .pc-link-arrow {
        display: inline-block;
        transition: transform 220ms cubic-bezier(0.22, 1, 0.36, 1);
      }
      .pc-action-link:hover .pc-link-arrow {
        transform: translateX(3px);
      }

      /* Dropdown surface transition */
      .pc-menu-panel {
        transform-origin: top center;
        transition: opacity 180ms ease, transform 220ms cubic-bezier(0.22, 1, 0.36, 1);
      }
      .pc-menu-panel.is-closing {
        opacity: 0;
        transform: translateY(-4px) scaleY(0.94);
      }
      .pc-menu-panel.is-opening {
        animation: pcMenuMorphIn 210ms cubic-bezier(0.22, 1, 0.36, 1) both;
      }
      @keyframes pcMenuMorphIn {
        0% { opacity: 0; transform: translateY(-4px) scaleY(0.93); }
        100% { opacity: 1; transform: translateY(0) scaleY(1); }
      }

      /* Compact viscous quick-action capsule cluster */
      .pc-quick-cluster {
        display: inline-flex;
        align-items: center;
        position: relative;
        filter: url(#pc-goo-merge);
        padding: 2px;
      }
      .pc-quick-trigger {
        width: 26px;
        height: 26px;
        border-radius: 9999px;
        background: #181a20;
        color: #f4f4f5;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        font-size: 13px;
        font-family: 'IBM Plex Mono', monospace;
        cursor: pointer;
        transition: transform 240ms cubic-bezier(0.22, 1, 0.36, 1), background-color 180ms ease;
        z-index: 2;
      }
      .pc-quick-cluster.is-open .pc-quick-trigger {
        transform: rotate(45deg);
        background: #f4f4f5;
        color: #09090b;
      }
      .pc-quick-item {
        height: 26px;
        padding: 0 9px;
        border-radius: 9999px;
        background: #181a20;
        color: #e4e4e7;
        font-size: 10px;
        font-family: 'IBM Plex Mono', monospace;
        display: inline-flex;
        align-items: center;
        white-space: nowrap;
        margin-left: -22px;
        opacity: 0;
        pointer-events: none;
        transform: scale(0.7);
        transition: margin-left 280ms cubic-bezier(0.22, 1, 0.36, 1), opacity 200ms ease, transform 280ms cubic-bezier(0.22, 1, 0.36, 1), background-color 150ms ease;
        cursor: pointer;
      }
      .pc-quick-cluster.is-open .pc-quick-item {
        margin-left: 5px;
        opacity: 1;
        pointer-events: auto;
        transform: scale(1);
      }
      .pc-quick-item:hover {
        background: #27272a;
        color: #ffffff;
      }

      /* Watchlist / endorsement heart pop */
      @keyframes pcHeartPop {
        0% { transform: scale(1); }
        35% { transform: scale(1.28); }
        70% { transform: scale(0.92); }
        100% { transform: scale(1); }
      }
      .pc-endorse-btn.is-active svg {
        fill: #10b981;
        color: #10b981;
        animation: pcHeartPop 320ms cubic-bezier(0.22, 1, 0.36, 1);
      }

      /* Notification enter / leave */
      @keyframes pcNoticeEnter {
        0% { opacity: 0; transform: translateY(10px) scale(0.96); }
        100% { opacity: 1; transform: translateY(0) scale(1); }
      }
      .pc-notice-enter {
        animation: pcNoticeEnter 240ms cubic-bezier(0.22, 1, 0.36, 1) both;
      }
      .pc-notice-leave {
        opacity: 0 !important;
        transform: translateY(8px) scale(0.96) !important;
        transition: opacity 200ms ease, transform 200ms ease !important;
      }

      /* Custom SVG checkbox */
      .pc-check-wrap {
        position: relative;
        display: inline-flex;
        align-items: center;
        gap: 6px;
        cursor: pointer;
      }
      .pc-check-wrap input[type="checkbox"] {
        position: absolute;
        opacity: 0;
        width: 0;
        height: 0;
      }
      .pc-check-box {
        width: 15px;
        height: 15px;
        border-radius: 4px;
        border: 1px solid #3f3f46;
        background: #0c0d10;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        transition: background-color 160ms ease, border-color 160ms ease, transform 160ms cubic-bezier(0.22, 1, 0.36, 1);
        flex-shrink: 0;
      }
      .pc-check-box svg {
        width: 11px;
        height: 11px;
        stroke: #09090b;
        stroke-width: 2.5;
        fill: none;
        stroke-dasharray: 20;
        stroke-dashoffset: 20;
        transition: stroke-dashoffset 200ms cubic-bezier(0.22, 1, 0.36, 1);
      }
      .pc-check-wrap input:checked + .pc-check-box {
        background: #10b981;
        border-color: #10b981;
        transform: scale(1.04);
      }
      .pc-check-wrap input:checked + .pc-check-box svg {
        stroke-dashoffset: 0;
      }
    `;
    document.head.appendChild(style);

    // SVG merge filter (rendered invisible at 0x0)
    if (!document.getElementById('pc-goo-svg-def')) {
      const svgWrap = document.createElement('div');
      svgWrap.id = 'pc-goo-svg-def';
      svgWrap.setAttribute('aria-hidden', 'true');
      svgWrap.style.cssText = 'position:absolute;width:0;height:0;overflow:hidden;pointer-events:none;';
      svgWrap.innerHTML = `
        <svg xmlns="http://www.w3.org/2000/svg" version="1.1">
          <defs>
            <filter id="pc-goo-merge">
              <feGaussianBlur in="SourceGraphic" stdDeviation="4" result="blur"/>
              <feColorMatrix in="blur" mode="matrix" values="1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  0 0 0 16 -7" result="merged"/>
              <feComposite in="SourceGraphic" in2="merged" operator="atop"/>
            </filter>
          </defs>
        </svg>
      `;
      document.body.appendChild(svgWrap);
    }
  }

  function bindDepthSurfaces() {
    if (window.matchMedia && !window.matchMedia('(pointer: fine)').matches) return;
    document.querySelectorAll('[data-depth-surface]').forEach(card => {
      if (card.dataset.depthBound) return;
      card.dataset.depthBound = '1';
      card.addEventListener('pointermove', (e) => {
        const rect = card.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        const x = (e.clientX - rect.left) / rect.width;
        const y = (e.clientY - rect.top) / rect.height;
        const rx = (0.5 - y) * 3.8;
        const ry = (x - 0.5) * 4.2;
        card.style.setProperty('--px', `${Math.round(x * 100)}%`);
        card.style.setProperty('--py', `${Math.round(y * 100)}%`);
        card.style.transform = `perspective(900px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg)`;
      });
      card.addEventListener('pointerleave', () => {
        card.style.transform = '';
      });
    });
  }

  function updateNumeric(el, nextValue) {
    if (!el) return;
    const str = String(nextValue);
    if (el.innerText === str) return;
    el.innerText = str;
    el.classList.remove('pc-num-bump');
    void el.offsetWidth;
    el.classList.add('pc-num-bump');
  }

  function swapLabel(el, nextText) {
    if (!el) return;
    if (el.innerText === nextText) return;
    el.innerText = nextText;
    el.classList.remove('pc-swap-in');
    void el.offsetWidth;
    el.classList.add('pc-swap-in');
  }

  function triggerIconConfirm(pairEl, durationMs = 1500) {
    if (!pairEl) return;
    pairEl.classList.add('is-alt');
    clearTimeout(pairEl._swapTimer);
    pairEl._swapTimer = setTimeout(() => {
      pairEl.classList.remove('is-alt');
    }, durationMs);
  }

  function emitSparks(anchorEl, palette = ['#10b981', '#e4e4e7', '#f59e0b']) {
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const rect = anchorEl && anchorEl.getBoundingClientRect
      ? anchorEl.getBoundingClientRect()
      : { left: window.innerWidth / 2, top: window.innerHeight / 2, width: 0, height: 0 };
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;

    const canvas = document.createElement('canvas');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    canvas.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;pointer-events:none;z-index:9999;';
    document.body.appendChild(canvas);
    const ctx = canvas.getContext('2d');
    if (!ctx) { canvas.remove(); return; }

    const particles = Array.from({ length: 16 }, (_, idx) => {
      const angle = (Math.PI * 2 * idx) / 16 + (Math.random() - 0.5) * 0.4;
      const speed = 1.6 + Math.random() * 2.8;
      return {
        x: cx,
        y: cy,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed - 0.8,
        w: 2.5 + Math.random() * 2.5,
        h: 2.5 + Math.random() * 2.5,
        color: palette[idx % palette.length],
        life: 1
      };
    });

    const step = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      let alive = false;
      for (const p of particles) {
        p.x += p.vx;
        p.y += p.vy;
        p.vy += 0.14;
        p.life -= 0.036;
        if (p.life > 0) {
          alive = true;
          ctx.globalAlpha = Math.max(0, p.life);
          ctx.fillStyle = p.color;
          ctx.fillRect(p.x, p.y, p.w, p.h);
        }
      }
      if (alive) {
        requestAnimationFrame(step);
      } else {
        canvas.remove();
      }
    };
    requestAnimationFrame(step);
  }

  function flagError(el) {
    if (!el) return;
    el.classList.remove('pc-reject-shake');
    void el.offsetWidth;
    el.classList.add('pc-reject-shake');
    setTimeout(() => el.classList.remove('pc-reject-shake'), 650);
  }

  function enhanceClearable(inputEl, btnEl, onCleared) {
    if (!inputEl || !btnEl || inputEl.dataset.clearBound) return;
    inputEl.dataset.clearBound = '1';
    inputEl.classList.add('pc-input-dissolve');

    const syncVis = () => {
      btnEl.classList.toggle('hidden', !inputEl.value || !inputEl.value.length);
    };
    inputEl.addEventListener('input', syncVis);
    syncVis();

    btnEl.addEventListener('click', (e) => {
      e.preventDefault();
      if (!inputEl.value) return;
      inputEl.classList.add('is-clearing');
      setTimeout(() => {
        inputEl.value = '';
        inputEl.classList.remove('is-clearing');
        syncVis();
        inputEl.dispatchEvent(new Event('input', { bubbles: true }));
        if (typeof onCleared === 'function') onCleared();
        inputEl.focus();
      }, 130);
    });
  }

  function buildSkeletonRows(colCount = 6, rowCount = 4) {
    let html = '';
    for (let r = 0; r < rowCount; r++) {
      html += `<tr class="border-b border-[#1e2028]">`;
      for (let c = 0; c < colCount; c++) {
        const w = (c === 0) ? 'w-12' : (c === colCount - 1 ? 'w-14 ml-auto' : 'w-20');
        html += `<td class="p-3"><div class="h-3 ${w} rounded bg-[#181a20] pc-standby-pulse"></div></td>`;
      }
      html += `</tr>`;
    }
    return html;
  }

  function getWatchlist() {
    try {
      const raw = localStorage.getItem(WATCHLIST_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch (e) {
      return {};
    }
  }

  function isEndorsed(id) {
    const wl = getWatchlist();
    return Boolean(wl[id]);
  }

  function toggleEndorsed(id) {
    const wl = getWatchlist();
    const next = !wl[id];
    if (next) wl[id] = Date.now();
    else delete wl[id];
    try { localStorage.setItem(WATCHLIST_KEY, JSON.stringify(wl)); } catch (e) {}
    return next;
  }

  function showNotice(containerId, message, tone = 'emerald') {
    const container = document.getElementById(containerId);
    if (!container) return;
    const dotClass = tone === 'rose' ? 'bg-rose-400' : (tone === 'amber' ? 'bg-amber-400' : 'bg-emerald-400');
    const toast = document.createElement('div');
    toast.className = 'p-3 bg-[#111216] border border-[#2a2e38] rounded-md shadow-xl flex items-center gap-2.5 text-xs font-mono text-zinc-100 pointer-events-auto pc-notice-enter';
    toast.innerHTML = `<span class="h-2 w-2 rounded-full ${dotClass} shrink-0"></span><span>${message}</span>`;
    container.appendChild(toast);
    setTimeout(() => {
      toast.classList.add('pc-notice-leave');
      setTimeout(() => toast.remove(), 220);
    }, 4500);
  }

  function bindQuickClusters() {
    document.querySelectorAll('[data-quick-cluster]').forEach(cluster => {
      if (cluster.dataset.clusterBound) return;
      cluster.dataset.clusterBound = '1';
      const trigger = cluster.querySelector('.pc-quick-trigger');
      if (trigger) {
        trigger.addEventListener('click', (e) => {
          e.stopPropagation();
          cluster.classList.toggle('is-open');
        });
      }
    });
    document.addEventListener('click', () => {
      document.querySelectorAll('[data-quick-cluster].is-open').forEach(c => c.classList.remove('is-open'));
    });
  }

  function init() {
    injectStylesAndFilter();
    bindDepthSurfaces();
    bindQuickClusters();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  global.ProofCashUI = {
    init,
    bindDepthSurfaces,
    updateNumeric,
    swapLabel,
    triggerIconConfirm,
    emitSparks,
    flagError,
    enhanceClearable,
    buildSkeletonRows,
    isEndorsed,
    toggleEndorsed,
    showNotice
  };
})(typeof window !== 'undefined' ? window : globalThis);
