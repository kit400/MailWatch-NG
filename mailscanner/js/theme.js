/*
 * MailWatch-NG / EFA-NG Unified Theme Controller
 * Supports: auto (OS prefers-color-scheme live detection), light, dark
 * Syncs across Desktop UI, Login, Mobile PWA, ECharts & Chart.js
 */
(function () {
  'use strict';

  var VALID_MODES = { auto: 1, light: 1, dark: 1 };
  var mql = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function normalizeMode(v) {
    if (!v) return 'auto';
    v = String(v).toLowerCase().trim();
    if (v === 'default' || v === 'system') return 'auto';
    if (v.indexOf('custom:') === 0 && /^custom:[a-z0-9\-]{2,64}$/.test(v)) return v;
    return VALID_MODES[v] ? v : 'auto';
  }

  function isCustomMode(m) {
    return typeof m === 'string' && m.indexOf('custom:') === 0;
  }

  function getCookie(name) {
    var m = document.cookie.match(new RegExp('(?:^|; )' + name.replace(/([.$?*|{}()\[\]\\\/+^])/g, '\\$1') + '=([^;]*)'));
    return m ? decodeURIComponent(m[1]) : '';
  }

  function setCookie(name, val, days) {
    var maxAge = (days || 365) * 86400;
    document.cookie = name + '=' + encodeURIComponent(val) + '; path=/; max-age=' + maxAge + '; SameSite=Lax';
  }

  function getSystemTheme() {
    return (mql && mql.matches) ? 'dark' : 'light';
  }

  function resolveTheme(mode) {
    mode = normalizeMode(mode);
    if (isCustomMode(mode)) {
      return (window.MW_CUSTOM_THEME_BASE === 'light') ? 'light' : 'dark';
    }
    return mode === 'auto' ? getSystemTheme() : mode;
  }

  function getSavedMode() {
    var attrMode = document.documentElement.getAttribute('data-theme-mode');
    if (attrMode && (VALID_MODES[attrMode] || isCustomMode(attrMode))) return attrMode;
    try {
      var ls = localStorage.getItem('mw_theme_mode');
      if (ls && (VALID_MODES[ls] || isCustomMode(ls))) return ls;
    } catch (e) {}
    var ck = getCookie('MW_THEME');
    if (ck) return normalizeMode(ck);
    return 'auto';
  }

  function updateThemeUI(mode, resolved) {
    // Update navbar button icon & label
    var btn = document.getElementById('mwThemeToggleBtn');
    if (btn) {
      var iconSpan = btn.querySelector('.mw-theme-btn-icon');
      var icons = {
        auto: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
        dark: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
        light: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>',
        custom: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z"/></svg>'
      };
      if (iconSpan) iconSpan.innerHTML = isCustomMode(mode) ? icons.custom : (icons[mode] || icons.auto);
      var titles = {
        auto: 'Theme: Auto (System — ' + (resolved === 'dark' ? 'Dark' : 'Light') + ')',
        dark: 'Theme: Dark',
        light: 'Theme: Light'
      };
      btn.setAttribute('title', isCustomMode(mode) ? ('Theme: Custom (' + mode.slice(7) + ')') : (titles[mode] || titles.auto));
    }

    // Update dropdown active checkmarks
    var items = document.querySelectorAll('[data-mw-theme-opt]');
    for (var i = 0; i < items.length; i++) {
      var opt = items[i].getAttribute('data-mw-theme-opt');
      items[i].classList.toggle('active', opt === mode);
    }

    // Update system hint text in dropdown if present
    var sysHint = document.getElementById('mwThemeSysState');
    if (sysHint) {
      sysHint.textContent = getSystemTheme() === 'dark' ? 'System: Dark' : 'System: Light';
    }

    // Sync user_settings.php dropdown if on that page
    var sel = document.getElementById('theme');
    if (sel && sel.tagName === 'SELECT') {
      if (sel.value !== mode) {
        for (var j = 0; j < sel.options.length; j++) {
          if (sel.options[j].value === mode) {
            sel.value = mode;
            break;
          }
        }
      }
    }

    // Update login page floating toggle if present
    var loginBtn = document.getElementById('mwLoginThemeBtn');
    if (loginBtn) {
      var lbls = { auto: '🖥️ Auto (' + (resolved === 'dark' ? 'Dark' : 'Light') + ')', dark: '🌙 Dark', light: '☀️ Light' };
      loginBtn.textContent = lbls[mode] || lbls.auto;
    }
  }

  function readThemePalette(isDark) {
    var cs = window.getComputedStyle ? window.getComputedStyle(document.documentElement) : null;
    var pick = function (name, fallback) {
      if (!cs) return fallback;
      var v = (cs.getPropertyValue(name) || '').trim();
      return v || fallback;
    };
    if (isDark) {
      return {
        text: pick('--dm-text', '#f1f5f9'),
        text2: pick('--dm-text-2', '#cbd5e1'),
        muted: pick('--dm-muted', '#94a3b8'),
        border: pick('--dm-border', '#334155'),
        surface: pick('--dm-surface', '#111827'),
        splitLine: pick('--dm-surface-2', '#1e293b')
      };
    }
    return {
      text: pick('--text-primary', '#1e293b'),
      text2: pick('--text-secondary', '#334155'),
      muted: pick('--text-muted', '#475569'),
      border: pick('--border-color', '#cbd5e1'),
      surface: pick('--bg-card', '#ffffff'),
      splitLine: '#f1f5f9'
    };
  }

  function styleAxis(axisList, isDark, pal) {
    if (!axisList) return undefined;
    var arr = Array.isArray(axisList) ? axisList : [axisList];
    return arr.map(function (ax) {
      var upd = {
        axisLabel: { color: pal.muted },
        axisLine: { lineStyle: { color: pal.border } },
        nameTextStyle: { color: pal.muted }
      };
      if (!ax || ax.splitLine === undefined || (ax.splitLine && ax.splitLine.show !== false)) {
        upd.splitLine = { lineStyle: { color: isDark ? pal.splitLine : '#f1f5f9' } };
      }
      return upd;
    });
  }

  function patchSingleEChart(inst, resolved) {
    if (!inst || (inst.isDisposed && inst.isDisposed())) return;
    if (inst.__mwPatching) return;
    var isDark = (resolved === 'dark');
    var pal = readThemePalette(isDark);
    try {
      var cur = inst.getOption() || {};
      var patch = {
        backgroundColor: 'transparent',
        textStyle: { color: pal.text2 },
        tooltip: {
          backgroundColor: isDark ? pal.surface : 'rgba(255, 255, 255, 0.96)',
          borderColor: pal.border,
          textStyle: { color: pal.text }
        }
      };
      if (cur.title && cur.title.length) {
        patch.title = cur.title.map(function () {
          return {
            textStyle: { color: pal.text },
            subtextStyle: { color: pal.muted }
          };
        });
      }
      if (cur.legend && cur.legend.length) {
        patch.legend = cur.legend.map(function () {
          return {
            textStyle: { color: pal.text2 },
            inactiveColor: pal.muted,
            pageTextStyle: { color: pal.muted }
          };
        });
      }
      if (cur.xAxis && cur.xAxis.length) {
        patch.xAxis = styleAxis(cur.xAxis, isDark, pal);
      }
      if (cur.yAxis && cur.yAxis.length) {
        patch.yAxis = styleAxis(cur.yAxis, isDark, pal);
      }
      if (cur.series && cur.series.length) {
        patch.series = cur.series.map(function (s) {
          if (s && s.type === 'pie') {
            return {
              label: { color: pal.text2 },
              itemStyle: {
                borderColor: isDark ? 'rgba(226, 232, 240, 0.32)' : '#ffffff',
                borderWidth: isDark ? 1 : 2
              }
            };
          }
          if (s && s.type === 'gauge') {
            return {
              detail: { color: pal.text },
              title: { color: pal.muted },
              axisLabel: { color: pal.muted }
            };
          }
          return {};
        });
      }
      inst.__mwPatching = true;
      inst.setOption(patch, false, true);
      inst.__mwPatching = false;
    } catch (e) {
      inst.__mwPatching = false;
    }
  }

  function applyEChartsTheme(resolved) {
    if (typeof window.echarts === 'undefined' || !window.echarts.getInstanceByDom) return;
    var nodes = document.querySelectorAll('[_echarts_instance_]');
    for (var i = 0; i < nodes.length; i++) {
      try {
        var inst = window.echarts.getInstanceByDom(nodes[i]);
        patchSingleEChart(inst, resolved);
      } catch (e) {}
    }
  }

  function hookEChartsInit() {
    if (typeof window.echarts === 'undefined' || !window.echarts.init || window.echarts.__mwHooked) return;
    var origInit = window.echarts.init;
    window.echarts.init = function () {
      var inst = origInit.apply(this, arguments);
      if (inst && typeof inst.setOption === 'function' && !inst.__mwSetOptionHooked) {
        var origSetOption = inst.setOption;
        inst.setOption = function () {
          var res = origSetOption.apply(this, arguments);
          if (!inst.__mwPatching) {
            patchSingleEChart(inst, resolveTheme(getSavedMode()));
          }
          return res;
        };
        inst.__mwSetOptionHooked = true;
      }
      return inst;
    };
    window.echarts.__mwHooked = true;
  }

  function applyChartJsTheme(resolved) {
    if (typeof window.Chart === 'undefined') return;
    var isDark = (resolved === 'dark');
    var fg = isDark ? '#cbd5e1' : '#334155';
    var grid = isDark ? 'rgba(148,163,184,0.16)' : 'rgba(15,23,42,0.08)';
    try {
      if (window.Chart.defaults) {
        if (window.Chart.defaults.color !== undefined) window.Chart.defaults.color = fg;
        if (window.Chart.defaults.global) window.Chart.defaults.global.defaultFontColor = fg;
      }
      var list = window.Chart.instances ? Object.values(window.Chart.instances) : [];
      list.forEach(function (ch) {
        if (!ch || !ch.options) return;
        if (ch.options.scales) {
          Object.keys(ch.options.scales).forEach(function (k) {
            var sc = ch.options.scales[k];
            if (Array.isArray(sc)) {
              sc.forEach(function (s) {
                if (s.ticks) s.ticks.fontColor = fg;
                if (s.gridLines) s.gridLines.color = grid;
              });
            } else if (sc && typeof sc === 'object') {
              if (sc.ticks) sc.ticks.color = fg;
              if (sc.grid) sc.grid.color = grid;
            }
          });
        }
        if (ch.options.plugins && ch.options.plugins.legend && ch.options.plugins.legend.labels) {
          ch.options.plugins.legend.labels.color = fg;
        } else if (ch.options.legend && ch.options.legend.labels) {
          ch.options.legend.labels.fontColor = fg;
        }
        if (typeof ch.update === 'function') ch.update();
      });
    } catch (e) {}
  }

  function applyTheme(mode, persistServer) {
    mode = normalizeMode(mode);
    var switchingToCustom = isCustomMode(mode);

    // If switching away from a custom theme, strip the custom theme <style> immediately
    if (!switchingToCustom) {
      document.documentElement.removeAttribute('data-custom-theme');
      var customStyle = document.getElementById('mw-custom-theme-style');
      if (customStyle && customStyle.parentNode) {
        customStyle.parentNode.removeChild(customStyle);
      }
    }

    var resolved = resolveTheme(mode);

    document.documentElement.setAttribute('data-theme', resolved);
    document.documentElement.setAttribute('data-theme-mode', mode);
    document.documentElement.style.colorScheme = resolved;

    try {
      localStorage.setItem('mw_theme_mode', mode);
      if (mode === 'auto') {
        localStorage.removeItem('mw_mobile_theme');
      } else if (!switchingToCustom) {
        localStorage.setItem('mw_mobile_theme', mode);
      }
    } catch (e) {}

    setCookie('MW_THEME', mode, 365);
    updateThemeUI(mode, resolved);
    applyEChartsTheme(resolved);
    applyChartJsTheme(resolved);

    // Close navbar theme dropdown if open
    var menu = document.getElementById('navThemeMenu');
    if (menu) menu.classList.remove('is-open');

    // Persist to DB asynchronously when user explicitly changed it while logged in
    if (persistServer && window.MW_THEME_TOKEN) {
      try {
        fetch('theme_pref.php', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ theme: mode, token: window.MW_THEME_TOKEN })
        }).then(function (r) { return r.json(); }).then(function (res) {
          if (switchingToCustom && res && res.ok) {
            window.location.reload();
          }
        }).catch(function () {});
      } catch (e) {}
    }

    try {
      window.dispatchEvent(new CustomEvent('mw-theme-change', { detail: { mode: mode, resolved: resolved } }));
    } catch (e) {}
  }

  function cycleTheme(persistServer) {
    var cur = getSavedMode();
    var next = cur === 'auto' ? 'dark' : (cur === 'dark' ? 'light' : 'auto');
    applyTheme(next, persistServer !== false);
  }

  // Live OS theme change listener when in 'auto' mode
  if (mql) {
    var onSystemChange = function () {
      if (getSavedMode() === 'auto') {
        applyTheme('auto', false);
      }
    };
    if (typeof mql.addEventListener === 'function') {
      mql.addEventListener('change', onSystemChange);
    } else if (typeof mql.addListener === 'function') {
      mql.addListener(onSystemChange);
    }
  }

  // Re-apply chart themes once DOM & async/AJAX chart scripts finish running
  function onReady() {
    hookEChartsInit();
    var mode = getSavedMode();
    var resolved = resolveTheme(mode);
    updateThemeUI(mode, resolved);
    applyEChartsTheme(resolved);
    applyChartJsTheme(resolved);

    // Watch for asynchronously inserted AJAX charts (e.g. dashboard widgets, widget refresh)
    if (typeof MutationObserver !== 'undefined' && document.body) {
      var obsTimer = null;
      var observer = new MutationObserver(function () {
        hookEChartsInit();
        if (obsTimer) clearTimeout(obsTimer);
        obsTimer = setTimeout(function () {
          var r = resolveTheme(getSavedMode());
          applyEChartsTheme(r);
          applyChartJsTheme(r);
        }, 120);
      });
      observer.observe(document.body, { childList: true, subtree: true });
    }

    // Delayed passes to catch deferred script execution
    [250, 900, 2000].forEach(function (ms) {
      setTimeout(function () {
        hookEChartsInit();
        var r = resolveTheme(getSavedMode());
        applyEChartsTheme(r);
        applyChartJsTheme(r);
      }, ms);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', onReady);
  } else {
    onReady();
  }

  // Expose global API
  window.mwTheme = {
    apply: applyTheme,
    set: function (mode) { applyTheme(mode, true); },
    cycle: cycleTheme,
    getMode: getSavedMode,
    getResolved: function () { return resolveTheme(getSavedMode()); },
    refreshCharts: function () {
      var r = resolveTheme(getSavedMode());
      applyEChartsTheme(r);
      applyChartJsTheme(r);
    }
  };
})();
