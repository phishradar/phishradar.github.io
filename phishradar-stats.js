'use strict';
// v2.2: optional public statistics and recent indicators, independent of search.
(() => {
  const section = document.getElementById('intel-stats');
  const grid = document.getElementById('stats-grid');
  const status = document.getElementById('stats-status');
  if (!section || !grid || !status) return;
  const keys = ['email_senders','sender_domains','url_values','url_hostnames','phone_numbers'];
  const count = n => Number.isSafeInteger(n) && n >= 0;
  async function snapshot(cache) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch('phishradar-stats.json', {cache, credentials:'same-origin', signal:controller.signal});
      if (!response.ok) throw new Error('Statistics HTTP ' + response.status);
      const s = await response.json();
      if (!s || typeof s !== 'object') throw new Error('Invalid statistics snapshot');
      const o = s.observations, u = s.unique;
      if (s.schema_version !== 1 || !o || !u ||
          !['total','email','url','phone'].every(k => count(o[k])) ||
          o.total !== o.email + o.url + o.phone ||
          !keys.every(k => count(u[k])) ||
          typeof s.generated_at !== 'string' ||
          !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+08:00$/.test(s.generated_at) ||
          !Number.isFinite(Date.parse(s.generated_at))) throw new Error('Invalid statistics snapshot');
      return s;
    } finally { clearTimeout(timeout); }
  }
  function render(s) {
    let format = n => String(n);
    try { const formatter = new Intl.NumberFormat('en-SG'); format = n => formatter.format(n); } catch (_) {}
    document.getElementById('stat-total').textContent = format(s.observations.total);
    for (const k of keys) document.getElementById('stat-'+k).textContent = format(s.unique[k]);
    // The validated snapshot timestamp already uses +08:00; no local timezone inference.
    let date = s.generated_at.slice(0,16).replace('T',' ');
    try {
      date = new Intl.DateTimeFormat('en-SG', {timeZone:'Asia/Singapore',day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(new Date(s.generated_at));
    } catch (_) {}
    status.textContent = 'Snapshot generated: ' + date + ' SGT (UTC+8)';
    grid.hidden = false;
    section.hidden = false;
  }
  function renderRecent(items) {
    const panel = document.getElementById('recent-intel');
    const list = document.getElementById('recent-list');
    if (!panel || !list) return;
    panel.hidden = true;
    list.replaceChildren();
    if (!Array.isArray(items) || !items.length || items.length > 6) return;
    const labels = {email:'Email sender', url:'Phishing URL', phone:'Phone number'};
    if (!items.every(item => item && Object.prototype.hasOwnProperty.call(labels, item.type) &&
        typeof item.display === 'string' && item.display.length > 0 && item.display.length <= 480 &&
        typeof item.date_added === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(item.date_added) &&
        Number.isFinite(Date.parse(item.date_added)))) return;
    const fragment = document.createDocumentFragment();
    for (const item of items) {
      const row = document.createElement('li'); row.className = 'recent-item';
      const meta = document.createElement('div'); meta.className = 'recent-meta';
      const type = document.createElement('span'); type.className = 'category'; type.textContent = labels[item.type];
      const date = document.createElement('time'); date.className = 'date'; date.dateTime = item.date_added; date.textContent = 'Added ' + item.date_added;
      const indicator = document.createElement('span'); indicator.className = 'recent-value'; indicator.dir = 'auto';
      // Text only; no href, innerHTML, or linkification of public indicators.
      indicator.textContent = item.display;
      meta.append(type, date); row.append(meta, indicator); fragment.append(row);
    }
    list.append(fragment); panel.hidden = false;
  }
  async function load() {
    try {
      let s;
      try { s = await snapshot('no-cache'); }
      catch (error) {
        console.warn('[PhishRadar] Statistics fetch/validation failed; retrying once:', error);
        s = await snapshot('no-store');
      }
      render(s);
      try { renderRecent(s.recent); }
      catch (error) { console.warn('[PhishRadar] Recent indicators unavailable:', error); }
    } catch (error) {
      section.hidden = true;
      console.error('[PhishRadar] Statistics unavailable:', error);
    }
  }
  load();
})();

// Native links keep their scrolling/history behaviour. Only explicit navigation
// starts the temporary glow; an ordinary refresh of a fragment does not.
(() => {
  const sections = ['report','intelligence'].map(id => document.getElementById(id)).filter(Boolean);
  if (!sections.length) return;
  let active = null, timer = null;
  function clearAttention() {
    if (timer !== null) clearTimeout(timer);
    timer = null;
    sections.forEach(section => section.classList.remove('section-attention'));
    active = null;
  }
  function highlight(section) {
    clearAttention();
    void section.offsetWidth; // Restart CSS animation on repeated clicks.
    active = section;
    section.classList.add('section-attention');
    timer = setTimeout(clearAttention, 5000);
  }
  document.querySelectorAll('a[href="#report"],a[href="#intelligence"]').forEach(link => {
    link.addEventListener('click', event => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const section = sections.find(s => link.hash === '#' + s.id);
      if (section) highlight(section);
    });
  });
  window.addEventListener('hashchange', () => {
    if (active && location.hash !== '#' + active.id) clearAttention();
  });
  window.addEventListener('pagehide', clearAttention);
  window.addEventListener('pageshow', event => { if (event.persisted) clearAttention(); });
  // CSS :target remains available only if this enhancement cannot initialize.
  document.documentElement.classList.add('pr-attention-ready');
  // Search-page navigation carries a one-shot marker; consume it before refresh.
  const url = new URL(location.href);
  const requested = url.searchParams.get('attention');
  const target = sections.find(s => requested === s.id && url.hash === '#' + s.id);
  if (requested !== null) {
    url.searchParams.delete('attention');
    try { history.replaceState(history.state, '', url.href); } catch (error) {
      console.warn('[PhishRadar] Could not remove navigation marker:', error);
    }
    if (target) highlight(target);
  }
})();
