'use strict';
// P1: public aggregate snapshot, independent of the existing search engine.
(() => {
  const grid = document.getElementById('stats-grid');
  const status = document.getElementById('stats-status');
  if (!grid || !status) return;
  const keys = ['email_senders','sender_domains','url_values','url_hostnames','phone_numbers'];
  const count = n => Number.isSafeInteger(n) && n >= 0;
  async function load() {
    try {
      const response = await fetch('phishradar-stats.json', {cache:'no-cache', credentials:'same-origin'});
      if (!response.ok) throw new Error('Snapshot unavailable');
      const s = await response.json();
      const o = s.observations, u = s.unique;
      if (s.schema_version !== 1 || !o || !u ||
          !['total','email','url','phone'].every(k => count(o[k])) ||
          o.total !== o.email + o.url + o.phone ||
          !keys.every(k => count(u[k])) ||
          typeof s.generated_at !== 'string' ||
          !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+08:00$/.test(s.generated_at) ||
          !Number.isFinite(Date.parse(s.generated_at))) throw new Error('Invalid snapshot');
      const format = new Intl.NumberFormat('en-SG');
      document.getElementById('stat-total').textContent = format.format(o.total);
      for (const k of keys) document.getElementById('stat-'+k).textContent = format.format(u[k]);
      const date = new Intl.DateTimeFormat('en-SG', {timeZone:'Asia/Singapore',day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(new Date(s.generated_at));
      status.textContent = 'Snapshot generated: ' + date + ' SGT (UTC+8)';
      grid.hidden = false;
    } catch (_) {
      grid.hidden = true;
      status.textContent = 'Statistics temporarily unavailable. Search and public feeds remain available.';
    }
  }
  load();
})();

// Homepage report navigation. Separate from statistics loading and search.
(() => {
  const report = document.getElementById('report');
  if (!report) return;
  const attention = () => {
    report.classList.remove('report-attention');
    void report.offsetWidth; // Restart the finite pulse on repeated clicks.
    report.classList.add('report-attention');
  };
  const syncTarget = () => {
    if (location.hash === '#report') attention();
    else report.classList.remove('report-attention');
  };
  document.querySelectorAll('a[href="#report"],a[href="index.html#report"]').forEach(link => {
    link.addEventListener('click', event => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      // Keep native anchor navigation, browser history, and keyboard behavior.
      attention();
    });
  });
  window.addEventListener('hashchange', syncTarget);
  syncTarget();
})();
