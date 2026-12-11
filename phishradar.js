'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const form = $('search-form');
  const input = $('search-input');

  if (document.body.dataset.page === 'home') {
    form.addEventListener('submit', event => {
      event.preventDefault();
      try {
        sessionStorage.setItem('pr-query', input.value.trim());
      } catch (_) {
        if (input.value.trim()) {
          $('home-status').textContent = 'Browser storage is unavailable. Open Browse database and enter your query there.';
          return;
        }
      }
      location.href = 'search.html';
    });
    return;
  }

  const sources = [
    ['emailsenders.txt', 'email', 'sender_email'],
    ['phishingurls.txt', 'url', 'sender_url'],
    ['phonenumbers.txt', 'phone', 'phone_number']
  ];
  const names = { email: 'Email sender', url: 'Phishing URL', phone: 'Phone number' };
  const PAGE_SIZE = 50;
  let records = [];
  let matches = [];
  let loaded = false;
  let failed = false;
  let currentPage = 1;
  let type = 'all';

  try {
    input.value = sessionStorage.getItem('pr-query') || '';
    sessionStorage.removeItem('pr-query');
  } catch (_) {}

  function csv(text) {
    text = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
    let rows = [];
    let row = [];
    let field = '';
    let quoted = false;
    let atStart = true;

    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (!quoted && atStart && row.length === 0 && field === '' && c === '#' && text[i + 1] === '#') {
        while (i < text.length && text[i] !== '\n') i++;
        continue;
      }
      if (quoted) {
        if (c === '"' && text[i + 1] === '"') {
          field += '"';
          i++;
        } else if (c === '"') {
          quoted = false;
        } else {
          field += c;
        }
      } else if (c === '"' && field === '') {
        quoted = true;
        atStart = false;
      } else if (c === ',') {
        row.push(field);
        field = '';
        atStart = false;
      } else if (c === '\n') {
        row.push(field);
        if (row.some(v => v.trim())) rows.push(row);
        row = [];
        field = '';
        atStart = true;
      } else {
        field += c;
        atStart = false;
      }
    }
    if (quoted) throw new Error('Unclosed CSV field');
    row.push(field);
    if (row.some(v => v.trim())) rows.push(row);
    return rows;
  }

  function parse(text, kind, expected) {
    const rows = csv(text);
    const header = rows.shift();
    if (!header || header.join(',') !== `${expected},date_added,reason`) throw new Error('Unexpected source header');
    return rows.map(row => {
      let idx = row.length === 3 ? 1 : row.findIndex((v, i) => i > 0 && /^\d{4}-\d{1,2}-\d{1,2}$/.test(v.trim()));
      if (idx < 1) return { kind, indicator: row.join(','), date: '', reason: '', incomplete: true };
      return {
        kind,
        indicator: row.slice(0, idx).join(','),
        date: row[idx] || '',
        reason: row.slice(idx + 1).join(','),
        incomplete: !row[idx] || row.length <= idx + 1
      };
    });
  }

  const node = (tag, className, value) => {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (value !== undefined) n.textContent = value;
    return n;
  };

  const defang = s => s.replace(/https?:\/\//gi, m => m.toLowerCase() === 'https://' ? 'hxxps[:]//' : 'hxxp[:]//').replace(/\[\.\]|\./g, '[.]');

  function safeAdvisory(reason) {
    if (!/^https:\/\/(?:x\.com|twitter\.com)\/[A-Za-z0-9_]+\/status\/\d+\/?$/.test(reason.trim())) return null;
    return reason.trim();
  }

  function empty(title, body) {
    const box = node('div', 'empty');
    box.append(node('strong', '', title), node('span', '', body));
    $('results').replaceChildren(box);
    $('pagination').hidden = true;
  }

  function render() {
    const start = (currentPage - 1) * PAGE_SIZE;
    const total = matches.length;
    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    $('summary').textContent = `${total.toLocaleString()} ${total === 1 ? 'record' : 'records'} found · ${records.length.toLocaleString()} loaded` + (total ? ` · Showing ${start + 1}–${Math.min(start + PAGE_SIZE, total)}` : '');
    if (!total) {
      empty('No matching records', 'Try another keyword or indicator type. No match does not mean an indicator is safe.');
      return;
    }

    const frag = document.createDocumentFragment();
    for (const r of matches.slice(start, start + PAGE_SIZE)) {
      const card = node('article', 'result');
      const top = node('div', 'result-top');
      top.append(node('span', 'category', names[r.kind]), node('span', 'date', r.date ? `Added ${r.date}` : 'Date not recorded'));
      card.append(top, node('strong', 'indicator', r.kind === 'url' ? defang(r.indicator) : r.indicator));
      const reason = node('p', 'reason');
      const advisory = safeAdvisory(r.reason);
      if (advisory) {
        const a = node('a', '', 'View related advisory on X / Twitter');
        a.href = advisory;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        reason.append(a);
      } else {
        reason.textContent = r.reason || 'No reason recorded in source.';
      }
      card.append(reason);
      if (r.incomplete) card.append(node('p', 'hint', 'Source record has incomplete metadata.'));
      frag.append(card);
    }

    $('results').replaceChildren(frag);
    $('pagination').hidden = pages <= 1;
    $('page-label').textContent = `Page ${currentPage} of ${pages}`;
    $('prev').disabled = currentPage <= 1;
    $('next').disabled = currentPage >= pages;
  }

  function search() {
    if (!loaded || failed) return;
    const query = input.value.trim().toLowerCase();
    const normalize = value => value.toLowerCase().replace(/hxxps\[:\]\/\//g, 'https://').replace(/hxxp\[:\]\/\//g, 'http://').replace(/\[\.\]/g, '.');
    const normalized = normalize(query);
    matches = records.filter(r =>
      (type === 'all' || r.kind === type) &&
      [r.indicator, r.date, r.reason].some(v => v.toLowerCase().includes(query) || normalize(v).includes(normalized))
    );
    currentPage = 1;
    render();
  }

  form.addEventListener('submit', e => {
    e.preventDefault();
    search();
  });

  document.querySelectorAll('.filter').forEach(b => b.addEventListener('click', () => {
    type = b.dataset.type;
    document.querySelectorAll('.filter').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
    search();
  }));

  function move(delta) {
    currentPage += delta;
    render();
    $('summary').scrollIntoView({ block: 'start' });
  }

  $('prev').addEventListener('click', () => {
    if (currentPage > 1) move(-1);
  });
  $('next').addEventListener('click', () => {
    if (currentPage < Math.ceil(matches.length / PAGE_SIZE)) move(1);
  });

  Promise.all(
    sources.map(async ([path, kind, expected]) => {
      const response = await fetch(path, { credentials: 'same-origin' });
      if (!response.ok) throw new Error('Source unavailable');
      return parse(await response.text(), kind, expected);
    })
  ).then(groups => {
    records = groups.flat();
    loaded = true;
    search();
  }).catch(() => {
    failed = true;
    $('summary').textContent = 'Database could not be loaded.';
    empty('Search temporarily unavailable', 'Reload the page or use the plain-text intelligence resources on the homepage. No safety conclusion can be drawn.');
  });
})();
