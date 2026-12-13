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
    // Match the generator's repair for the historical literal empty mailbox.
    if (kind === 'email') text = text.replace(/^""@([^,\r\n]+),(?=\d{4}-\d{1,2}-\d{1,2},)/gm, (_, host) => '"""""@' + host + '",');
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


  // Search-only normalization; never mutate or fetch an indicator.
  const restore = s => s.replace(/\[\.\]/g, '.').replace(/\[@\]/g, '@')
    .replace(/^(?:hxxp|http)(s?)(?:\[:\]|:)\/\//i, (_, secure) => 'http' + secure.toLowerCase() + '://');
  const defang = s => s.replace(/https?(?:\[:\]|:)\/\//gi, m => /^https/i.test(m) ? 'hxxps[:]//' : 'hxxp[:]//')
    .replace(/\[\.\]|\./g, '[.]').replace(/\[@\]|@/g, '[@]');
  function host(value) {
    const v = value.replace(/\.$/, '').toLowerCase();
    if (!v || /[\s\x00-\x1f\x7f\\/:@?#%\[\]]/.test(v)) return null;
    try {
      const ascii = new URL('http://' + v).hostname;
      // Do not treat IP literals, single labels or ambiguous numeric hosts as domains.
      if (ascii.length > 253 || !ascii.includes('.') || /^\d+$/.test(ascii.split('.').pop()) ||
          !ascii.split('.').every(x => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))) return null;
      return ascii;
    } catch (_) { return null; }
  }
  function mailbox(value) {
    const v = restore(value.trim());
    const scopes = [...v.matchAll(/[<(]([^<>()]+)[>)]/g)].map(m => m[1]).filter(s => s.includes('@'));
    if (scopes.length > 1) return null;
    const scope = scopes.length ? scopes[0] : v;
    const parts = [...scope.matchAll(/(?<![\w.@])([A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+)@([^\s<>()\[\],;:@/]+)/g)];
    if (parts.length !== 1 || (scope.match(/@/g) || []).length !== 1) {
      const redacted = /^(?:\[REDACTED\]|"")?@([^\s@]+)$/i.exec(scope);
      const h = redacted && host(redacted[1]);
      return h ? {key:null, host:h} : null;
    }
    const local = parts[0][1], h = host(parts[0][2]);
    if (!h) return null;
    if (local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return {key:null,host:h};
    // Mailbox local-part case is preserved. Do not merge provider aliases.
    return {key:local + '@' + h, host:h};
  }
  function urlValue(value) {
    const v = restore(value.trim()).replace(/^https?:\/\//i, '');
    if (!v || /[\s\x00-\x1f\x7f\\]/.test(v)) return null;
    const m = /^([^/?#]+)(.*)$/.exec(v);
    if (!m || /@|\[redacted\]/i.test(m[1])) return null;
    try {
      const parsed = new URL('http://' + v); // local parsing only; never infer stored scheme
      if (!parsed.hostname) return null;
      const hm = /^(\[[^\]]+\]|[^:]+)(:\d+)?$/.exec(m[1]);
      if (!hm || /[%{}]/.test(hm[1])) return null;
      const h = host(hm[1]);
      if (!h && !/^\[[0-9a-f:.]+\]$/i.test(hm[1]) && !/^\d+\.\d+\.\d+\.\d+$/.test(hm[1])) return null;
      return {key:(h || hm[1].toLowerCase())+(hm[2]||'')+m[2],host:h};
    } catch (_) { return null; }
  }
  function phone(value) {
    const v = value.trim();
    if (!/^\+?[0-9 ()-]+$/.test(v)) return null;
    const n = v.replace(/[ ()-]/g, '');
    return /^\+?\d{3,15}$/.test(n) ? n : null;
  }
  function day(value) {
    const m = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(value.trim());
    if (!m) return '';
    const d = m[1]+'-'+m[2].padStart(2,'0')+'-'+m[3].padStart(2,'0');
    const t = new Date(d+'T00:00:00Z');
    return Number.isFinite(t.getTime()) && t.toISOString().slice(0,10) === d ? d : '';
  }
  function normalizeRecord(r) {
    const raw = r.indicator.trim();
    const parsed = r.kind === 'email' ? mailbox(raw) : r.kind === 'url' ? urlValue(raw) : {key:phone(raw),host:null};
    return {...r, raw, key:parsed && parsed.key, host:parsed && parsed.host, day:day(r.date)};
  }
  function classify(value) {
    const v = restore(value.trim());
    if (/^https?:\/\//i.test(v) || /[/?#]/.test(v) || /:\d+$/.test(v)) { const u = urlValue(v); if (u) return {kind:'url', ...u}; }
    // A full mailbox query must be a mailbox, not an arbitrary display-name string.
    if (/^[^\s<>(),;]+@[^\s<>(),;]+$/.test(v)) { const m = mailbox(v); if (m && m.key) return {kind:'email', ...m}; }
    const h = host(v); if (h) return {kind:'domain', key:h, host:h};
    // Avoid classifying years/dates or short numeric keywords as phone queries.
    const n = phone(v); if (n && !day(v) && n.replace(/^\+/,'').length >= 7) return {kind:'phone',key:n,host:null};
    return {kind:'keyword'};
  }
  // Public mailbox providers: a shared domain is not useful mailbox correlation.
  // Match normalized hostnames exactly; never suppress unrelated lookalike domains.
  const publicMailHosts = new Set([
    'gmail.com', 'googlemail.com',
    'outlook.com', 'hotmail.com', 'live.com', 'msn.com',
    'hotmail.co.uk', 'hotmail.fr', 'hotmail.de', 'hotmail.it', 'hotmail.es',
    'live.co.uk', 'live.fr', 'live.de', 'live.it', 'live.nl', 'live.ca',
    'yahoo.com', 'ymail.com', 'rocketmail.com', 'yahoo.co.uk', 'yahoo.co.jp',
    'yahoo.com.sg', 'yahoo.com.au', 'yahoo.ca', 'yahoo.fr', 'yahoo.de',
    'yahoo.it', 'yahoo.es', 'yahoo.co.in', 'yahoo.com.br', 'yahoo.com.tw',
    'yahoo.com.hk', 'icloud.com', 'me.com', 'mac.com', 'aol.com', 'aim.com',
    'proton.me', 'protonmail.com', 'protonmail.ch', 'pm.me',
    'gmx.com', 'gmx.net', 'gmx.de', 'gmx.at', 'gmx.ch', 'mail.com',
    'fastmail.com', 'fastmail.fm', 'tuta.com', 'tutanota.com', 'tutamail.com',
    'yandex.com', 'yandex.ru', 'ya.ru', 'mail.ru', 'inbox.ru', 'bk.ru', 'list.ru',
    'qq.com', 'foxmail.com', '163.com', '126.com', 'yeah.net',
    'naver.com', 'daum.net', 'hanmail.net', 'rediffmail.com', 'zoho.com', 'zohomail.com'
  ]);
  const publicMailboxQuery = parsed => parsed.kind === 'email' && publicMailHosts.has(parsed.host);
  const compare = (a,b) => a < b ? -1 : a > b ? 1 : 0;
  const labels = {100:'Exact reported value',90:'Normalized indicator match',85:'Published URL prefix match',80:'Observed hostname match',60:'Related subdomain',30:'Keyword in indicator',20:'Keyword in date or reason',0:''};
  function score(r, q, parsed, mode) {
    if (!q) return 0;
    if (mode !== 'keyword') {
      if (mode === 'smart' && publicMailboxQuery(parsed) && r.kind !== 'email') return -1;
      if (r.raw === q) return 100;
      if (r.kind === parsed.kind && r.key && r.key === parsed.key) return 90;
      // Preserve true matches, but never expand a public mailbox query to other records.
      if (mode === 'smart' && publicMailboxQuery(parsed)) return -1;
      if (mode === 'smart' && r.kind === 'url' && parsed.kind === 'url' && r.key && parsed.key && /\[redacted\]/i.test(r.key) && r.host && r.host === parsed.host && parsed.key.startsWith(r.key.split(/\[redacted\]/i)[0])) return 85;
      if (parsed.host && r.host === parsed.host && (mode !== 'exact' || parsed.kind === 'domain')) return 80;
      if (mode !== 'exact' && parsed.host && r.host && r.host.endsWith('.'+parsed.host)) return 60;
      if (mode === 'exact' || parsed.kind !== 'keyword') return -1;
    }
    const low = restore(q).toLowerCase();
    if (restore(r.raw).toLowerCase().includes(low)) return 30;
    if ([r.date,r.day,r.reason].some(v => restore(v).toLowerCase().includes(low))) return 20;
    return -1;
  }
  function groupResults(rows) {
    const groups = new Map();
    for (const {r, rank} of rows) {
      // Keep ambiguous legacy rows searchable; group only exact raw value if no trusted key.
      const id = JSON.stringify([r.kind, r.key === null || r.key === undefined ? 'raw' : 'normalized',r.key || r.raw]);
      let g = groups.get(id);
      if (!g) { g = {kind:r.kind, value:r.key || r.raw, host:r.host, rank, observations:[]}; groups.set(id,g); }
      g.rank = Math.max(g.rank, rank); g.observations.push(r);
    }
    for (const g of groups.values()) {
      g.observations.sort((a,b) => compare(b.day,a.day));
      const dated = g.observations.filter(r => r.day);
      g.last = dated.length ? dated[0].day : '';
      g.first = dated.length ? dated[dated.length-1].day : '';
    }
    return [...groups.values()];
  }

  const node = (tag, className, value) => {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (value !== undefined) n.textContent = value;
    return n;
  };
  function safeAdvisory(reason) {
    return /^https:\/\/(?:x\.com|twitter\.com)\/[A-Za-z0-9_]+\/status\/\d+\/?$/.test(reason.trim()) ? reason.trim() : null;
  }
  function empty(title, body) {
    const box = node('div', 'empty');
    box.append(node('strong', '', title), node('span', '', body));
    $('results').replaceChildren(box); $('pagination').hidden = true;
  }
  function observation(r) {
    const item = node('div','observation');
    item.append(node('span','date',r.day ? 'Added '+r.day : 'Date not recorded / invalid'));
    item.append(node('span','observation-value',defang(r.indicator)));
    const reason = node('p','reason'); const advisory = safeAdvisory(r.reason);
    if (advisory) {
      const a = node('a','','View related advisory on X / Twitter');
      a.href = advisory; a.target = '_blank'; a.rel = 'noopener noreferrer'; reason.append(a);
    } else reason.textContent = r.reason || 'No reason recorded in source.';
    item.append(reason);
    if (r.incomplete) item.append(node('p','hint','Source record has incomplete metadata.'));
    return item;
  }
  let matchedCount = 0;
  const unavailable = [];
  function render() {
    const start = (currentPage-1)*PAGE_SIZE, total = matches.length, pages = Math.max(1,Math.ceil(total/PAGE_SIZE));
    $('summary').textContent = `${total.toLocaleString()} ${total===1?'indicator':'indicators'} · ${matchedCount.toLocaleString()} matching observations · ${records.length.toLocaleString()} source records loaded` + (total ? ` · Showing ${start+1}–${Math.min(start+PAGE_SIZE,total)}` : '');
    if (!total) { empty('No matching records', unavailable.length ? 'Coverage is incomplete. Try another query or reload missing sources. No match does not mean safe.' : 'Try another query, date range or match mode. No match does not mean safe.'); return; }
    const frag = document.createDocumentFragment();
    for (const g of matches.slice(start,start+PAGE_SIZE)) {
      const card = node('article','result'), top = node('div','result-top');
      top.append(node('span','category',names[g.kind]));
      if (g.rank) top.append(node('span','match-label',labels[g.rank]));
      card.append(top,node('strong','indicator',defang(g.value)));
      if (g.host) card.append(node('p','result-host','Observed domain: '+defang(g.host)));
      const meta = node('div','result-meta');
      meta.append(node('span','',`First matching record: ${g.first || 'Unknown'}`),node('span','',`Latest matching record: ${g.last || 'Unknown'}`),node('span','',`${g.observations.length} matching ${g.observations.length===1?'observation':'observations'}`));
      card.append(meta);
      if (g.observations.length === 1) card.append(observation(g.observations[0]));
      else {
        const detail = node('details','observation-group');
        detail.append(node('summary','',`View ${g.observations.length} matching observations`));
        // Defer rendering long observation histories until expanded.
        detail.addEventListener('toggle', () => {
          if (detail.open && detail.children.length === 1) {
            const list = document.createDocumentFragment();
            for (const r of g.observations) list.append(observation(r));
            detail.append(list);
          }
        });
        card.append(detail);
      }
      frag.append(card);
    }
    $('results').replaceChildren(frag); $('pagination').hidden=pages<=1;
    $('page-label').textContent=`Page ${currentPage} of ${pages}`; $('prev').disabled=currentPage<=1; $('next').disabled=currentPage>=pages;
  }
  function search() {
    if (!loaded) return;
    const q = input.value.trim(), parsed = classify(q), mode = $('match-mode').value;
    const from = $('date-from').value, to = $('date-to').value;
    if (from && to && from > to) {
      $('summary').textContent='Invalid date range.';
      empty('Check the date range','The start date must be on or before the end date.'); return;
    }
    $('search-mode-note').textContent = !q ? 'Browsing all reported indicators.' : mode === 'keyword' ? 'Keyword search across indicator, recorded date and reason.' : mode === 'exact' ? 'Exact or conservatively normalized matches only (domain queries match observed hostnames).' : mode === 'smart' && publicMailboxQuery(parsed) ? 'Recognized email query · Public email provider: exact or normalized mailbox matches only. Search the domain directly to explore its reported observations.' : parsed.kind === 'keyword' ? 'Keyword search across indicator, recorded date and reason.' : 'Recognized '+parsed.kind+' query · Exact matches first; domain relationships are context only.';
    const rows = [];
    for (const r of records) {
      if (type !== 'all' && r.kind !== type) continue;
      if ((from || to) && (!r.day || (from && r.day < from) || (to && r.day > to))) continue;
      const rank = score(r,q,parsed,mode);
      if (rank >= 0) rows.push({r,rank});
    }
    matchedCount = rows.length;
    matches = groupResults(rows);
    const sort = $('sort-results').value;
    matches.sort((a,b) => (sort === 'relevance' ? b.rank-a.rank : 0) || (sort === 'oldest' ? (a.first ? (b.first ? compare(a.first,b.first) : -1) : b.first ? 1 : 0) : compare(b.last,a.last)) || compare(a.kind,b.kind) || compare(a.value,b.value));
    currentPage=1; render();
  }
  form.addEventListener('submit',e=>{e.preventDefault();search();});
  document.querySelectorAll('.filter').forEach(b=>b.addEventListener('click',()=>{
    type=b.dataset.type; document.querySelectorAll('.filter').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));search();
  }));
  for (const id of ['match-mode','date-from','date-to','sort-results']) $(id).addEventListener('change',search);
  $('reset-filters').addEventListener('click',()=>{
    $('date-from').value=''; $('date-to').value=''; $('match-mode').value='smart'; $('sort-results').value='relevance'; type='all';
    document.querySelectorAll('.filter').forEach(x=>x.setAttribute('aria-pressed',String(x.dataset.type==='all')));search();
  });
  function move(delta){currentPage+=delta;render();$('summary').scrollIntoView({block:'start'});}
  $('prev').addEventListener('click',()=>{if(currentPage>1)move(-1);});
  $('next').addEventListener('click',()=>{if(currentPage<Math.ceil(matches.length/PAGE_SIZE))move(1);});
  // Each source is independently validated. Partial data never implies full coverage.
  Promise.allSettled(sources.map(async ([path,kind,expected])=>{
    const response=await fetch(path,{credentials:'same-origin'});
    if(!response.ok)throw new Error('Source unavailable');
    const parsed=parse(await response.text(),kind,expected);
    if(!parsed.length)throw new Error('Empty source');
    return parsed.map(normalizeRecord);
  })).then(results=>{
    results.forEach((result,i)=>{if(result.status==='fulfilled') records.push(...result.value);else unavailable.push(sources[i][0]);});
    if(unavailable.length){$('coverage-warning').hidden=false;$('coverage-warning').textContent='Incomplete database coverage: '+unavailable.join(', ')+' could not be loaded. Results may be incomplete. Reload to retry.';}
    if(unavailable.length===sources.length){$('summary').textContent='Database could not be loaded.';empty('Search temporarily unavailable','Reload or use public TXT files. No safety conclusion can be drawn.');return;}
    loaded=true;search();
  });
})();
