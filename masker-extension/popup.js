(async function () {
  'use strict';
  const M = window.Masker;
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(location.search);

  // ---------- theme ----------
  // Firefox draws the popup with the browser theme but a normal tab with the system /
  // "Website appearance" setting, so the full window could turn light while the popup is dark.
  // The popup passes its own scheme to the tab, and Settings can force one.
  const urlScheme = ['dark', 'light'].includes(params.get('scheme')) ? params.get('scheme') : '';
  function applyTheme(choice) {
    const t = choice === 'dark' || choice === 'light' ? choice : urlScheme;
    if (t) document.documentElement.dataset.theme = t;
    else delete document.documentElement.dataset.theme;
  }
  applyTheme('system'); // before the async settings load, to avoid a flash

  // ---------- storage: chrome.storage when loaded as an extension, memory otherwise ----------
  const hasExt = typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local;
  const mem = {};
  const store = {
    async get(area, key, def) {
      if (hasExt && chrome.storage[area]) {
        const r = await chrome.storage[area].get(key);
        return r[key] === undefined ? def : r[key];
      }
      const v = mem[area + ':' + key];
      return v === undefined ? def : v;
    },
    async set(area, key, val) {
      // never falls back from session (memory) to local (disk)
      if (hasExt && chrome.storage[area]) await chrome.storage[area].set({ [key]: val });
      else mem[area + ':' + key] = val;
    },
  };

  if (params.has('tab')) document.body.classList.add('wide');

  // settings live in storage.local (persist); the mapping lives in storage.session (RAM only).

  // Organisation-specific defaults (your company's names and domains) come from an optional,
  // git-ignored config.local.json next to this file; see config.example.json. Without it the
  // custom list starts empty and only the generic internal domains are used.
  let local = {};
  try {
    const res = await fetch('config.local.json');
    if (res.ok) local = await res.json();
  } catch {
    // no local config: fine
  }
  const list = (v) => (Array.isArray(v) ? v.map(String).filter(Boolean) : []);
  const LOCAL_CUSTOM = list(local.customList).join('\n');
  const LOCAL_DOMAINS = list(local.internalDomains);
  const LOCAL_PREVIOUS = list(local.previousCustomLists); // earlier defaults, upgraded if unchanged
  const DEFAULT_SKIP = 'shost\nsuser';
  const DEFAULT_DOMAINS = [...M.DEFAULT_INTERNAL_DOMAINS, ...LOCAL_DOMAINS].join('\n');
  const DEFAULT_PREFIXES = M.DEFAULT_HOST_PREFIXES.join('\n');

  const settings = (await store.get('local', 'settings', null)) || {};
  settings.enabled = Object.assign(M.defaultEnabled(), settings.enabled || {});
  if (typeof settings.customText !== 'string' || !settings.customText.trim() || LOCAL_PREVIOUS.includes(settings.customText.trim())) {
    settings.customText = LOCAL_CUSTOM;
  }
  if (typeof settings.skipText !== 'string') settings.skipText = DEFAULT_SKIP;
  if (typeof settings.domainsText !== 'string') settings.domainsText = DEFAULT_DOMAINS;
  // add local domains missing from an existing list, once per config version
  const cfgVersion = Number(local.version) || 0;
  if (LOCAL_DOMAINS.length && (settings.localConfigVersion || 0) < cfgVersion) {
    const have = settings.domainsText.split(/[\s,]+/).map((d) => d.toLowerCase());
    const missing = LOCAL_DOMAINS.filter((d) => !have.includes(d.toLowerCase()));
    if (missing.length) settings.domainsText = [settings.domainsText.trim(), ...missing].filter(Boolean).join('\n');
    settings.localConfigVersion = cfgVersion;
  }
  if (typeof settings.prefixesText !== 'string') settings.prefixesText = DEFAULT_PREFIXES;
  if (typeof settings.revealSecrets !== 'boolean') settings.revealSecrets = false;
  if (!['system', 'dark', 'light'].includes(settings.theme)) settings.theme = 'system';
  applyTheme(settings.theme);

  const lines = (s) => s.split(/[\s,]+/).filter(Boolean);
  let state = (await store.get('session', 'mapping', null)) || M.newState();

  const saveSettings = () => store.set('local', 'settings', settings);
  const saveState = () => store.set('session', 'mapping', state);

  // ---------- draft ----------
  // A browser popup is destroyed as soon as it loses focus. The text fields are kept in
  // storage.session (memory only, like the mapping table) so reopening the popup brings them back.
  // "Clear" wipes them; closing the browser does too.
  const draft = (await store.get('session', 'draft', null)) || {};
  let lastItems = draft.items || [];
  let draftTimer;
  function saveDraft(now) {
    clearTimeout(draftTimer);
    const write = () =>
      store
        .set('session', 'draft', {
          input: $('input').value,
          output: $('output').value,
          items: lastItems,
          aiInput: $('aiInput').value,
          unmaskOutput: $('unmaskOutput').value,
          unmaskSummary: $('unmaskSummary').hidden ? '' : $('unmaskSummary').textContent,
          unmaskSummaryClass: $('unmaskSummary').className,
          tab: document.querySelector('.tab.active')?.dataset.tab || 'mask',
        })
        .catch(() => {}); // e.g. over the session-storage quota: keep working without a draft
    if (now) write();
    else draftTimer = setTimeout(write, 150);
  }

  // ---------- tabs ----------
  function showTab(name) {
    document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
    document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + name));
    if (name === 'settings') updateMapCount();
  }
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      showTab(btn.dataset.tab);
      saveDraft(true);
    });
  });

  $('openTab').addEventListener('click', () => {
    const current = document.documentElement.dataset.theme;
    const scheme = current || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const page = `popup.html?tab=1&scheme=${scheme}`;
    if (hasExt && chrome.tabs) chrome.tabs.create({ url: chrome.runtime.getURL(page) });
    else window.open(page);
    window.close();
  });

  // ---------- copy ----------
  async function copy(text, statusEl) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    statusEl.textContent = 'Copied';
    setTimeout(() => (statusEl.textContent = ''), 1500);
  }

  // ---------- mask ----------
  function renderSummary(items) {
    const box = $('summary');
    box.replaceChildren();
    box.hidden = false;
    if (!items.length) {
      box.className = 'summary warn';
      box.textContent = 'No sensitive data found. Check it anyway: add any missed names or companies under Settings > Custom list.';
      $('detailsBox').hidden = true;
      return;
    }
    box.className = 'summary';
    const counts = {};
    for (const it of items) counts[it.type] = (counts[it.type] || 0) + 1;
    const lead = document.createElement('span');
    lead.textContent = `${items.length} value${items.length === 1 ? '' : 's'} masked:`;
    box.appendChild(lead);
    for (const [type, n] of Object.entries(counts)) {
      const chip = document.createElement('span');
      chip.className = 'chip';
      chip.textContent = `${type} × ${n}`;
      box.appendChild(chip);
    }

    const list = $('itemList');
    list.replaceChildren();
    for (const it of items) {
      const li = document.createElement('li');
      const a = document.createElement('span');
      const b = document.createElement('span');
      a.textContent = `[${it.placeholder}]`;
      const v = it.value.replace(/\s+/g, ' ');
      b.textContent = v.length > 60 ? v.slice(0, 60) + '…' : v;
      b.title = v;
      li.append(a, b);
      list.appendChild(li);
    }
    $('detailsBox').hidden = false;
  }

  function doMask() {
    const text = $('input').value;
    if (!text.trim()) return;
    const res = M.mask(text, {
      enabled: settings.enabled,
      customTerms: M.parseCustomTerms(settings.customText),
      skipKeys: lines(settings.skipText),
      internalDomains: lines(settings.domainsText),
      hostPrefixes: lines(settings.prefixesText),
      state,
    });
    state = res.state;
    saveState();
    $('output').value = res.text;
    $('copyMasked').disabled = false;
    lastItems = res.items;
    renderSummary(res.items);
    saveDraft(true);
  }

  $('maskBtn').addEventListener('click', doMask);
  $('input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      doMask();
    }
  });
  $('clearInput').addEventListener('click', () => {
    $('input').value = '';
    $('output').value = '';
    $('copyMasked').disabled = true;
    $('summary').hidden = true;
    $('detailsBox').hidden = true;
    lastItems = [];
    saveDraft(true);
    $('input').focus();
  });
  $('clearUnmask').addEventListener('click', () => {
    $('aiInput').value = '';
    $('unmaskOutput').value = '';
    $('copyUnmasked').disabled = true;
    $('unmaskSummary').hidden = true;
    saveDraft(true);
    $('aiInput').focus();
  });
  for (const id of ['input', 'aiInput']) {
    $(id).addEventListener('input', () => saveDraft(false));
    $(id).addEventListener('paste', () => setTimeout(() => saveDraft(true), 0));
  }
  $('copyMasked').addEventListener('click', () => copy($('output').value, $('copyStatus')));

  // ---------- unmask ----------
  function doUnmask() {
    const text = $('aiInput').value;
    if (!text.trim()) return;
    const r = M.unmask(text, state, { revealSecrets: settings.revealSecrets });
    $('unmaskOutput').value = r.text;
    $('copyUnmasked').disabled = false;
    const box = $('unmaskSummary');
    box.hidden = false;
    box.className = r.replaced || r.redacted ? 'summary' : 'summary warn';
    const parts = [];
    if (r.replaced) parts.push(`${r.replaced} tag${r.replaced === 1 ? '' : 's'} restored.`);
    if (r.redacted) parts.push(`${r.redacted} secret${r.redacted === 1 ? '' : 's'} kept redacted.`);
    if (!parts.length) parts.push('No known tags found.');
    if (r.unknown.length) parts.push(`Not in the table: ${r.unknown.map((u) => `[${u}]`).join(', ')}`);
    box.textContent = parts.join(' ');
    saveDraft(true);
  }
  $('unmaskBtn').addEventListener('click', doUnmask);
  $('aiInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      doUnmask();
    }
  });
  $('copyUnmasked').addEventListener('click', () => copy($('unmaskOutput').value, $('copyStatus2')));

  // ---------- settings ----------
  function checkRow(labelText, hintText, checked, onChange) {
    const label = document.createElement('label');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = checked;
    cb.addEventListener('change', () => onChange(cb.checked));
    const span = document.createElement('span');
    const name = document.createElement('span');
    name.className = 'check-label';
    name.textContent = labelText;
    span.appendChild(name);
    if (hintText) {
      const hint = document.createElement('span');
      hint.className = 'check-hint';
      hint.textContent = hintText;
      span.appendChild(hint);
    }
    label.append(cb, span);
    return label;
  }

  const catBox = $('categoryList');
  for (const c of M.CATEGORIES) {
    catBox.appendChild(
      checkRow(c.label, c.hint, settings.enabled[c.id] !== false, (on) => {
        settings.enabled[c.id] = on;
        saveSettings();
      })
    );
  }

  $('secretsBox').appendChild(
    checkRow(
      'Restore secrets when unmasking',
      'Off: passwords, keys and tokens stay as [REDACTED PASSWORD] etc., so they never end up in case notes.',
      settings.revealSecrets,
      (on) => {
        settings.revealSecrets = on;
        saveSettings();
      }
    )
  );

  // Text settings saved as you type.
  function bindText(id, field, noteId) {
    const el = $(id);
    el.value = settings[field];
    let timer;
    el.addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        settings[field] = el.value;
        await saveSettings();
        $(noteId).textContent = 'Saved';
        setTimeout(() => ($(noteId).textContent = ''), 1200);
      }, 400);
    });
  }
  bindText('customTerms', 'customText', 'savedNote');
  bindText('skipKeys', 'skipText', 'savedNoteSkip');
  bindText('internalDomains', 'domainsText', 'savedNoteDomains');
  bindText('hostPrefixes', 'prefixesText', 'savedNotePrefixes');

  const themeSel = $('theme');
  themeSel.value = settings.theme;
  themeSel.addEventListener('change', () => {
    settings.theme = themeSel.value;
    applyTheme(settings.theme);
    saveSettings();
  });

  function updateMapCount() {
    $('mapCount').textContent = String(Object.keys(state.byPh).length);
  }
  $('resetMap').addEventListener('click', async () => {
    state = M.newState();
    await saveState();
    updateMapCount();
  });

  // ---------- restore the draft ----------
  $('input').value = draft.input || '';
  $('output').value = draft.output || '';
  $('copyMasked').disabled = !draft.output;
  if (draft.output) renderSummary(lastItems);
  $('aiInput').value = draft.aiInput || '';
  $('unmaskOutput').value = draft.unmaskOutput || '';
  $('copyUnmasked').disabled = !draft.unmaskOutput;
  if (draft.unmaskSummary) {
    $('unmaskSummary').hidden = false;
    $('unmaskSummary').className = draft.unmaskSummaryClass || 'summary';
    $('unmaskSummary').textContent = draft.unmaskSummary;
  }
  showTab(['mask', 'unmask', 'settings'].includes(draft.tab) ? draft.tab : 'mask');
  (draft.tab === 'unmask' ? $('aiInput') : $('input')).focus();
})();
