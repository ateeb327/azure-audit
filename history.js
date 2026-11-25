// "Since last audit": snapshots of past runs and what changed. Pure: no storage, no Azure calls.
// Used by the page (served as /history.js) and by test/history.test.js.
//
// A snapshot keeps, per resource group and check, Azure's own status (before risk acceptances:
// accepting a risk is not fixing it) and, for fails, which resources were flagged:
//   { at: ISO time the Azure data was fetched, rgs: { [lowercased group]: { [check id]: { s, bad? } } } }
// Cells that errored or were still loading are left out, so a failed read never shows as a change.
//
// A run is compared, per resource group, with the latest earlier snapshot that has that group:
//   new    - was not failing, now fails
//   fixed  - was failing, now passes (or the resource is gone: n/a)
//   better - still failing with fewer flagged resources, or now only needs review
//   worse  - still failing, with a resource flagged that was not before
// A check that did not exist in the earlier snapshot is not a change (a new question is not a new finding).

(function () {
  const lower = (s) => String(s || '').toLowerCase();
  const SKIP = new Set(['error', 'loading']);
  const CLEAR = new Set(['pass', 'na', 'info']);
  const MAX = 20; // snapshots kept per subscription

  // A flagged item: its path inside the resource group plus its name (findings can share a resource).
  const itemKey = (i) => lower(i.id).replace(/^\/subscriptions\/[^/]+\/resourcegroups\/[^/]+/, '') + '|' + i.name;

  function snapshot(checks, envs, at) {
    const rgs = {};
    for (const e of envs) {
      const cells = {};
      for (const c of checks) {
        const r = (c.raw || c.results)[e.key];
        if (!r || SKIP.has(r.status)) continue;
        cells[c.id] = r.status === 'fail' ? { s: 'fail', bad: r.items.filter((i) => i.bad).map(itemKey) } : { s: r.status };
      }
      rgs[lower(e.rg)] = cells;
    }
    return { at, rgs };
  }

  // Add a snapshot. Same fetch time (cached data, or a second run over other groups): merge, do not duplicate.
  function add(history, snap) {
    const same = history.find((h) => h.at === snap.at);
    const out = same ? history.map((h) => (h === same ? { at: h.at, rgs: { ...h.rgs, ...snap.rgs } } : h)) : [...history, snap];
    return out.sort((a, b) => (a.at < b.at ? -1 : 1)).slice(-MAX);
  }

  const previous = (history, rg, at) => [...history].reverse().find((h) => h.at < at && h.rgs[lower(rg)]);

  // Changes between two cell maps of one resource group.
  function compare(before, now) {
    const out = [];
    for (const [id, cur] of Object.entries(now)) {
      const old = before[id];
      if (!old) continue;
      const was = old.s === 'fail', is = cur.s === 'fail';
      const oldBad = old.bad || [], curBad = cur.bad || [];
      if (!was && is) out.push({ id, kind: 'new', added: curBad, removed: [] });
      else if (was && CLEAR.has(cur.s)) out.push({ id, kind: 'fixed', added: [], removed: oldBad });
      else if (was && cur.s === 'review') out.push({ id, kind: 'better', added: [], removed: oldBad });
      else if (was && is) {
        const added = curBad.filter((k) => !oldBad.includes(k)), removed = oldBad.filter((k) => !curBad.includes(k));
        if (added.length) out.push({ id, kind: 'worse', added, removed });
        else if (removed.length) out.push({ id, kind: 'better', added, removed });
      }
    }
    return out;
  }

  // Per resource group of the current snapshot: { since: earlier snapshot time or null, list: changes or null }.
  function changes(history, cur) {
    const out = {};
    for (const rg of Object.keys(cur.rgs)) {
      const prev = previous(history, rg, cur.at);
      out[rg] = prev ? { since: prev.at, list: compare(prev.rgs[rg], cur.rgs[rg]) } : { since: null, list: null };
    }
    return out;
  }

  // Fail count of one resource group in each snapshot that has it, oldest first.
  const trend = (history, rg) => history.filter((h) => h.rgs[lower(rg)])
    .map((h) => ({ at: h.at, fails: Object.values(h.rgs[lower(rg)]).filter((c) => c.s === 'fail').length }));

  const api = { MAX, itemKey, snapshot, add, compare, changes, trend };
  // "History" is taken by the browser (window.History), hence AuditHistory.
  if (typeof module !== 'undefined') module.exports = api; else window.AuditHistory = api;
})();
