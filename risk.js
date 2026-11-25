// Risk acceptance rules. Pure: no storage, no Azure calls.
// Used by the page (served as /risk.js) and by test/risk.test.js.
//
// A risk is accepted per flagged resource of one check, with a reason. The page keeps acceptances
// in the browser: { [key]: { reason, at: ISO date } }, key = check id | resource id | item name
// (the item name tells apart findings that share a resource id, e.g. two rules of one NSG).
//
// An acceptance holds only for the resource it was given to. Azure ids are paths, so a resource
// deleted and created again under the same name gets the same id. The creation time tells them apart:
//   resource created before the acceptance  -> accepted
//   resource created after it               -> recreated: the acceptance no longer holds, back to fail
//   creation time not found                 -> accepted, marked "creation time unknown"
//   creation times could not be read at all -> paused: nothing counts as accepted (fail stays fail)
// Only "fail" cells change. A cell whose flagged resources are all accepted gets status "accepted":
// shown yellow, never green, never counted as a pass.

(function () {
  const lower = (s) => String(s || '').toLowerCase();

  const key = (checkId, item) => [checkId, lower(item.id), item.name].join('|');

  // The top-level resource of an id: /subscriptions/s/resourceGroups/g/providers/Namespace/type/name
  const topLevel = (id) => {
    const p = lower(id).split('/');
    return p[5] === 'providers' ? p.slice(0, 9).join('/') : lower(id);
  };

  // created: { times: { [lowercased id]: ISO time } } or { error }
  function judge(acc, item, created) {
    if (!acc) return null;
    if (!created || created.error || !created.times) return { ...acc, state: 'paused' };
    const t = created.times[lower(item.id)] || created.times[topLevel(item.id)];
    if (!t) return { ...acc, state: 'accepted', unknown: true };
    return Date.parse(t) < Date.parse(acc.at) ? { ...acc, state: 'accepted' } : { ...acc, state: 'recreated', createdAt: t };
  }

  const n = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

  // One cell's result as the page shows it. Flagged items get .risk (the judged acceptance or null).
  function apply(checkId, result, store, created) {
    if (result.status !== 'fail') return result;
    const bad = result.items.filter((i) => i.bad);
    if (!bad.length) return result;
    const items = result.items.map((i) => (i.bad ? { ...i, risk: judge(store[key(checkId, i)], i, created) } : i));
    const accepted = items.filter((i) => i.risk?.state === 'accepted').length;
    const paused = items.some((i) => i.risk?.state === 'paused');
    const recreated = items.filter((i) => i.risk?.state === 'recreated').length;
    if (accepted === bad.length) return { ...result, status: 'accepted', items, answer: `Risk accepted for ${accepted === 1 ? 'the flagged resource' : `all ${accepted} flagged resources`}. ${result.answer}` };
    const notes = [
      accepted && `${accepted} of ${bad.length} risk accepted.`,
      recreated && `${n(recreated, 'acceptance')} dropped: resource created again after it.`,
      paused && 'Risk acceptances paused: could not read creation times.',
    ].filter(Boolean);
    return { ...result, items, answer: [result.answer, ...notes].join(' ') };
  }

  const api = { key, topLevel, judge, apply };
  if (typeof module !== 'undefined') module.exports = api; else window.Risk = api;
})();
