// A scan is a sequence of observations, not a simultaneous availability proof.
const fields = ['none', 'one', 'two_or_more', 'newly_unverified'];
const count = n => Number.isSafeInteger(n) && n >= 0;
const fail = () => { throw Error('Snapshot check changed or arrived out of order.'); };

export function addPage(prior, offset, {view, total, objects, zone_loss: rows}) {
  if (!count(offset) || !count(total) || typeof view !== 'string' || !view ||
      !Array.isArray(objects) || !objects.length || objects.length > 16 ||
      offset + objects.length > total || !Array.isArray(rows)) fail();
  if (prior ? prior.view !== view || prior.total !== total || prior.checked !== offset : offset !== 0) fail();
  if (prior && rows.length !== prior.rows.length) fail();
  const next = rows.map(({members, counts}, i) => {
    if (!Array.isArray(members) || !members.length || members.some(name => typeof name !== 'string') ||
        fields.some(k => !count(counts?.[k])) ||
        counts.none + counts.one + counts.two_or_more !== objects.length ||
        counts.newly_unverified > counts.none) fail();
    const before = prior?.rows[i];
    if (before && JSON.stringify(before.members) !== JSON.stringify(members)) fail();
    const merged = {};
    for (const k of fields) merged[k] = counts[k] + (before?.counts[k] ?? 0);
    return {members, counts: merged};
  });
  return {view, total, checked: offset + objects.length, rows: next};
}
