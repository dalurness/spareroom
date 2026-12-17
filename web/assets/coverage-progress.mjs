// A scan is a sequence of observations, not a simultaneous availability proof.
const fields = ['none', 'one', 'two_or_more', 'newly_unverified'];
const BASELINE_LIMIT = 4096;
const fullId = id => typeof id === 'string' && id.length === 64 && /^[0-9a-f]{64}$/.test(id);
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
  let baseline = null;
  if (total <= BASELINE_LIMIT && (!prior || prior.baseline)) {
    const ids = new Set(prior?.baseline);
    for (const object of objects) {
      if (!fullId(object?.id) || !count(object.zones) || object.zones < 2 || ids.has(object.id)) break;
      ids.add(object.id);
    }
    if (ids.size === offset + objects.length) baseline = ids;
  }
  return {view, total, checked: offset + objects.length, rows: next, baseline};
}

export function baselineText(scan) {
  if (!scan?.baseline || scan.checked !== scan.total || scan.baseline.size !== scan.total) return null;
  return [...scan.baseline].sort().join('\n') + '\n';
}

// Called after the complete object map has been matched to the signed inventory.
export function replicaFloor(objects, unknownManifests) {
  if (unknownManifests || !objects.size) return null;
  let floor = 2;
  for (const {zones, zoneIds} of objects.values()) {
    if (!count(zones) || !Array.isArray(zoneIds) || zoneIds.length !== zones ||
        zoneIds.some(zone => typeof zone !== 'string' || !zone) ||
        new Set(zoneIds).size !== zones) return null;
    floor = Math.min(floor, zones);
  }
  return floor;
}
