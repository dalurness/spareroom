const maxBytes = 2 * 1024 * 1024;
const encoder = new TextEncoder();

export function parseVault(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length > maxBytes) throw Error('Invalid vault size');
  const data = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes));
  if (data?.encrypted === true) throw Error('This export needs its original vault recovery secret.');
  if (!data || data.format !== 'spareroom-vault' || data.version !== 1
      || typeof data.created !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(data.created)
      || !Array.isArray(data.entries) || !data.entries.length || data.entries.length > 4096) {
    throw Error('Unrecognized vault format');
  }
  return data.entries.map(entry => {
    if (!entry || !entry.name || !['name','username','password'].every(key =>
      typeof entry[key] === 'string' && encoder.encode(entry[key]).length <= 8192)) {
      throw Error('Invalid vault record');
    }
    return {name:entry.name,username:entry.username,password:entry.password};
  });
}

export async function readVault(reader, ref) {
  const parts = [];
  let length = 0;
  try {
    await reader.restore(ref, new WritableStream({write(part) {
      length += part.length;
      if (length > maxBytes) throw Error('Invalid vault size');
      parts.push(part.slice());
    }}));
    const all = new Uint8Array(length);
    try {
      let offset = 0;
      for (const part of parts) { all.set(part, offset); offset += part.length; }
      return parseVault(all);
    } finally { all.fill(0); }
  } finally {
    for (const part of parts) part.fill(0);
  }
}
