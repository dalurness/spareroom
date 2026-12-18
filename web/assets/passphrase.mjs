// Client-side passphrase policy. The server never sees the passphrase, so
// this is the only place a weak choice can be caught. A leaked sealed bundle
// can be attacked offline, which makes length and unpredictability the only
// real defense. This is a lightweight check, not a full strength estimator.
export const MIN_LENGTH = 16;
const MIN_UNIQUE = 6;
const MIN_BITS = 70;
const COMMON = ['password', 'passphrase', 'qwerty', 'asdf', 'zxcv', 'letmein', 'iloveyou',
  'welcome', 'admin', 'spareroom', 'backup', '1234', 'abcd', 'monkey', 'dragon', 'secret'];

function pool(text) {
  let size = 0;
  if (/[a-z]/.test(text)) size += 26;
  if (/[A-Z]/.test(text)) size += 26;
  if (/[0-9]/.test(text)) size += 10;
  if (/[^a-zA-Z0-9]/.test(text)) size += 33;
  return size;
}

function periodic(text) {
  for (let period = 1; period <= 4; period++) {
    if (text.length >= period * 3 && [...text].every((c, i) => c === text[i % period])) return true;
  }
  return false;
}

function sequential(text) {
  let run = 1;
  for (let i = 1; i < text.length; i++) {
    const step = text.charCodeAt(i) - text.charCodeAt(i - 1);
    run = step === 1 || step === -1 ? run + 1 : 1;
    if (run >= 6) return true;
  }
  return false;
}

/** Returns null when acceptable, otherwise a short reason for the user. */
export function passphraseProblem(passphrase, login = '') {
  const text = String(passphrase);
  const lower = text.toLowerCase();
  if ([...text].length < MIN_LENGTH) return `Use at least ${MIN_LENGTH} characters.`;
  if (new Set(text).size < MIN_UNIQUE || periodic(lower)) return 'Avoid repeated characters or patterns.';
  if (sequential(lower)) return 'Avoid runs such as abcdef or 123456.';
  if (login && login.length >= 3 && lower.includes(login.toLowerCase())) return 'Do not include your username.';
  // Strip well-known fragments and repeated words, then require enough
  // unpredictable text to remain.
  let rest = lower;
  for (const word of COMMON) rest = rest.split(word).join('');
  if ([...rest].length < 12) return 'Avoid common words such as password or qwerty.';
  const words = rest.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  if (words.length > 1 && [...new Set(words)].join('').length < 12) return 'Avoid repeating the same words.';
  const bits = [...rest].length * Math.log2(pool(rest));
  if (bits < MIN_BITS) return 'Use a longer passphrase, for example four or more random words.';
  return null;
}
