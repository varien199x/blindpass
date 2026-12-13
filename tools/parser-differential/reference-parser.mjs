/**
 * Independent 60-line RFC 9110 §11.6.2 / RFC 9577 §2.2 Reference Header Parser
 *
 * Written independently of `sdk/verifier.ts` and Rust `blindpass-core` using explicit
 * ABNF regex matching so parser-differential tests catch any divergence between readers.
 */

const TCHAR_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const B64URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;

/**
 * Independent RFC 9577 `Authorization: PrivateToken ...` extractor.
 * Returns `{ tokenB64url, rawBytes }` or throws an Error on any syntax/smuggling violation.
 */
export function referenceParsePrivateTokenHeader(header) {
  if (typeof header !== 'string' || header.length === 0 || header.length > 4096) {
    throw new Error('header missing or exceeds 4096 bytes');
  }
  if (/[\x00-\x08\x0a-\x1f\x7f]/.test(header)) {
    throw new Error('illegal control character');
  }

  const m = header.match(/^[ \t]*([^\s]+)[ \t]+(.+?)[ \t]*$/);
  if (!m) throw new Error('malformed Authorization header');
  if (m[1].toLowerCase() !== 'privatetoken') {
    throw new Error(`unexpected auth scheme: ${m[1]}`);
  }

  // Split parameter list on commas OUTSIDE double quotes
  const paramStr = m[2];
  const segments = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < paramStr.length; i++) {
    const ch = paramStr[i];
    if (inQuotes) {
      if (ch === '\\') {
        if (i + 1 >= paramStr.length) throw new Error('dangling escape');
        cur += ch + paramStr[++i];
      } else if (ch === '"') {
        inQuotes = false;
        cur += ch;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
      cur += ch;
    } else if (ch === ',') {
      segments.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (inQuotes) throw new Error('unterminated quoted-string');
  segments.push(cur);

  let foundToken = null;
  for (const seg of segments) {
    const trimmed = seg.trim();
    if (trimmed.length === 0) throw new Error('empty auth-param or trailing comma');
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) throw new Error('missing = in auth-param');

    const key = trimmed.slice(0, eqIdx).trim();
    const rawVal = trimmed.slice(eqIdx + 1).trim();
    if (!TCHAR_RE.test(key)) throw new Error(`invalid param name: ${key}`);
    if (rawVal.length === 0) throw new Error('empty param value');

    let val;
    if (rawVal.startsWith('"')) {
      if (!rawVal.endsWith('"') || rawVal.length < 2) {
        throw new Error('malformed quoted value');
      }
      // Verify no unescaped inner quote
      let out = '';
      for (let j = 1; j < rawVal.length - 1; j++) {
        if (rawVal[j] === '\\') {
          if (j + 1 >= rawVal.length - 1) throw new Error('bad escape');
          out += rawVal[++j];
        } else if (rawVal[j] === '"') {
          throw new Error('unescaped quote inside value');
        } else {
          out += rawVal[j];
        }
      }
      val = out;
    } else {
      if (/[ \t"]/.test(rawVal)) throw new Error('invalid whitespace or quote in unquoted value');
      val = rawVal;
    }

    if (key.toLowerCase() === 'token') {
      if (foundToken !== null) throw new Error('duplicate token parameter');
      foundToken = val;
    }
  }

  if (foundToken === null) throw new Error('missing token parameter');
  if (!B64URL_RE.test(foundToken)) throw new Error('invalid base64url alphabet');

  const hasPad = foundToken.endsWith('=');
  if (hasPad && foundToken.length % 4 !== 0) throw new Error('non-canonical base64url padding');
  const unpadded = foundToken.replace(/=+$/, '');
  const rem = unpadded.length % 4;
  if (rem === 1) throw new Error('invalid base64url length');
  const expectedPad = (4 - rem) % 4;
  if (hasPad && foundToken.length - unpadded.length !== expectedPad) {
    throw new Error('wrong base64url padding count');
  }

  const rawBytes = new Uint8Array(Buffer.from(unpadded, 'base64url'));
  if (rawBytes.length !== 354) {
    throw new Error(`expected 354-byte Token, got ${rawBytes.length}`);
  }
  const tokenType = (rawBytes[0] << 8) | rawBytes[1];
  if (tokenType !== 0x0002) {
    throw new Error(`unsupported token_type 0x${tokenType.toString(16)}`);
  }

  return { tokenB64url: unpadded, rawBytes };
}
