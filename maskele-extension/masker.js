/*
 * Masker — masking engine.
 * Pure functions, no network, no DOM. Works in the extension popup and in Node (for tests).
 */
(function (root) {
  'use strict';

  // ---------- helpers ----------
  const onlyDigits = (s) => s.replace(/\D/g, '');
  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  function luhn(num) {
    let sum = 0;
    let alt = false;
    for (let i = num.length - 1; i >= 0; i--) {
      let n = Number(num[i]);
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  // Turkish national ID (TC Kimlik No) checksum.
  function tcValid(s) {
    if (!/^[1-9]\d{10}$/.test(s)) return false;
    const d = [...s].map(Number);
    const odd = d[0] + d[2] + d[4] + d[6] + d[8];
    const even = d[1] + d[3] + d[5] + d[7];
    const c10 = (((odd * 7 - even) % 10) + 10) % 10;
    if (c10 !== d[9]) return false;
    const c11 = d.slice(0, 10).reduce((a, b) => a + b, 0) % 10;
    return c11 === d[10];
  }

  // IBAN mod-97 check.
  function ibanValid(raw) {
    const s = raw.replace(/\s/g, '').toUpperCase();
    if (s.length < 15 || s.length > 34) return false;
    const r = s.slice(4) + s.slice(0, 4);
    let rem = 0;
    for (const ch of r) {
      const v = ch >= '0' && ch <= '9' ? ch : String(ch.charCodeAt(0) - 55);
      for (const c of v) rem = (rem * 10 + Number(c)) % 97;
    }
    return rem === 1;
  }

  function ipv4Valid(s) {
    return s.split('.').every((p) => p.length <= 3 && Number(p) <= 255);
  }

  function ipv6Valid(s) {
    const v = s.replace(/%[\w.]+$/, ''); // zone id
    if (!/\d/.test(v) || (v.match(/:/g) || []).length < 2) return false;
    const halves = v.split('::');
    if (halves.length > 2) return false;
    const groups = (h) => (h === '' ? [] : h.split(':'));
    const parts = halves.flatMap(groups);
    if (!parts.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g))) return false;
    return halves.length === 2 ? parts.length < 8 : parts.length === 8;
  }

  // Generic regex runner. `group` masks only that capture group (needs the `d` flag);
  // an array of groups means "the first one that matched".
  function regexFind(re, { group = 0, validate } = {}) {
    const groups = Array.isArray(group) ? group : [group];
    return function (text) {
      const out = [];
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(text)) !== null) {
        if (m[0] === '') {
          re.lastIndex++;
          continue;
        }
        const g = groups.find((n) => m[n] !== undefined);
        if (g === undefined) continue;
        const value = m[g];
        const start = g === 0 ? m.index : m.indices[g][0];
        if (validate && !validate(value, m)) continue;
        out.push({ start, end: start + value.length, value });
      }
      return out;
    };
  }

  // Sorted, non-overlapping intervals with O(log n) overlap checks.
  function intervals() {
    const s = [];
    const firstEndingAfter = (a) => {
      let lo = 0;
      let hi = s.length;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (s[mid].end <= a) lo = mid + 1;
        else hi = mid;
      }
      return lo;
    };
    return {
      list: s,
      overlaps(a, b) {
        const i = firstEndingAfter(a);
        return i < s.length && s[i].start < b;
      },
      add(c) {
        s.splice(firstEndingAfter(c.start), 0, c);
      },
    };
  }

  // ---------- categories (user can toggle these) ----------
  const CATEGORIES = [
    { id: 'SECRET', label: 'Secrets', hint: 'passwords, API keys, tokens, auth headers, webhooks, private keys' },
    { id: 'EMAIL', label: 'Email addresses' },
    { id: 'PHONE', label: 'Phone numbers' },
    { id: 'CARD', label: 'Credit card numbers' },
    { id: 'IBAN', label: 'IBAN' },
    { id: 'NATIONAL_ID', label: 'National IDs', hint: 'Turkish TC Kimlik No, Azerbaijani FIN code' },
    { id: 'IP', label: 'IP addresses', hint: 'IPv4 and IPv6' },
    { id: 'LOG_FIELDS', label: 'Log fields (QRadar / CEF / Windows)', hint: 'user, host, domain, process, organisation, session / request / trace IDs, CSRF, cookies' },
    { id: 'FREE_TEXT', label: 'Users and hosts in free text', hint: 'profile paths, DOMAIN\\user, Windows SIDs, internal domains, hostname prefixes' },
    { id: 'MAC', label: 'MAC addresses' },
    { id: 'GUID', label: 'GUID / UUID' },
    { id: 'HEX', label: 'Long hex values', hint: '16+ characters: hashes, tokens' },
  ];

  // Placeholder types that hold secrets. Unmask leaves them redacted unless asked otherwise.
  const SECRET_TYPES = new Set(['PASSWORD', 'SECRET', 'API_KEY', 'TOKEN', 'PRIVATE_KEY', 'WEBHOOK']);

  const DEFAULT_INTERNAL_DOMAINS = ['local', 'lan', 'corp', 'internal', 'intranet', 'localdomain', 'home.arpa'];
  const DEFAULT_HOST_PREFIXES = ['WS-', 'PC-', 'LT-', 'NB-', 'SRV-', 'VM-', 'DC-'];

  // ---------- log key=value fields (QRadar / CEF / Windows event field names) ----------
  // Only the value is masked; the key stays so the log keeps its meaning.
  const S = '[_\\s-]?'; // separator inside multi-word keys: "account_name", "Account Name", "account-name"
  const LOG_KEYS = [
    'session[_-]?id', 'sessionid', 'sess[_-]?id', '[a-z0-9_]*session(?:[_-]?id)?',
    'support[_-]?id', 'transaction[_-]?id', 'event[_-]?id', 'external[_-]?id', 'flow[_-]?id',
    'conn[_-]?id', 'connection[_-]?id', 'request[_-]?id', 'trace[_-]?id', 'span[_-]?id', 'correlation[_-]?id',
    'xsrf[_-]?token', 'csrf[_-]?token', 'xsrf', 'csrf', '__cf_bm', '__cfruid', '__cfduid', 'cf_clearance',
    // users
    'suser', 'duser', 'src[_-]?user', 'dst[_-]?user', `(?:target|subject)?${S}user${S}name`, 'usrname',
    `account${S}name`, 'user', 'login',
    // hosts
    'shost', 'dhost', 'src[_-]?host', 'dst[_-]?host', 'dvchost', 'dvc', 'device[_-]?host',
    `host${S}name`, `computer${S}name`, `device${S}name`, `endpoint${S}name`,
    `source${S}workstation`, `workstation(?:${S}name)?`,
    // processes
    'sproc', 'dproc', `process${S}name`,
    // domains
    'sntdom', 'dntdom', 'nt[_-]?domain', `(?:target|subject)?${S}domain${S}name`, `account${S}domain`,
    // tenant / organisation (Cortex XDR and similar)
    `csp${S}account${S}name`, `tenant${S}name`, 'tenant[_-]?(?:cdl[_-]?)?id',
    `org(?:anization)?${S}name`, `company${S}name`, `customer${S}name`,
    'qid', 'sid', 'cid', 'uid', 'uuid',
  ].join('|');
  const LOG_KEY_RE = new RegExp(`(?<![A-Za-z0-9_])["']?(${LOG_KEYS})["']?[ \\t]*([:=])[ \\t]*`, 'gi');
  const EMPTY_VALUES = new Set(['', 'n/a', 'na', 'none', 'null', '-', 'unknown', '[]', '""', "''"]);

  // Skip-list / type key normalisation: "src_user", "src-user", "Src User" are the same key.
  const normKey = (k) => k.toLowerCase().replace(/[-_\s]/g, '');

  function logKeyType(key) {
    const k = normKey(key);
    if (/^(suser|duser|srcuser|dstuser|username|targetusername|subjectusername|usrname|accountname|user|login)$/.test(k)) return 'USER';
    if (/^(shost|dhost|srchost|dsthost|dvc|dvchost|devicehost|hostname|computername|devicename|endpointname|sourceworkstation|workstation|workstationname)$/.test(k))
      return 'HOST';
    if (/^(sntdom|dntdom|ntdomain|domainname|targetdomainname|subjectdomainname|accountdomain)$/.test(k)) return 'DOMAIN';
    if (/^(sproc|dproc|processname)$/.test(k)) return 'PROCESS';
    if (/^(cspaccountname|tenantname|orgname|organizationname|companyname|customername)$/.test(k)) return 'ORG';
    if (/csrf|xsrf|^cf(bm|ruid|duid|clearance)$/.test(k)) return 'TOKEN';
    return 'ID';
  }

  // Per-line facts computed once per text, so the field scanner stays linear.
  function lineIndex(text) {
    const starts = [0];
    for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
    const cef = new Map();
    const lineOf = (pos) => {
      let lo = 0;
      let hi = starts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= pos) lo = mid;
        else hi = mid - 1;
      }
      return lo;
    };
    return {
      // position where this line's "CEF:n|" header starts, or -1
      cefStart(pos) {
        const ln = lineOf(pos);
        if (!cef.has(ln)) {
          const end = ln + 1 < starts.length ? starts[ln + 1] : text.length;
          const h = text.slice(starts[ln], end).search(/CEF:\d+\|/);
          cef.set(ln, h < 0 ? -1 : starts[ln] + h);
        }
        return cef.get(ln);
      },
    };
  }

  const QUOTED = { '"': /"([^"\n]*)"/y, "'": /'([^'\n]*)'/y };
  const LIST = /\[[^\]\n]*\]/y;
  const PLAIN = /[^\s"'&;,}\]]+/y;
  const CEF_STOP = /[ \t]+(?=[A-Za-z][A-Za-z0-9_.-]*=)|\r?\n/g;
  const ORG_STOP = /[ \t]+(?=[A-Za-z][A-Za-z0-9_.-]*[=:])|[,;|]|\r?\n/g;

  // Finds the value after "key=" / "key:". Understands quoted values, ['list'] values and
  // CEF extensions, where a value may contain spaces and runs until the next " key=".
  function logFieldsFind(text, opts = {}) {
    const skip = opts.skipKeys || new Set();
    const lines = lineIndex(text);
    const out = [];
    LOG_KEY_RE.lastIndex = 0;
    let m;
    while ((m = LOG_KEY_RE.exec(text)) !== null) {
      const i = m.index + m[0].length;
      const h = lines.cefStart(m.index);
      const isCef = m[2] === '=' && h >= 0 && h < m.index; // only the CEF extension, after the header
      const type0 = logKeyType(m[1]);

      let vs = i;
      let ve = -1;
      const ch = text[i];
      const sticky = (re) => {
        re.lastIndex = i;
        return re.exec(text);
      };
      let mm;
      if ((ch === '"' || ch === "'") && (mm = sticky(QUOTED[ch]))) {
        vs = i + 1;
        ve = i + 1 + mm[1].length;
      } else if (ch === '[' && (mm = sticky(LIST))) {
        ve = i + mm[0].length;
      } else if (isCef || type0 === 'ORG') {
        const stop = isCef ? CEF_STOP : ORG_STOP;
        stop.lastIndex = i;
        const s = stop.exec(text);
        ve = s ? s.index : text.length;
        while (ve > i && /\s/.test(text[ve - 1])) ve--;
      } else if ((mm = sticky(PLAIN))) {
        ve = i + mm[0].length;
      }
      if (ve < 0) continue;

      // unwrap ['DOMAIN\\user'] -> DOMAIN\\user
      const raw = text.slice(vs, ve);
      if (/^\[.*\]$/s.test(raw)) {
        vs += raw.match(/^\[\s*['"]?/)[0].length;
        ve -= raw.match(/['"]?\s*\]$/)[0].length;
      }
      if (ve > LOG_KEY_RE.lastIndex) LOG_KEY_RE.lastIndex = ve;
      if (ve <= vs) continue;
      const value = text.slice(vs, ve);
      if (EMPTY_VALUES.has(value.trim().toLowerCase())) continue;
      if (/^<[A-Z]+>$|^\[[A-Z_]+_\d+\]$|^\*+$/.test(value)) continue; // already masked
      if (skip.has(normKey(m[1]))) {
        // the user keeps this field visible; remember where it is so other detectors leave it alone
        if (opts.skipped) opts.skipped.push({ start: vs, end: ve });
        continue;
      }
      let type = type0;
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) && ipv4Valid(value)) type = 'IP';
      else if (/^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$/.test(value)) type = 'GUID';
      else if (/^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$/.test(value)) type = 'EMAIL';
      out.push({ start: vs, end: ve, value, type });
    }
    return out;
  }

  // ---------- free-text users and hosts ----------
  const NOT_USERS = new Set(['public', 'default', 'default user', 'all users', 'shared', 'system', 'local service', 'network service']);
  const NOT_DOMAINS = new Set(['AUTHORITY', 'BUILTIN', 'SERVICE', 'WINDOWS', 'SYSTEM', 'HKLM', 'HKCU', 'HKU', 'HKCR', 'SOFTWARE', 'MACHINE', 'USERS', 'PROGRAM', 'FILES']);
  const FILE_EXT = /\.(exe|dll|sys|cmd|bat|ps1|psm1|vbs|js|msi|log|txt|ini|xml|json|config|cfg|dat|tmp|lnk)$/i;
  const LABEL = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';

  function internalDomainFind(domains) {
    const dotted = domains.filter((d) => d.includes('.'));
    const single = domains.filter((d) => !d.includes('.'));
    const res = [];
    // "example.com" also matches on its own; "local" needs at least one label in front ("srv.local").
    if (dotted.length) res.push(new RegExp(`(?<![\\w.-])(?:${LABEL}\\.)*(?:${dotted.map(escapeRe).join('|')})(?![\\w-]|\\.[A-Za-z0-9])`, 'gi'));
    if (single.length) res.push(new RegExp(`(?<![\\w.-])(?:${LABEL}\\.)+(?:${single.map(escapeRe).join('|')})(?![\\w-]|\\.[A-Za-z0-9])`, 'gi'));
    return (text) => res.flatMap((re) => regexFind(re)(text));
  }

  function hostPrefixFind(prefixes) {
    if (!prefixes.length) return () => [];
    const re = new RegExp(`(?<![\\w-])(?:${prefixes.map(escapeRe).join('|')})[A-Za-z0-9][A-Za-z0-9-]{0,62}(?![\\w-])`, 'gi');
    return regexFind(re, { validate: (v) => /\d/.test(v) });
  }

  // ---------- detectors ----------
  // Stage decides priority on overlap: "early" detectors beat the custom list, the rest come after it.
  function buildDetectors(opts) {
    const early = [
      {
        category: 'SECRET',
        type: 'PRIVATE_KEY',
        find(text) {
          const out = [];
          const begin = /-----BEGIN [A-Z ]*PRIVATE KEY-----/g;
          let m;
          while ((m = begin.exec(text)) !== null) {
            const endRe = /-----END [A-Z ]*PRIVATE KEY-----/g;
            endRe.lastIndex = begin.lastIndex;
            const e = endRe.exec(text);
            if (!e) break; // no END anywhere after this point
            out.push({ start: m.index, end: endRe.lastIndex, value: text.slice(m.index, endRe.lastIndex) });
            begin.lastIndex = endRe.lastIndex;
          }
          return out;
        },
      },
      {
        category: 'SECRET',
        type: 'TOKEN',
        find: regexFind(/(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+/g), // JWT
      },
      {
        category: 'SECRET',
        type: 'API_KEY',
        find: regexFind(
          /(?<![A-Za-z0-9_-])(?:sk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA)[0-9A-Z]{16}|glpat-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g
        ),
      },
      {
        category: 'SECRET',
        type: 'WEBHOOK',
        find: regexFind(
          /https:\/\/(?:hooks\.slack\.com\/(?:services|workflows)\/[A-Za-z0-9\/_-]+|(?:discord|discordapp)\.com\/api\/webhooks\/[A-Za-z0-9\/_-]+|[A-Za-z0-9-]+\.webhook\.office\.com\/[^\s"'<>]+)/g
        ),
      },
      {
        // Authorization: Bearer xxx / Basic xxx
        category: 'SECRET',
        type: 'TOKEN',
        find: regexFind(/\b(?:Bearer|Basic|Negotiate|NTLM|Digest)[ \t]+([A-Za-z0-9._~+\/=-]{8,})/dgi, {
          group: 1,
          validate: (v) => /[\d+\/=._~-]/.test(v),
        }),
      },
      {
        // any other Authorization header value, plus API-key style headers (as headers only:
        // at a line start, after an escaped \r\n or after a quote, so prose like "authorization: denied" stays).
        // Line ends may be real newlines or escaped "\r\n" inside a logged request.
        category: 'SECRET',
        type: 'TOKEN',
        find: regexFind(
          /(?:(?<=\\[rn])|(?<=^[ \t]*)|(?<=[\r\n\"']))(?:Proxy-)?Authorization[\"']?[ \t]*:[ \t]*[\"']?([^\r\n"\\]{4,}?)(?=[ \t]*(?:\\r|\\n|\r|\n|"|$))|(?:(?<=\\[rn])|(?<=^[ \t]*)|(?<=[\r\n\"']))(?:X-Api-Key|Api-Key|X-Auth-Token|X-Access-Token|X-Amz-Security-Token)[\"']?[ \t]*:[ \t]*[\"']?([^\s"\\;]{4,})/dgim,
          { group: [1, 2], validate: (v) => !/^\*+$/.test(v.trim()) }
        ),
      },
      {
        // Cookie / Set-Cookie headers: every cookie value is masked, names stay.
        category: 'SECRET',
        type: 'TOKEN',
        find(text) {
          const out = [];
          const header = /(?:(?<=\\[rn])|(?<![A-Za-z0-9-]))(?:Set-)?Cookie[ \t]*:[ \t]*/gi; // line may follow an escaped \\r\\n
          const pair = /([^=;\s"\\]+)=([^;\r\n"\\]*)(?:;[ \t]*)?/y;
          let h;
          while ((h = header.exec(text)) !== null) {
            pair.lastIndex = header.lastIndex;
            let p;
            while ((p = pair.exec(text)) !== null && p[0] !== '') {
              const v = p[2].trim();
              const vs = p.index + p[1].length + 1;
              if (v.length >= 3 && !/^\*+$|^\[[A-Z_]+_\d+\]$/.test(v) && !/^(path|domain|expires|max-age|samesite)$/i.test(p[1])) {
                const start = vs + p[2].indexOf(v);
                out.push({ start, end: start + v.length, value: v });
              }
            }
            header.lastIndex = Math.max(header.lastIndex, pair.lastIndex);
          }
          return out;
        },
      },
      {
        // scheme://user:PASSWORD@host
        category: 'SECRET',
        type: 'PASSWORD',
        find: regexFind(/\b[a-z][a-z0-9+.-]{0,20}:\/\/[^\s:@\/]{1,128}:([^\s@\/]{1,256})@/dgi, { group: 1 }),
      },
      {
        // secrets in URL query strings: ?token=...&sig=...
        category: 'SECRET',
        type: 'TOKEN',
        find: regexFind(
          /[?&](?:access_token|id_token|refresh_token|token|api_?key|apikey|key|sig|signature|password|passwd|pwd|secret|client_secret|code|auth)=([^&\s#"'<>]{3,})/dgi,
          { group: 1 }
        ),
      },
      {
        // password=..., password="with spaces" (also Turkish/Azerbaijani keywords: şifre, parol)
        category: 'SECRET',
        type: 'PASSWORD',
        find: regexFind(
          /(?<![\p{L}\p{N}])(?:password|passwd|pwd|pass|passphrase|parol|parola|şifre|sifre)["']?[ \t]*[:=][ \t]*(?:"([^"\n]{1,256})"|'([^'\n]{1,256})'|([^\s"',;]{3,}))/dgiu,
          { group: [1, 2, 3], validate: (v) => !/^\*+$/.test(v) && !EMPTY_VALUES.has(v.toLowerCase()) }
        ),
      },
      {
        // api_key=..., aws_secret_access_key=..., client_secret: "..."
        category: 'SECRET',
        type: 'SECRET',
        find: regexFind(
          /(?<![\p{L}\p{N}])(?:aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|aws[_-]?session[_-]?token|client[_-]?secret|secret[_-]?key|secret|private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?token|bearer[_-]?token|token|api[_-]?key|apikey|access[_-]?key|credentials?)["']?[ \t]*[:=][ \t]*(?:"([^"\n]{1,512})"|'([^'\n]{1,512})'|([^\s"',;]{3,}))/dgiu,
          { group: [1, 2, 3], validate: (v) => !/^\*+$/.test(v) && !EMPTY_VALUES.has(v.toLowerCase()) }
        ),
      },
      {
        category: 'LOG_FIELDS',
        type: 'ID', // real type comes from the key (USER, HOST, DOMAIN, PROCESS, ORG, TOKEN, ID)
        find: logFieldsFind,
        key: (v) => v.toLocaleLowerCase('tr'), // same as custom terms, so both share one placeholder
      },
      {
        // runs before the custom list, so "jdoe@acme.local" stays one [EMAIL_1]
        category: 'EMAIL',
        type: 'EMAIL',
        find: regexFind(
          /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}(?![A-Za-z0-9-])/g
        ),
        key: (v) => v.toLowerCase(),
      },
      {
        // C:\Users\jdoe\...  (also escaped C:\\Users\\jdoe and Documents and Settings)
        category: 'FREE_TEXT',
        type: 'USER',
        find: regexFind(/\b[A-Za-z]:(?:\\{1,4}|\/)(?:Users|Documents and Settings)(?:\\{1,4}|\/)([^\\\/\s"':*?<>|]{1,64})/dgi, {
          group: 1,
          validate: (v) => !NOT_USERS.has(v.toLowerCase()),
        }),
        key: (v) => v.toLocaleLowerCase('tr'),
      },
      {
        // /home/jdoe/..., /Users/jdoe/...
        category: 'FREE_TEXT',
        type: 'USER',
        find: regexFind(/(?<![\w.~-])\/(?:home|Users)\/([^\/\s"':]{1,64})/dg, {
          group: 1,
          validate: (v) => !NOT_USERS.has(v.toLowerCase()),
        }),
        key: (v) => v.toLocaleLowerCase('tr'),
      },
      {
        // DOMAIN\user in free text (NetBIOS domains are upper case). Only the user part is masked.
        category: 'FREE_TEXT',
        type: 'USER',
        find: regexFind(/(?<![\w\\.-])([A-Z][A-Z-]{1,14})\\{1,4}([A-Za-z0-9._$-]{2,64})(?![\\\w])/dg, {
          group: 2,
          validate: (v, m) => !NOT_DOMAINS.has(m[1]) && !NOT_USERS.has(v.toLowerCase()) && !FILE_EXT.test(v),
        }),
        key: (v) => v.toLocaleLowerCase('tr'),
      },
      {
        // syslog header host: "<131>Nov 27 17:09:54 waf01.example.com ..." / "<41>1 2026-11-28T20:17:21Z host ..."
        // Only names with a digit or a dot, so app names like "cortexxdr" stay readable.
        category: 'FREE_TEXT',
        type: 'HOST',
        find: regexFind(
          /^<\d{1,3}>(?:\d{1,2} )?(?:[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) ([^\s:]+)/dgm,
          { group: 1, validate: (v) => v !== '-' && /[\d.]/.test(v) && !/^\d+$/.test(v) }
        ),
        key: (v) => v.toLowerCase(),
      },
      {
        // domain / local account SIDs; well-known short SIDs (S-1-5-18) stay
        category: 'FREE_TEXT',
        type: 'SID',
        find: regexFind(/\bS-1-5-21(?:-\d{1,10}){3,5}\b/g),
      },
      {
        category: 'FREE_TEXT',
        type: 'HOST',
        find: internalDomainFind(opts.internalDomains),
        key: (v) => v.toLowerCase(),
      },
      {
        category: 'FREE_TEXT',
        type: 'HOST',
        find: hostPrefixFind(opts.hostPrefixes),
        key: (v) => v.toLowerCase(),
      },
    ];

    const late = [
      {
        category: 'IBAN',
        type: 'IBAN',
        find(text) {
          const re = /\b[A-Za-z]{2}\d{2}(?:\s?[A-Za-z0-9]{4}){2,7}(?:\s?[A-Za-z0-9]{1,4})?\b/g;
          const out = [];
          let m;
          while ((m = re.exec(text)) !== null) {
            let cand = m[0];
            // If a following word got glued on (e.g. "... 1944 USD"), trim space-separated tails.
            while (cand.replace(/\s/g, '').length >= 15) {
              if (ibanValid(cand)) {
                out.push({ start: m.index, end: m.index + cand.length, value: cand });
                break;
              }
              const trimmed = cand.replace(/\s+[A-Za-z0-9]{1,4}$/, '');
              if (trimmed === cand) break;
              cand = trimmed;
            }
          }
          return out;
        },
        key: (v) => v.replace(/\s/g, '').toUpperCase(),
      },
      {
        category: 'CARD',
        type: 'CARD',
        find: regexFind(/(?<![\d-])(?:\d[ -]?){12,18}\d(?!\d)/g, {
          validate: (v) => {
            const d = onlyDigits(v);
            return d.length >= 13 && d.length <= 19 && luhn(d);
          },
        }),
        key: onlyDigits,
      },
      {
        category: 'NATIONAL_ID',
        type: 'NATIONAL_ID',
        find: regexFind(/(?<!\d)[1-9]\d{10}(?!\d)/g, { validate: tcValid }),
      },
      {
        // Azerbaijani FIN code: 7 chars, only when labelled, to avoid false positives.
        category: 'NATIONAL_ID',
        type: 'NATIONAL_ID',
        find: regexFind(/(?<![\p{L}])FIN(?:\s*kod[ua]?)?\s*[:\-]?\s*([0-9A-Z]{7})(?![0-9A-Za-z])/dgu, { group: 1 }),
      },
      {
        category: 'IP',
        type: 'IP',
        // not glued to letters/dashes, so versions like "Tool-15.2.0.141" or "v1.2.3.4" stay
        find: regexFind(/(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?![\w-]|\.\d)/g, { validate: ipv4Valid }),
      },
      {
        category: 'IP',
        type: 'IP',
        find: regexFind(/(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[\w.]+)?(?![\w:])/g, { validate: ipv6Valid }),
        key: (v) => v.toLowerCase(),
      },
      {
        category: 'MAC',
        type: 'MAC',
        find: regexFind(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g),
        key: (v) => v.toLowerCase().replace(/-/g, ':'),
      },
      {
        category: 'GUID',
        type: 'GUID',
        find: regexFind(/\b[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b/g),
        key: (v) => v.toLowerCase(),
      },
      {
        category: 'HEX',
        type: 'HEX',
        find: regexFind(/(?<![0-9A-Za-z_])[0-9a-fA-F]{16,}(?![0-9A-Za-z_])/g),
        key: (v) => v.toLowerCase(),
      },
      {
        // Must start with +, 00, 0 or "(" so plain amounts / years are not caught.
        category: 'PHONE',
        type: 'PHONE',
        find: regexFind(
          /(?<![\w+])(?:\+\d{1,3}|00\d{1,3}|\(?0\d{1,4}\)?|\(\d{3}\))(?:[\s.-]?\(?\d{1,4}\)?){2,5}(?!\w)/g,
          {
            validate: (v) => {
              const n = onlyDigits(v).length;
              return n >= 9 && n <= 15;
            },
          }
        ),
        key: onlyDigits,
      },
    ];
    return { early, late };
  }

  function defaultEnabled() {
    const e = {};
    for (const c of CATEGORIES) e[c.id] = true;
    return e;
  }

  // One line = one entity. Variants separated by "|" share one placeholder; the first is canonical.
  //   "ORG: Acme Corporation | ACME" -> {label: ORG, value: "Acme Corporation", aliases: [...]}
  //   "Project Falcon"                               -> {label: CUSTOM, value: "Project Falcon", aliases: ["Project Falcon"]}
  function parseCustomTerms(text) {
    const out = [];
    for (const raw of (text || '').split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const m = line.match(/^([A-Za-z][A-Za-z_]{1,19}):\s+(.+)$/);
      const label = m ? m[1].toUpperCase() : 'CUSTOM';
      const aliases = (m ? m[2] : line)
        .split('|')
        .map((s) => s.trim())
        .filter((s) => s.length >= 2);
      if (aliases.length) out.push({ label, value: aliases[0], aliases });
    }
    return out;
  }

  // Case-insensitive pattern that also treats Turkish/Azerbaijani i, ı, I, İ as the same letter,
  // and any run of whitespace as equal.
  function termPattern(value) {
    return [...value]
      .map((ch) => {
        if ('iıIİ'.includes(ch)) return '[iıIİ]';
        if (/\s/.test(ch)) return '\\s+';
        return escapeRe(ch);
      })
      .join('')
      .replace(/(\\s\+)+/g, '\\s+');
  }

  function termRegex(alias) {
    return new RegExp(`(?<![\\p{L}\\p{N}_])${termPattern(alias)}(?![\\p{L}\\p{N}_])`, 'giu');
  }

  function customFind(terms) {
    const dets = [];
    for (const t of terms) {
      for (const alias of t.aliases || [t.value]) {
        dets.push({
          category: 'CUSTOM',
          type: t.label,
          key: () => t.value.toLocaleLowerCase('tr'), // every alias -> the canonical's placeholder
          canonical: t.value,
          len: alias.length,
          find: regexFind(termRegex(alias)),
        });
      }
    }
    // longer aliases first so "John Smith" wins over "John"
    return dets.sort((a, b) => b.len - a.len);
  }

  function newState() {
    return { byKey: Object.create(null), byPh: Object.create(null), counters: Object.create(null) };
  }

  function placeholderFor(state, type, key, original) {
    const k = type + '|' + key;
    if (state.byKey[k]) return state.byKey[k];
    const n = (state.counters[type] || 0) + 1;
    state.counters[type] = n;
    const ph = `${type}_${n}`;
    state.byKey[k] = ph;
    state.byPh[ph] = original;
    return ph;
  }

  const cleanList = (v, def) => (Array.isArray(v) ? v : def).map((s) => String(s).trim()).filter(Boolean);

  /**
   * mask(text, { enabled, customTerms, skipKeys, internalDomains, hostPrefixes, state })
   * Returns { text, items: [{placeholder, type, value}], state }.
   * `state` keeps the same value -> same placeholder across calls (and lets unmask work).
   */
  function mask(text, opts = {}) {
    const state = opts.state || newState();
    const enabled = Object.assign(defaultEnabled(), opts.enabled || {});
    const terms = opts.customTerms || [];
    const { early, late } = buildDetectors({
      internalDomains: cleanList(opts.internalDomains, DEFAULT_INTERNAL_DOMAINS).map((d) => d.replace(/^\.+/, '')),
      hostPrefixes: cleanList(opts.hostPrefixes, DEFAULT_HOST_PREFIXES),
    });
    // Order = priority on overlap: secrets, structured log fields, emails and free-text users/hosts,
    // then the custom list, then the rest.
    const detectors = [...early, ...customFind(terms), ...late];

    const skipped = [];
    const findOpts = { skipKeys: new Set((opts.skipKeys || []).map(normKey).filter(Boolean)), skipped };
    const cands = [];
    detectors.forEach((d, pri) => {
      if (d.category !== 'CUSTOM' && enabled[d.category] === false) return;
      for (const m of d.find(text, findOpts)) cands.push({ ...m, det: d, pri });
    });

    // Fields the user keeps visible: only custom-list names may be masked inside them.
    const keep = intervals();
    for (const r of skipped.sort((a, b) => a.start - b.start)) if (!keep.overlaps(r.start, r.end)) keep.add(r);
    const allowed = (c) => c.det.category === 'CUSTOM' || !keep.overlaps(c.start, c.end);

    // One organisation = one placeholder.
    // (a) An org log field (tenantname, CSPaccountname…) that contains a custom-list variant
    //     joins that entry: "Acme Corporation - Cortex XDR" -> [ORG_1].
    // (b) Otherwise an org value that starts with a shorter org value joins it
    //     ("X JSC - Cortex XDR" and "X JSC" -> same placeholder).
    const orgCands = cands.filter((c) => c.det.category === 'LOG_FIELDS' && c.type === 'ORG');
    const orgValues = [...new Set(orgCands.map((c) => c.value))].sort((a, b) => a.length - b.length);
    const orgJoin = new Map();
    for (const v of orgValues) {
      const t = terms.find((g) => g.aliases.some((a) => termRegex(a).test(v)));
      if (t) orgJoin.set(v, { type: t.label, key: t.value.toLocaleLowerCase('tr'), canonical: t.value });
      else {
        const base = orgValues.find((b) => b.length < v.length && v.toLowerCase().startsWith(b.toLowerCase()));
        if (base) orgJoin.set(v, orgJoin.get(base) || { type: 'ORG', key: base.toLocaleLowerCase('tr'), canonical: base });
      }
    }
    for (const c of orgCands) {
      const j = orgJoin.get(c.value);
      if (j) Object.assign(c, { type: j.type, keyOverride: j.key, canonical: j.canonical });
    }

    // Resolve overlaps: higher priority first, then longer match.
    cands.sort((a, b) => a.pri - b.pri || b.end - b.start - (a.end - a.start) || a.start - b.start);
    const taken = intervals();
    for (const c of cands) {
      if (allowed(c) && !taken.overlaps(c.start, c.end)) taken.add(c);
    }

    // Propagate: a user / host / id found in a field or path is also masked wherever else it
    // appears in the text, e.g. the alert id inside ".../alerts/33802647".
    const seenValues = new Set();
    const known = taken.list.filter((c) => {
      if (!['LOG_FIELDS', 'FREE_TEXT'].includes(c.det.category) || c.value.length < 4) return false;
      const k = c.value.toLowerCase();
      if (seenValues.has(k)) return false;
      seenValues.add(k);
      return true;
    });
    const spread = (c, s, e) => {
      if (!taken.overlaps(s, e) && !keep.overlaps(s, e)) taken.add({ ...c, start: s, end: e });
    };
    // plain alphanumeric values: one pass over the text's words; others: one regex each
    const simple = new Map();
    for (const c of known) {
      if (/^[A-Za-z0-9]+$/.test(c.value)) simple.set(c.value.toLowerCase(), c);
      else {
        const re = new RegExp(`(?<![A-Za-z0-9])${escapeRe(c.value)}(?![A-Za-z0-9])`, 'gi');
        let m;
        while ((m = re.exec(text)) !== null) spread(c, m.index, m.index + m[0].length);
      }
    }
    if (simple.size) {
      const word = /[A-Za-z0-9]+/g;
      let m;
      while ((m = word.exec(text)) !== null) {
        const c = simple.get(m[0].toLowerCase());
        if (c) spread(c, m.index, m.index + m[0].length);
      }
    }

    const parts = [];
    let pos = 0;
    const items = [];
    const seen = new Set();
    for (const c of taken.list) {
      const d = c.det;
      const type = c.type || d.type;
      const key = c.keyOverride || (d.key ? d.key(c.value) : c.value);
      const ph = placeholderFor(state, type, key, c.canonical || d.canonical || c.value);
      parts.push(text.slice(pos, c.start), `[${ph}]`);
      pos = c.end;
      if (!seen.has(ph)) {
        seen.add(ph);
        items.push({ placeholder: ph, type, value: state.byPh[ph] });
      }
    }
    parts.push(text.slice(pos));
    return { text: parts.join(''), items, state };
  }

  const typeOf = (ph) => ph.replace(/_\d+$/, '');

  /**
   * unmask(text, state, { revealSecrets }) -> { text, replaced, redacted, unknown: [placeholder] }
   * Restores [USER_1] (and bare USER_1, in case the AI dropped the brackets).
   * Secret placeholders become [REDACTED PASSWORD] etc. unless revealSecrets is true.
   */
  function unmask(text, state, { revealSecrets = false } = {}) {
    let replaced = 0;
    let redacted = 0;
    const unknown = new Set();
    const has = (ph) => Object.prototype.hasOwnProperty.call(state.byPh, ph);
    const restore = (ph) => {
      const type = typeOf(ph);
      if (!revealSecrets && SECRET_TYPES.has(type)) {
        redacted++;
        return `[REDACTED ${type.replace(/_/g, ' ')}]`;
      }
      replaced++;
      return state.byPh[ph];
    };
    // one pass for bracketed and bare tags, so a restored value is never scanned again
    const keys = Object.keys(state.byPh).sort((a, b) => b.length - a.length);
    const bare = keys.length ? `|(?<![A-Za-z0-9_\\[])(${keys.map(escapeRe).join('|')})(?![A-Za-z0-9_])` : '';
    const re = new RegExp(`\\[([A-Z][A-Z0-9_]*_\\d+)\\]${bare}`, 'g');
    const out = text.replace(re, (m, bracketed, plain) => {
      const ph = bracketed || plain;
      if (has(ph)) return restore(ph);
      unknown.add(ph);
      return m;
    });
    return { text: out, replaced, redacted, unknown: [...unknown] };
  }

  const api = {
    CATEGORIES,
    SECRET_TYPES,
    DEFAULT_INTERNAL_DOMAINS,
    DEFAULT_HOST_PREFIXES,
    defaultEnabled,
    parseCustomTerms,
    newState,
    mask,
    unmask,
    _internal: { luhn, tcValid, ibanValid, ipv6Valid },
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.Masker = api;
})(typeof window !== 'undefined' ? window : globalThis);
