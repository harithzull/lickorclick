import { RawFormDescriptor, SandboxFormFinding } from './types.js';

const EXECUTABLE_EXTENSIONS = [
  '.apk',
  '.exe',
  '.msi',
  '.scr',
  '.dmg',
  '.pkg',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.jar',
];

const EXECUTABLE_MIMES = [
  'application/vnd.android.package-archive',
  'application/x-msdownload',
  'application/x-msdos-program',
  'application/x-msi',
  'application/x-dosexec',
  'application/x-apple-diskimage',
];

const MALAYSIAN_BRAND_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'Maybank2u', regex: /\b(maybank2u|maybank|m2u\s*biz|mae\s*by\s*maybank)\b/i },
  { name: 'CIMB Clicks', regex: /\b(cimb\s*clicks|cimb\s*octo|cimb\s*bank)\b/i },
  { name: 'RHB Bank', regex: /\b(rhb\s*now|rhb\s*bank|rhbgroup)\b/i },
  { name: 'Public Bank', regex: /\b(public\s*bank|pbebank|pb\s*engage)\b/i },
  { name: 'Hong Leong Bank', regex: /\b(hong\s*leong\s*connect|hong\s*leong\s*bank|hlb\s*connect)\b/i },
  { name: 'OCBC Bank', regex: /\b(ocbc\s*bank|ocbc\s*malaysia|ocbc\s*digital)\b/i },
  { name: "Touch 'n Go", regex: /\b(touch\s*['’]?n\s*go|tng\s*ewallet|tng\s*digital)\b/i },
  { name: 'PosLaju', regex: /\b(pos\s*laju|poslaju|pos\s*malaysia)\b/i },
  { name: 'J&T Express', regex: /\b(j\s*&\s*t\s*express|jnt\s*express|jtexpress)\b/i },
  { name: 'Shopee', regex: /\b(shopee\s*malaysia|shopeepay|shopee)\b/i },
  { name: 'Lazada', regex: /\b(lazada\s*malaysia|lazwallet|lazada)\b/i },
  { name: 'LHDN (HASiL)', regex: /\b(lhdn|lhdnm|hasil\.gov|lembaga\s*hasil|bantuan\s*tunai\s*rahmah)\b/i },
  { name: 'JPJ Malaysia', regex: /\b(jpj\s*malaysia|myjpj|jabatan\s*pengangkutan\s*jalan)\b/i },
  { name: 'MCMC (SKMM)', regex: /\b(mcmc|skmm|suruhanjaya\s*komunikasi)\b/i },
  { name: 'PDRM (Polis Diraja Malaysia)', regex: /\b(pdrm|polis\s*diraja\s*malaysia|mybayar\s*saman|mybayar\s*pdrm)\b/i },
];

export function isExecutableDownload(filename: string, mimeType = '', downloadUrl = ''): boolean {
  const lowerName = (filename || '').trim().toLowerCase();
  const lowerMime = (mimeType || '').trim().toLowerCase();
  const lowerUrl = (downloadUrl || '').trim().toLowerCase().split('?')[0];

  for (const ext of EXECUTABLE_EXTENSIONS) {
    if (lowerName.endsWith(ext) || lowerUrl.endsWith(ext)) {
      return true;
    }
  }
  for (const mime of EXECUTABLE_MIMES) {
    if (lowerMime.includes(mime)) {
      return true;
    }
  }
  return false;
}

export function analyzeFormDescriptors(
  forms: RawFormDescriptor[],
  pageUrl: string,
): SandboxFormFinding[] {
  let pageHost = '';
  try {
    pageHost = new URL(pageUrl).hostname.toLowerCase();
  } catch {
    pageHost = '';
  }

  const findings: SandboxFormFinding[] = [];

  for (const form of forms) {
    let hasPasswordField = false;
    let hasOtpOrTacField = false;
    let hasMyKadField = false;
    let hasCardField = false;
    let hasPinField = false;
    const matchedLabels = new Set<string>();

    for (const inp of form.inputs) {
      const type = (inp.type || '').toLowerCase();
      const haystack = `${inp.name} ${inp.id} ${inp.placeholder} ${inp.autocomplete} ${inp.labelText}`
        .toLowerCase()
        .replace(/\s+/g, ' ')
        .trim();

      if (type === 'password' || /\b(password|passwd|kata\s*laluan|passcode)\b/.test(haystack)) {
        hasPasswordField = true;
        matchedLabels.add(inp.labelText || inp.placeholder || inp.name || 'password');
      }

      if (/\b(otp|tac|nombor\s*tac|kod\s*tac|kod\s*otp|verification\s*code|sms\s*code|one-time-code|kod\s*pengesahan)\b/.test(haystack)) {
        hasOtpOrTacField = true;
        matchedLabels.add(inp.labelText || inp.placeholder || inp.name || 'otp/tac');
      }

      if (/\b(mykad|nric|kad\s*pengenalan|no\.?\s*kp|no\.?\s*ic|ic\s*number|identity\s*card|nombor\s*ic)\b/.test(haystack)) {
        hasMyKadField = true;
        matchedLabels.add(inp.labelText || inp.placeholder || inp.name || 'mykad/ic');
      }

      if (/\b(cc-number|cc-csc|cc-exp|card\s*number|nombor\s*kad|cvv|cvc|credit\s*card|debit\s*card|kad\s*kredit|kad\s*debit|tarikh\s*luput)\b/.test(haystack)) {
        hasCardField = true;
        matchedLabels.add(inp.labelText || inp.placeholder || inp.name || 'card/cvv');
      }

      if (/\b(atm\s*pin|bank\s*pin|6[\s-]*digit\s*pin|nombor\s*pin|tng\s*pin|wallet\s*pin|security\s*pin)\b/.test(haystack)) {
        hasPinField = true;
        matchedLabels.add(inp.labelText || inp.placeholder || inp.name || 'pin');
      }
    }

    if (!hasPasswordField && !hasOtpOrTacField && !hasMyKadField && !hasCardField && !hasPinField) {
      continue;
    }

    let crossOrigin = false;
    let resolvedAction = form.action || '';
    if (resolvedAction && pageUrl) {
      try {
        const actionUrl = new URL(resolvedAction, pageUrl);
        resolvedAction = actionUrl.toString();
        if (pageHost && actionUrl.hostname.toLowerCase() !== pageHost) {
          crossOrigin = true;
        }
      } catch {
        // leave crossOrigin false on malformed action
      }
    }

    findings.push({
      action: resolvedAction,
      method: (form.method || 'GET').toUpperCase(),
      crossOrigin,
      hasPasswordField,
      hasOtpOrTacField,
      hasMyKadField,
      hasCardField,
      hasPinField,
      matchedFieldLabels: Array.from(matchedLabels).slice(0, 8),
    });
  }

  return findings;
}

export function detectMalaysianBrandInDOM(title: string, bodySnippet: string): string {
  const combined = `${title || ''} ${bodySnippet || ''}`;
  for (const b of MALAYSIAN_BRAND_PATTERNS) {
    if (b.regex.test(combined)) {
      return b.name;
    }
  }
  return '';
}
