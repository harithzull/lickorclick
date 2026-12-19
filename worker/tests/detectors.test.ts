import { describe, expect, it } from 'vitest';
import {
  analyzeFormDescriptors,
  detectMalaysianBrandInDOM,
  isExecutableDownload,
} from '../src/detectors.js';

describe('sandbox detectors', () => {
  it('detects forced .apk and .exe downloads by filename, URL, or MIME', () => {
    expect(isExecutableDownload('KadKahwinDigital.apk')).toBe(true);
    expect(isExecutableDownload('invoice.exe')).toBe(true);
    expect(
      isExecutableDownload('app', 'application/vnd.android.package-archive'),
    ).toBe(true);
    expect(isExecutableDownload('receipt', '', 'https://evil.xyz/files/update.apk?v=1')).toBe(true);
    expect(isExecutableDownload('statement.pdf', 'application/pdf')).toBe(false);
  });

  it('detects Malaysian credential-harvesting forms (MyKad, TAC/OTP, Password, Card, cross-origin)', () => {
    const findings = analyzeFormDescriptors(
      [
        {
          action: 'https://harvest-collector.xyz/submit.php',
          method: 'post',
          inputs: [
            {
              type: 'text',
              name: 'mykad_no',
              id: 'ic',
              placeholder: 'No. Kad Pengenalan (MyKad)',
              autocomplete: '',
              labelText: 'Nombor MyKad',
            },
            {
              type: 'password',
              name: 'passwd',
              id: 'pwd',
              placeholder: 'Kata Laluan',
              autocomplete: 'current-password',
              labelText: 'Kata Laluan',
            },
            {
              type: 'text',
              name: 'tac_code',
              id: 'tac',
              placeholder: 'Masukkan Kod TAC 6-digit',
              autocomplete: 'one-time-code',
              labelText: 'Kod TAC',
            },
            {
              type: 'text',
              name: 'card_cvv',
              id: 'cvv',
              placeholder: 'CVV',
              autocomplete: 'cc-csc',
              labelText: 'CVV',
            },
          ],
        },
      ],
      'https://maybank2u-secure.xyz/login',
    );

    expect(findings).toHaveLength(1);
    expect(findings[0].hasMyKadField).toBe(true);
    expect(findings[0].hasPasswordField).toBe(true);
    expect(findings[0].hasOtpOrTacField).toBe(true);
    expect(findings[0].hasCardField).toBe(true);
    expect(findings[0].crossOrigin).toBe(true);
  });

  it('detects Malaysian brands in rendered DOM title/body', () => {
    expect(detectMalaysianBrandInDOM('Maybank2u Online Banking Login', '')).toBe('Maybank2u');
    expect(detectMalaysianBrandInDOM('Semak Bungkusan', 'PosLaju Malaysia Tracking')).toBe('PosLaju');
    expect(detectMalaysianBrandInDOM('MyBayar Saman', 'Polis Diraja Malaysia')).toBe(
      'PDRM (Polis Diraja Malaysia)',
    );
    expect(detectMalaysianBrandInDOM('Personal Blog', 'Hello world')).toBe('');
  });
});
