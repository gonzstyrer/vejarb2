import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  escapeHtml,
  getSafeRawPreviewMime,
  isSafePreviewDataUrl,
  extractDanishPostcode,
  extractMentionedDistanceMeters,
  filterNominatimItemsByPostcode,
  DANISH_SIGNS_GUIDE,
  buildAnalyzePlanPrompt,
  buildCopilotPrompt,
  buildVisualGroundPrompt,
  estimateGeminiCostUsd,
  formatUsageSummary,
} from '../shared-ai.js';
import {
  decodePoly,
  minDistBetweenPolylines,
  polyLengthM,
  trimPolyEnd,
  trimOsrmRouteToPreferredRoad,
  hasSelfRetracingSpike,
  getDefaultCheckDates,
  checkRoutesShared,
} from '../shared-routes.js';
import {
  getCorrectionStorageNames,
  getSafeExtensionForMime,
  sanitizeAttachmentZipName,
  crc32,
  buildZipBytes,
} from '../shared-zip.js';
import { createVejarbServer } from '../server.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const LIVE = process.argv.includes('--live');

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    console.log(`  [PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`  [FAIL] ${name}\n    ${err.message}`);
    process.exitCode = 1;
  }
}

console.log('\n=== 1. Sikkerhed: server.js whitelist, localhost-binding og headers ===');
const server = createVejarbServer();
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port, address } = server.address();
const baseUrl = `http://${address}:${port}`;

try {
  await test('server binder til 127.0.0.1', () => {
    assert.equal(address, '127.0.0.1');
  });

  const blockedPaths = [
    '/.env',
    '/server.js',
    '/package.json',
    '/README.md',
    '/tests/cases.json',
    '/.git/HEAD',
    '/.gitignore',
    '/..%2fpackage.json',
  ];
  for (const p of blockedPaths) {
    await test(`blokerer ${p} med HTTP 404`, async () => {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 404, `Forventede 404 for ${p}, fik ${res.status}`);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    });
  }

  const allowedPaths = ['/', '/index.html', '/styles.css', '/app.js', '/shared-ai.js', '/shared-routes.js', '/shared-zip.js'];
  for (const p of allowedPaths) {
    await test(`tillader ${p} med HTTP 200 + sikkerhedsheadere`, async () => {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 200, `Forventede 200 for ${p}, fik ${res.status}`);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    });
  }

  const sendRawHttp = (rawRequest) =>
    new Promise((resolve, reject) => {
      const socket = net.connect(port, address, () => socket.write(rawRequest));
      let data = '';
      socket.setEncoding('utf8');
      socket.on('data', (chunk) => { data += chunk; });
      socket.on('end', () => resolve(data));
      socket.on('error', reject);
    });

  await test('returnerer HTTP 400 ved ugyldig Host-header uden at stoppe serveren', async () => {
    const rawResp = await sendRawHttp('GET / HTTP/1.1\r\nHost: invalid:99999\r\nConnection: close\r\n\r\n');
    assert.ok(rawResp.startsWith('HTTP/1.1 400 '), `Forventede HTTP 400, fik: ${rawResp.split('\r\n')[0]}`);
    const followUp = await fetch(`${baseUrl}/api/config`);
    assert.equal(followUp.status, 200, 'Serveren skal fortsat svare 200 efter ugyldig Host-header');
  });

  await test('returnerer HTTP 400 ved ugyldig URL uden at stoppe serveren', async () => {
    const rawResp = await sendRawHttp('GET http://[::1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n');
    assert.ok(rawResp.startsWith('HTTP/1.1 400 '), `Forventede HTTP 400, fik: ${rawResp.split('\r\n')[0]}`);
    const followUp = await fetch(`${baseUrl}/api/config`);
    assert.equal(followUp.status, 200, 'Serveren skal fortsat svare 200 efter ugyldig URL');
  });
} finally {
  await new Promise((resolve) => server.close(resolve));
}

console.log('\n=== 2. XSS-beskyttelse & HTML-integritet ===');
await test('escapeHtml escaper alle farlige HTML-tegn', () => {
  const malicious = `<img src=x onerror="alert('xss')">&`;
  const escaped = escapeHtml(malicious);
  assert.ok(!escaped.includes('<'), 'må ikke indeholde <');
  assert.ok(!escaped.includes('>'), 'må ikke indeholde >');
  assert.ok(!escaped.includes('"'), 'må ikke indeholde "');
  assert.ok(!escaped.includes("'"), "må ikke indeholde '");
  assert.equal(escaped, '&lt;img src=x onerror=&quot;alert(&#39;xss&#39;)&quot;&gt;&amp;');
});

await test('rå fane-åbning tillader kun PDF, PNG, JPEG og WebP (blokerer SVG/HTML)', () => {
  assert.equal(getSafeRawPreviewMime('application/pdf', 'plan.pdf'), 'application/pdf');
  assert.equal(getSafeRawPreviewMime('image/png', 'kort.png'), 'image/png');
  assert.equal(getSafeRawPreviewMime('image/jpeg', 'foto.jpg'), 'image/jpeg');
  assert.equal(getSafeRawPreviewMime('image/webp', 'kort.webp'), 'image/webp');
  assert.equal(getSafeRawPreviewMime('', 'plan.pdf'), 'application/pdf');
  assert.equal(getSafeRawPreviewMime('image/svg+xml', 'ond.svg'), null);
  assert.equal(getSafeRawPreviewMime('image/png', 'spoof.svg'), null);
  assert.equal(getSafeRawPreviewMime('text/html', 'side.html'), null);
  assert.equal(getSafeRawPreviewMime('image/gif', 'anim.gif'), null);
  assert.equal(isSafePreviewDataUrl('data:image/png;base64,iVBORw0KGgo='), true);
  assert.equal(isSafePreviewDataUrl('data:image/jpeg;base64,/9j/4AAQ'), true);
  assert.equal(isSafePreviewDataUrl('data:image/webp;base64,UklGRg=='), true);
  assert.equal(isSafePreviewDataUrl('data:application/pdf;base64,JVBERi0='), true);
  assert.equal(isSafePreviewDataUrl('data:image/svg+xml;base64,PHN2Zz4='), false);
  assert.equal(isSafePreviewDataUrl('javascript:alert(1)'), false);
});

await test('postnummer-vagt afviser geokodning i forkert landsdel', () => {
  assert.equal(extractDanishPostcode('Lyngbyvej, Lyngby, 9520 Skørping'), '9520');
  assert.equal(extractDanishPostcode('Vejnavn uden postnr'), '');
  const wrongRegionOnly = [{ lat: '55.755', lon: '12.525', address: { postcode: '2820' } }];
  assert.equal(filterNominatimItemsByPostcode(wrongRegionOnly, '9520').length, 0);
  // Even if anchorPt were poisoned near Gentofte, cross-region postcode 2820 must still be rejected for 9520
  assert.equal(
    filterNominatimItemsByPostcode(wrongRegionOnly, '9520', { lat: 55.755, lon: 12.525 }, () => 0).length,
    0
  );
  // Border village in 9575 (8 km from 9520) IS allowed when near the verified postcode anchor
  const borderVillage = [{ lat: '56.8436', lon: '10.0398', address: { postcode: '9575' } }];
  assert.equal(
    filterNominatimItemsByPostcode(borderVillage, '9520', { lat: 56.844, lon: 9.905 }, () => 8200).length,
    1
  );
  const mixed = [
    { lat: '55.755', lon: '12.525', address: { postcode: '2820' } },
    { lat: '56.835', lon: '10.032', address: { postcode: '9520' } },
  ];
  const kept = filterNominatimItemsByPostcode(mixed, '9520');
  assert.equal(kept.length, 1);
  assert.equal(kept[0].address.postcode, '9520');
});

await test('index.html indeholder alle påkrævede UI-elementer inkl. kortbekræftelse', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  for (const id of [
    'dropzone',
    'btn-split-compare',
    'btn-add-plan',
    'plan-thumbs-strip',
    'split-plan-pager',
    'btn-split-prev',
    'btn-split-next',
    'btn-open-tab',
    'preview-thumb-wrap',
    'split-compare-bar',
    'plan-compare-pane',
    'btn-close-split',
    'ai-mode-select',
    'ai-pause-pass1-check',
    'gemini-fallback-key-input',
    'btn-run-ai',
    'btn-clear-extra-info',
    'ai-box',
    'pass2-confirm-box',
    'btn-run-pass2',
    'btn-skip-pass2',
    'closure-confirm-box',
    'closure-confirm-status',
    'correction-save-box',
    'correction-note-input',
    'correction-save-error',
    'btn-save-correction',
    'corrections-count',
    'corrections-status',
    'corrections-list',
    'btn-export-corrections-zip',
    'btn-export-corrections',
    'btn-clear-corrections',
    'btn-check',
    'results-card',
    'results-summary',
    'results-list',
  ]) {
    assert.ok(html.includes(`id="${id}"`), `Mangler id="${id}" i index.html`);
  }
  assert.ok(
    html.includes('integrity="sha384-sHL9NAb7lN7rfvG5lfHpm643Xkcjzp4jFvuavGOndn6pjVqS6ny56CAt3nsEVT4H"'),
    'Mangler SRI integrity-hash på Leaflet CSS'
  );
  assert.ok(
    html.includes('integrity="sha384-cxOPjt7s7Iz04uaHJceBmS+qpjv2JkIHNVcuOrM+YHwZOmJGBXI00mdUXEq65HTH"'),
    'Mangler SRI integrity-hash på Leaflet JS'
  );
  assert.ok(
    html.includes('accept="application/pdf,image/png,image/jpeg,image/webp"'),
    'file-input skal kun tillade PDF, PNG, JPEG og WebP'
  );
  assert.ok(
    /ukrypteret/i.test(html) && /personoplysninger/i.test(html),
    'Hjælpeteksten i Indstillinger skal advare om ukrypteret lagring og mulige personoplysninger'
  );
});

await test('vejarb og vejarb2 har adskilt localStorage-nøgle og IndexedDB-navn', () => {
  const v2Pages = getCorrectionStorageNames('/vejarb2/', 'vejarb2');
  const v1Pages = getCorrectionStorageNames('/vejarb/', 'vejarb2');
  const v2Local = getCorrectionStorageNames('/', 'vejarb2');
  assert.equal(v2Pages.storageKey, 'vejarb2_saved_corrections');
  assert.equal(v2Pages.dbName, 'vejarb2_correction_files');
  assert.equal(v1Pages.storageKey, 'vejarb_saved_corrections');
  assert.equal(v1Pages.dbName, 'vejarb_correction_files');
  assert.equal(v2Local.storageKey, 'vejarb2_saved_corrections');
  assert.equal(v2Local.dbName, 'vejarb2_correction_files');
  assert.notEqual(v2Pages.storageKey, v1Pages.storageKey);
  assert.notEqual(v2Pages.dbName, v1Pages.dbName);
});

await test('ZIP-filnavne renses for stier/specialtegn, tillader kun PDF/PNG/JPEG/WebP og er unikke', () => {
  assert.equal(getSafeExtensionForMime('application/pdf'), '.pdf');
  assert.equal(getSafeExtensionForMime('image/png'), '.png');
  assert.equal(getSafeExtensionForMime('image/jpeg'), '.jpg');
  assert.equal(getSafeExtensionForMime('image/webp'), '.webp');
  assert.equal(getSafeExtensionForMime('image/svg+xml'), null);
  assert.equal(getSafeExtensionForMime('text/html'), null);
  assert.equal(getSafeExtensionForMime('image/gif'), null);

  const used = new Set();
  assert.equal(sanitizeAttachmentZipName('../../hemmeligt/Ålborg & Østergade!.pdf', 'application/pdf', used), 'Aalborg_Oestergade.pdf');
  assert.equal(sanitizeAttachmentZipName('C:\\Users\\Test\\Ålborg & Østergade!.pdf', 'application/pdf', used), 'Aalborg_Oestergade_2.pdf');
  assert.equal(sanitizeAttachmentZipName('aalborg_oestergade.pdf', 'application/pdf', used), 'aalborg_oestergade_3.pdf');
  assert.equal(sanitizeAttachmentZipName('CON.png', 'image/png', used), 'fil_CON.png');
  assert.equal(sanitizeAttachmentZipName('...///:::.webp', 'image/webp', used), 'skilteplan.webp');
  assert.equal(sanitizeAttachmentZipName('ond.svg', 'image/svg+xml', used), null);
});

await test('ZIP-pakker bygger gyldig PKZIP med korrekt CRC-32 og blokerer usikre stier', () => {
  const vec = new TextEncoder().encode('123456789');
  assert.equal(crc32(vec), 0xcbf43926, 'CRC-32 testvektor skal matche 0xCBF43926');

  const pdfPayload = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]); // %PDF-1.7
  const zip = buildZipBytes([
    { name: 'rettelser.json', data: '{"count":1}' },
    { name: 'filer/plan.pdf', data: pdfPayload },
  ]);
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  // Local file header #1 signature
  assert.equal(dv.getUint32(0, true), 0x04034b50);
  // End of Central Directory signature at tail (no ZIP comment)
  const eocdOffset = zip.length - 22;
  assert.equal(dv.getUint32(eocdOffset, true), 0x06054b50);
  assert.equal(dv.getUint16(eocdOffset + 10, true), 2, 'ZIP skal have præcis 2 filer');
  // Central directory signature at recorded offset
  const cdOffset = dv.getUint32(eocdOffset + 16, true);
  assert.equal(dv.getUint32(cdOffset, true), 0x02014b50);
  // Embedded payload is preserved verbatim
  const zipLatin = Buffer.from(zip).toString('latin1');
  assert.ok(zipLatin.includes('rettelser.json'));
  assert.ok(zipLatin.includes('filer/plan.pdf'));
  assert.ok(zipLatin.includes('%PDF-1.7'));
  // Reject path traversal and duplicate names
  assert.throws(() => buildZipBytes([{ name: '../evil.pdf', data: pdfPayload }]), /Usikker ZIP-sti/);
  assert.throws(() => buildZipBytes([{ name: 'filer\\plan.pdf', data: pdfPayload }]), /Ugyldig ZIP-sti/);
  assert.throws(
    () =>
      buildZipBytes([
        { name: 'filer/plan.pdf', data: pdfPayload },
        { name: 'filer/PLAN.PDF', data: pdfPayload },
      ]),
    /Duplikeret filnavn/
  );
});

console.log('\n=== 3. Én fælles prompt uden lokal overfitting ===');
await test('både app.js og server.js bruger shared-ai.js og shared-routes.js', () => {
  const appSrc = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
  const srvSrc = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
  assert.ok(appSrc.includes('./shared-ai.js'), 'app.js skal importere shared-ai.js');
  assert.ok(appSrc.includes('./shared-routes.js'), 'app.js skal importere shared-routes.js');
  assert.ok(srvSrc.includes('./shared-ai.js'), 'server.js skal importere shared-ai.js');
  assert.ok(srvSrc.includes('./shared-routes.js'), 'server.js skal importere shared-routes.js');
});

await test('shared-ai.js er generel og indeholder ingen lokale test-vejnavne', () => {
  const sharedSrc = fs.readFileSync(path.join(ROOT, 'shared-ai.js'), 'utf8');
  const forbidden = [
    'Lendum',
    'Aabybro',
    'Fasanvej',
    'Lundevej',
    'Barfredsvej',
    'Ørnevej',
    'Gærumvej',
    'Houmøller',
    'Kammervej',
    'Kirkestræde',
    'Vaskerivej',
    'Skærumvej',
    'Østergade',
    'Torveallé',
    'Viaduktvej',
    'Postvænget',
    'Bredgade',
    'Aagade',
    'Jyllandsvej',
    'Mariagervej',
    'Rimmensgade',
    'Blåsigvej',
  ];
  for (const name of forbidden) {
    assert.ok(!sharedSrc.toLowerCase().includes(name.toLowerCase()), `Fandt lokal overfitting "${name}" i shared-ai.js`);
  }
});

await test('prompt-buildere returnerer gyldige prompts med tvivl-regler', () => {
  const p1 = buildAnalyzePlanPrompt({ planCount: 3, hasCrop: true, extractedText: 'Testplan' });
  assert.ok(p1.includes('confidence'), 'Analyze-prompt skal indeholde confidence');
  assert.ok(p1.includes('Gæt ALDRIG'), 'Analyze-prompt skal fraråde gætteri');
  assert.ok(p1.includes('FLERE KORT I SAMME SAG (3 kort)'), 'Analyze-prompt skal beskrive flere kort i samme sag');
  const p1Text = buildAnalyzePlanPrompt({ planCount: 0, extractedText: 'Hovedgade mellem nr. 10 og 24, 9000 By' });
  assert.ok(p1Text.includes('uden vedhæftet skilteplan-billede'), 'Tekstanalyse-prompt skal understøtte planCount=0');
  assert.ok(p1Text.includes('HUSNUMMERINTERVALLER'), 'Tekstanalyse-prompt skal opdele husnummerintervaller');
  const p2 = buildVisualGroundPrompt({ planCount: 2, hasCrop: false, info: { closedStreet: 'Hovedgade' }, junctions: [{ id: 1, names: ['A', 'B'], isRoundabout: true }] });
  assert.ok(p2.includes('#1: A & B (rundkørsel)'), 'VisualGround-prompt skal vise rundkørsel-badge');
  assert.ok(p2.includes('BILLEDE 1 til 2'), 'VisualGround-prompt skal beskrive flere planbilleder');
  assert.ok(p2.includes('O45-BOM SLÅR YDRE C21/C22-FORVARSLING'), 'VisualGround-prompt skal præcisere O45 vs C21/C22');
  assert.ok(p2.includes('O45-BOM MED "BEBOERKØRSEL TILLADT"'), 'VisualGround-prompt skal præcisere at O45 med Beboerkørsel tilladt altid spærrer for busser/gennemkørsel');
  assert.ok(p2.includes('FLERE SEPARATE O45-PAR / DELETAPER'), 'VisualGround-prompt skal kræve at flere separate O45-zoner på samme gade returneres som separate segmenter');
  assert.ok(p2.includes('GENNEMGÅENDE HOVEDGADE FORBI SPÆRRET KRYDS'), 'VisualGround-prompt skal håndtere hovedgade forbi kryds');
  assert.ok(p2.includes('rød/farvet spærringslinje'), 'VisualGround-prompt skal udvide kortet ved farvede spærringslinjer');
  assert.ok(p2.includes('gråt/sort-indrammet arbejdsområde'), 'VisualGround-prompt skal nævne grå/sort-indrammede arbejdsområder');
  assert.ok(p2.includes('SAMMENHÆNGENDE SPÆRRET STRÆKNING MELLEM O45-BOMME'), 'VisualGround-prompt skal forbinde to O45-bomme på samme vej');
  const p2Text = buildVisualGroundPrompt({ planCount: 0, info: { closedStreet: 'Hovedgade' }, extraText: 'Spærret mellem nr. 10 og 24' });
  assert.ok(p2Text.includes('IKKE vedhæftet et skilteplan-billede'), 'VisualGround-prompt skal understøtte ren tekst (planCount=0)');
  assert.ok(p2Text.includes('Spærret mellem nr. 10 og 24'), 'VisualGround-prompt skal medsende brugerens tekst');
  const pc = buildCopilotPrompt({ fileName: 'plan.pdf' });
  assert.ok(pc.includes('plan.pdf') && pc.includes(DANISH_SIGNS_GUIDE.slice(0, 40)));
  const sharedSrc = fs.readFileSync(path.join(ROOT, 'shared-ai.js'), 'utf8');
  assert.ok(sharedSrc.includes('temperature: 0'), 'shared-ai.js skal bruge temperature: 0');
  assert.ok(sharedSrc.includes('gemini-pro-latest'), 'shared-ai.js skal understøtte Pro-modeller');
  assert.ok(sharedSrc.includes('unavailableModels'), 'shared-ai.js skal huske og springe 404-modeller over');
  assert.ok(sharedSrc.includes('customtools'), 'shared-ai.js skal filtrere customtools-specialmodeller fra');
  assert.ok(sharedSrc.includes('fallbackApiKey'), 'shared-ai.js skal understøtte gratis backup API-nøgle');
  assert.ok(!sharedSrc.includes('gemini-2.5-flash'), 'shared-ai.js må ikke have udgåede 2.5-flash fallbacks');
  const proUsd = estimateGeminiCostUsd('gemini-3.1-pro-preview', 5000, 5000);
  const flashUsd = estimateGeminiCostUsd('gemini-3-flash-preview', 5000, 5000);
  assert.ok(Math.abs(proUsd - 0.07) < 0.0001, `Forventede $0.07 for Pro, fik ${proUsd}`);
  assert.ok(Math.abs(flashUsd - 0.0175) < 0.0001, `Forventede $0.0175 for Flash, fik ${flashUsd}`);
  const summaryPaid = formatUsageSummary([
    { promptTokens: 5000, outputTokens: 5000, thoughtsTokens: 4000, costUsd: proUsd, isFreeFallback: false },
  ]);
  assert.ok(summaryPaid.includes('øre') && summaryPaid.includes('tænke'), `Uventet pris-format: ${summaryPaid}`);
  const summaryFree = formatUsageSummary([
    { promptTokens: 3000, outputTokens: 1500, thoughtsTokens: 0, costUsd: 0, isFreeFallback: true },
  ]);
  assert.ok(summaryFree.startsWith('0 kr.'), `Forventede 0 kr. for gratis backup, fik ${summaryFree}`);
});

await test('extractMentionedDistanceMeters udtrækker strækningslængder og ignorerer støj', () => {
  assert.equal(extractMentionedDistanceMeters('Strækningen er spærret på ca. 1,3 km mellem to kryds'), 1300);
  assert.equal(extractMentionedDistanceMeters('Spærret 850 m nord for byen'), 850);
  assert.equal(extractMentionedDistanceMeters('Landevej spærret 2.5 km'), 2500);
  assert.equal(extractMentionedDistanceMeters('Arbejdsområde på 1.200 meter'), 1200);
  assert.equal(extractMentionedDistanceMeters('Rute 181, 7752 Snedsted, 19.10.2026'), 0);
  assert.equal(extractMentionedDistanceMeters('Skilt opstillet 20 m før krydset m.v.'), 0);
  const indexHtml = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  assert.ok(indexHtml.includes('id="btn-plan-rotate"'), 'index.html skal indeholde 90°-rotationsknap i delt visning');
});

console.log('\n=== 4. Geometri-enhedstests (shared-routes.js) ===');
await test('polyLengthM, trimPolyEnd og minDistBetweenPolylines regner korrekt', () => {
  const line = [
    [57.409, 10.298],
    [57.410, 10.298],
  ];
  const len = polyLengthM(line, 57.4095);
  assert.ok(len > 105 && len < 118, `Forventede ~111 m, fik ${len.toFixed(1)} m`);
  const trimmed = trimPolyEnd(line, 20, false, 57.4095);
  const trimmedLen = polyLengthM(trimmed, 57.4095);
  assert.ok(Math.abs(trimmedLen - (len - 20)) < 1.5, `Trimmed længde forkert: ${trimmedLen}`);
  // Crossing segment -> distance 0
  const cross = [
    [57.4095, 10.297],
    [57.4095, 10.299],
  ];
  assert.equal(minDistBetweenPolylines(line, cross, 57.4095), 0);
  // Decode simple encoded polyline
  const dec = decodePoly('_p~iF~ps|U_ulLnnqC');
  assert.equal(dec.length, 2);
  // Default dates returns 7 days Mon-Sun
  const dates = getDefaultCheckDates();
  assert.equal(dates.length, 7);

  // OSRM foreign-street overshoot trimming (e.g. 380 m Aggersundvej lead + 1000 m main road + 40 m Bejstrupvej tail)
  const fakeOsrmRoute = {
    distance: 1420,
    geometry: {
      coordinates: [
        [9.278, 57.0365], // start on foreign cross road
        [9.2786, 57.0399], // junction (~380 m north)
        [9.295, 57.0399], // ~1000 m along target road
        [9.2957, 57.0399], // ~40 m overshoot onto next cross road
      ],
    },
    legs: [
      {
        steps: [
          { name: 'Tværvej A', distance: 380 },
          { name: 'Hovedvej B', distance: 1000 },
          { name: 'Tværvej C', distance: 40 },
        ],
      },
    ],
  };
  const trimmedOsrm = trimOsrmRouteToPreferredRoad(fakeOsrmRoute, 'Hovedvej B');
  const trimmedOsrmLen = polyLengthM(trimmedOsrm, 57.0399);
  assert.ok(
    trimmedOsrmLen > 940 && trimmedOsrmLen < 1050,
    `Forventede ~1000 m efter trimning af tværveje, fik ${trimmedOsrmLen.toFixed(1)} m`
  );
  // Multi-road preferred name keeps both roads intact
  const keptBoth = trimOsrmRouteToPreferredRoad(fakeOsrmRoute, 'Tværvej A + Hovedvej B');
  const keptBothLen = polyLengthM(keptBoth, 57.0399);
  assert.ok(keptBothLen > 1320, `Forventede at begge navngivne veje bevares, fik ${keptBothLen.toFixed(1)} m`);

  // Self-retracing 180-degree spike detection vs true 90-degree corner
  const spikeLeg1 = [
    [56.8596, 9.4180],
    [56.8598, 9.4140], // ~240 m west
    [56.8601, 9.4110], // ~180 m further west (dead-end waypoint)
  ];
  const spikeLeg2 = [
    [56.8601, 9.4110],
    [56.8598, 9.4140], // retraces exact same road back east
    [56.8596, 9.4180],
    [56.8630, 9.4120],
  ];
  assert.equal(hasSelfRetracingSpike(spikeLeg1, spikeLeg2), true, '180° ud-og-tilbage sidevejsspids skal afvises');

  const cornerLeg1 = [
    [56.8286, 9.3387],
    [56.8344, 9.3400], // north
  ];
  const cornerLeg2 = [
    [56.8344, 9.3400],
    [56.8352, 9.3545], // 90° east
  ];
  assert.equal(hasSelfRetracingSpike(cornerLeg1, cornerLeg2), false, 'Ægte 90°-hjørne må ikke afvises');
});

if (LIVE) {
  console.log('\n=== 5. Live Ruteplan-tests mod tests/cases.json (--live) ===');
  const catalog = JSON.parse(fs.readFileSync(path.join(__dirname, 'cases.json'), 'utf8'));
  for (const c of catalog.cases) {
    await test(`Live case: ${c.name}`, async () => {
      const res = await checkRoutesShared({
        lat: c.center[0],
        lon: c.center[1],
        radius: 2500,
        closedSegment: c.closedSegment,
        extraClosedSegments: c.extraClosedSegments || [],
        detourSegments: [],
        extraHeaders: { origin: 'https://www.rejseplan.dk', referer: 'https://www.rejseplan.dk/' },
      });
      const direct = res.routes.filter((r) => r.impact === 'direct');
      const indirect = res.routes.filter((r) => r.impact === 'indirect');
      const directNames = [...new Set(direct.map((r) => r.lineName))];
      console.log(`    -> stops=${res.stops.length}, routes=${res.routes.length}, direct=${direct.length} [${directNames.join(', ')}], indirect=${indirect.length}`);
      if (c.expectMinDirect != null) {
        assert.ok(direct.length >= c.expectMinDirect, `Forventede >= ${c.expectMinDirect} direkte, fik ${direct.length}`);
      }
      if (c.expectMaxDirect != null) {
        assert.ok(direct.length <= c.expectMaxDirect, `Forventede <= ${c.expectMaxDirect} direkte, fik ${direct.length} (${directNames.join(', ')})`);
      }
      if (c.expectMinIndirect != null) {
        assert.ok(indirect.length >= c.expectMinIndirect, `Forventede >= ${c.expectMinIndirect} indirekte, fik ${indirect.length}`);
      }
      for (const reqLine of c.expectDirectLines || []) {
        assert.ok(directNames.includes(reqLine), `Forventede at "${reqLine}" var direkte berørt (fandt: ${directNames.join(', ')})`);
      }
      for (const badLine of c.expectNotDirectLines || []) {
        assert.ok(!directNames.includes(badLine), `"${badLine}" burde IKKE være direkte berørt!`);
      }
    });
  }
}

console.log(`\nFærdig: ${passed} tests gennemført${process.exitCode ? ' (MED FEJL)' : ' (ALLE BESTÅET)'}.\n`);
