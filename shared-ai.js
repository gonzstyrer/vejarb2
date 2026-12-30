// Fælles AI-prompter, Gemini-kald og HTML-escaping for både browser (GitHub Pages) og lokal server.js

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function getSafeRawPreviewMime(mimeType = '', fileName = '') {
  const mime = String(mimeType || '').split(';')[0].trim().toLowerCase();
  const name = String(fileName || '').trim().toLowerCase();
  // Explicitly block active/scriptable extensions even if MIME is missing or spoofed
  if (/\.(?:svgz?|xhtml|html?|xml|js|mjs)$/i.test(name)) return null;
  if (mime === 'application/pdf') return 'application/pdf';
  if (mime === 'image/png') return 'image/png';
  if (mime === 'image/jpeg' || mime === 'image/jpg') return 'image/jpeg';
  if (mime === 'image/webp') return 'image/webp';
  if (!mime || mime === 'application/octet-stream') {
    if (/\.pdf$/i.test(name)) return 'application/pdf';
    if (/\.png$/i.test(name)) return 'image/png';
    if (/\.jpe?g$/i.test(name)) return 'image/jpeg';
    if (/\.webp$/i.test(name)) return 'image/webp';
  }
  return null;
}

export function isSafePreviewDataUrl(url) {
  return /^data:(?:application\/pdf|image\/(?:png|jpeg|webp));base64,[A-Za-z0-9+/=\s]+$/i.test(String(url || '').trim());
}

export function extractDanishPostcode(text) {
  const m = String(text || '').match(/\b([1-9]\d{3})\b/);
  return m ? m[1] : '';
}

export function extractMentionedDistanceMeters(text) {
  const s = String(text || '');
  if (!s) return 0;
  let maxM = 0;
  const kmRe = /(?:^|[^\d.,:])(\d{1,2}(?:[.,]\d{1,2})?)\s*(?:km|kilometer)(?![a-zæøå/])/gi;
  let m;
  while ((m = kmRe.exec(s)) !== null) {
    const val = parseFloat(m[1].replace(',', '.'));
    if (Number.isFinite(val)) {
      const meters = Math.round(val * 1000);
      if (meters >= 100 && meters <= 10000 && meters > maxM) maxM = meters;
    }
  }
  const mRe = /(?:^|[^\d.,:])(\d{3,5}|\d\.\d{3})\s*(?:meter|m)(?![a-zæøå/]|\.[a-zæøå])/gi;
  while ((m = mRe.exec(s)) !== null) {
    const val = parseInt(m[1].replace(/\./g, ''), 10);
    if (Number.isFinite(val) && val >= 100 && val <= 10000 && val > maxM) {
      maxM = val;
    }
  }
  return maxM;
}

export function filterNominatimItemsByPostcode(items, wantedPostcode, anchorPt = null, distFn = null) {
  if (!Array.isArray(items) || !items.length) return [];
  const pc = String(wantedPostcode || '').trim();
  if (!pc) return items;
  const exact = items.filter((it) => String(it?.address?.postcode || '').trim() === pc);
  if (exact.length) return exact;
  // Allow nearby border-crossing hits (same postal region / first digit AND within 18 km of a verified anchor),
  // but strictly reject hits tagged with a postcode from a different region (e.g. 2820 vs 9520).
  return items.filter((it) => {
    const itemPc = String(it?.address?.postcode || '').trim();
    if (itemPc && itemPc[0] !== pc[0]) return false;
    if (anchorPt && typeof distFn === 'function') {
      const d = distFn({ lat: Number(it.lat), lon: Number(it.lon) }, anchorPt);
      if (Number.isFinite(d)) return d <= 18000;
    }
    return !itemPc || itemPc === pc;
  });
}

export const DANISH_SIGNS_GUIDE = `Generelle regler for danske vejarbejds-skilteplaner (afmærkningsbekendtgørelsen) og bus-omlægningskort:
- USIKKERHED / TVIVL: Gæt ALDRIG vejnavne, husnumre, kryds eller GPS-koordinater. Hvis et felt ikke kan aflæses sikkert på planen, skal det være null (for tal/objekter), [] (for lister) eller "" (for tekst) — eller "ukendt" i beskrivelsen.
- FAKTISK PLACERING FREM FOR TITEL: På almindelige skilteplaner kan projektets titel eller filnavn nævne en nærliggende hovedvej, selvom spærringen sidder på en sidevej, eller en gade kan skifte navn på hver side af et hovedkryds. Aflæs altid vejnavne direkte på selve kortet, følg pilen fra hvert skilt ind på den konkrete vej, og angiv de to nærmeste krydsende tværveje på hver side af spærringen i "betweenCrossStreets" hvis de er synlige.
- O45 (rød/hvid afspærringsbom) & C21/C22 (indkørsel/gennemkørsel forbudt) & røde tværstreger: Markerer de FYSISKE spærringer. Tæl samtlige fysiske spærringer på hele kortet — også små rød/hvide bomme med gule blink/prikker, lodrette bomme, eller bomme tæt ved et gult omkørselsskilt eller et vejnummer. Ved længere hovedgade- eller bymidte-spærringer skal begge yderender af den spærrede hovedgade med i "closureLocations".
- INDSNÆVRING / SIGNALREGULERING VS. TOTALSPÆRRING: Kørebanekegler/kantafmærkning (N42/N44), indsnævring til ét spor eller midlertidig lyssignalregulering langs en hovedvej er IKKE en totalspærring — hovedvejen er fortsat åben for trafik. Medtag kun veje/sideveje, der faktisk er fysisk spærret med O45-bomme, C21/C22 eller et spærret arbejdsområde tværs over hele kørebanen.
- HENVISNINGSPILE FRA SVÆVENDE SKILTE-IKONER: På luftfoto- og skilteplaner, hvor store O45-symboler svæver ved siden af vejen med en tynd pil ind mod vejen, skal du ALTID følge pilens spids ned til selve kørebanen — pilens spids (IKKE selve ikonets svæveposition over en nabovej eller mark) viser hvor spærringen står. Opfind aldrig ekstra spærrede sideveje ud fra hvor selve ikonet svæver.
- FARVEDE / GRÅ / SKRAVEREDE ARBEJDSOMRÅDER ("Arbejdsområde"): Når planen har et farvet, rød-skraveret eller gråt/sort-indrammet arbejdsområde langs en vej, viser hele dette markerede felt det fysisk spærrede vejforløb fra ende til ende — følg feltet trofast (også hvis det fortsætter forbi et sidevejskryds), og stop præcist hvor feltet slutter.
- YDRE FORVARSLINGSKLYNGER (L11 + A39 + GUL TAVLE): På mange skilteplaner står der 50-150 m UDEN FOR arbejdsområdet (ved nærmeste hovedkryds) en klynge af blåt L11 "blind vej"-skilt, rød A39 vejarbejds-trekant og evt. gul tekst-/omkørselstavle. Det er KUN forvarsling — ALDRIG en fysisk O45-spærrebom — og strækningen mellem forvarslingen og selve arbejdsområdet er åben.
- ROTATION / NORDPIL: Tjek altid skilteplanens nordpil — mange planer er roteret 90° eller skråtstillet. Sammenlign vejenes vinkler og bygninger, så en spærring på en sidevej altid placeres på den rigtige side af hovedvejen.
- TVÆRVEJE OG HOVEDVEJE: Tjek altid hvilken ende af en tværvej en O45-bom faktisk sidder i, og forveksl ikke L11-skilte ("blind vej") eller gule omkørselsskilte med fysiske spærrebomme. Hvis et skilt delvist dækker et hovedvejsnavn, følg vejen ud til kanten af hele kortet for at læse navnet.
- ÅBENT VS. LUKKET KRYDS ("closedIntersections"): Hvis der kun står én O45-bom på en sidevej lige før en åben krydsende vej, er krydset ÅBENT og skal IKKE i "closedIntersections". Hvis der står 2+ O45-bomme i vinkel omkring selve krydset (så gennemkørsel på tværvejen også er blokeret), skal krydset skrives i "closedIntersections".
- BUS-OMLÆGNINGSKORT (trafikselskabs-kort med busruter):
  * Små grå tal-skjolde på kortet og tal forrest i filnavnet er BUSRUTENUMRE — de må ALDRIG bruges som husnumre.
  * Et rundt vejarbejder-ikon (gravende figur) sammen med O45-bomme på den mørkegrå normalrute viser selve spærringen; den røde/stiplede linje er omkørslen.
  * Forveksl ALDRIG punktet, hvor den røde/stiplede omkørselslinje rammer normalruten igen (eller et stoppestedsikon), med en ekstra O45-spærrebom — spærringen er KUN der, hvor vejarbejder-ikonet eller en fysisk O45-bom faktisk er tegnet.
  * Pas på parallelle hovedveje — kontrollér nøje hvilken vej normalruten og spærringen faktisk ligger på. Brug kun husnumre, hvis de står trykt på bygninger i kortet.
- LANDEVEJE UDEN HUSNUMRE ("relativeLocation"): Hvis spærringen ligger på en lang landevej uden husnummer og uden navngivet sidevej lige ved spærringen, må du IKKE opfinde et falsk kryds. Udfyld i stedet "relativeLocation": {"from": "kryds 1, postnr by", "to": "kryds 2, postnr by", "fraction": <visuelt målt forhold 0.05..0.95>, "sideRoadDir": "west"|"east"|"north"|"south"|null, "closureOffsetFromSideRoad": "north"|"south"|"east"|"west"|"at"|null}. Ellers sæt "relativeLocation" til null.
- L11 / L12 (blåt skilt med hvidt T og rød top) = BLIND VEJ ("blindVejInfo" — vejen er åben frem til spærringen).
- O41 / F14 (gule skilte med sort pil eller gul/grøn linje) = OMKØRSEL ("detourDescription") — må IKKE forveksles med selve spærringen.
- LANDSBYER OG POSTBYER ("locality"): Hvis arbejdet ligger i en landsby eller bydel, der deler postnummer med en anden by, skal landsbynavnet angives i "locality" og tages med i både "address" og "closureLocations".`;

export function buildAnalyzePlanPrompt({ planCount = 1, hasCrop = false, extractedText = '' } = {}) {
  if (planCount === 0) {
    const textBlock = String(extractedText || '').trim().slice(0, 6000);
    return `Du analyserer en dansk tekstbeskrivelse / trafikmelding om et vejarbejde eller en vejspærring (uden vedhæftet skilteplan-billede). Udtræk følgende som ren JSON (uden markdown-kodeblok):
{
  "title": "",
  "locality": "",
  "address": "",
  "lat": null,
  "lon": null,
  "closureLocations": [],
  "closedIntersections": [],
  "betweenCrossStreets": [],
  "relativeLocation": null,
  "signsFound": [],
  "closedStreet": "",
  "closedDescription": "",
  "detourDescription": "",
  "blindVejInfo": "",
  "confidence": "high|medium|low"
}
REGLER FOR TEKSTANALYSE:
- USIKKERHED / TVIVL: Gæt ALDRIG vejnavne, husnumre, postnumre eller kryds som ikke fremgår af teksten. Sæt "confidence" til "low", hvis stedet er uklart eller mangler by/postnummer.
- HUSNUMMERINTERVALLER: Hvis teksten nævner en strækning mellem to husnumre (fx "Vejnavn mellem nr. 10 og 24, 9600 By"), opdel dem som to separate søgbare adresser i "closureLocations": ["Vejnavn 10, 9600 By", "Vejnavn 24, 9600 By"].
- MELLEM TVÆRVEJE: Hvis teksten nævner spærring på en vej mellem to krydsende veje (fx "Vej A mellem Vej B og Vej C, 9600 By"), angiv begge yderkryds i "closureLocations": ["Vej A & Vej B, 9600 By", "Vej A & Vej C, 9600 By"] og tværvejene i "betweenCrossStreets": ["Vej B", "Vej C"].
- LANDSBYER OG POSTBYER ("locality"): Hvis teksten nævner en landsby/bydel, der deler postnummer med en anden by, angiv landsbynavnet i "locality" og tag det med i "address" og "closureLocations".
- OMKØRSEL OG BLIND VEJ: Skriv omkørselsveje i "detourDescription" og blind-vej-info i "blindVejInfo" — bland dem ikke ind i "closureLocations".
- "lat" og "lon" må KUN udfyldes, hvis eksakte WGS84 GPS-koordinater står skrevet direkte i teksten; ellers skal de være null.

Tekst til analyse:
${textBlock}`;
  }
  const multiHint =
    planCount > 1
      ? `\n- FLERE KORT I SAMME SAG (${planCount} kort): Billede 1 til ${planCount} er forskellige kort, detailplaner eller PDF-sider fra DEN SAMME vejarbejdssag (fx oversigtsplan + detailplaner/etaper). Kombinér oplysningerne på tværs af ALLE ${planCount} kort, saml samtlige fysiske O45-spærringer i "closureLocations" uden dubletter, og brug detailkortene til præcise kryds/husnumre og oversigtskortet til sammenhæng og omkørsel.`
      : '';
  const cropHint = hasCrop
    ? planCount > 1
      ? `\n- EKSTRA NÆRBILLEDE: Det sidste billede er et højopløseligt nærbillede af et udvalgt arbejdsområde — brug det sammen med de ${planCount} kort til nøjagtigt at aflæse små O45-skilte og vejnavne.`
      : '\n- BILLEDE 1 + BILLEDE 2: Billede 2 er et højopløseligt nærbillede af arbejdsområdet. Brug Billede 2 til nøjagtigt at aflæse små O45-skilte, henvisningspile og vejnavne — men kontrollér altid også Billede 1 (hele planen) for yderligere O45-skilte længere ude ad vejen og for hele vejnavne.'
    : '';
  const textBlock = extractedText
    ? `\nUdtrukket tekst / filnavne / noter:\n${String(extractedText).slice(0, 4500)}`
    : '';
  return `Du analyserer ${planCount > 1 ? `${planCount} danske vejarbejds-skilteplaner for den samme sag` : 'en dansk vejarbejds-skilteplan'}. Udtræk følgende som ren JSON (uden markdown-kodeblok):
{
  "title": "",
  "locality": "",
  "address": "",
  "lat": null,
  "lon": null,
  "closureLocations": [],
  "closedIntersections": [],
  "betweenCrossStreets": [],
  "relativeLocation": null,
  "signsFound": [],
  "closedStreet": "",
  "closedDescription": "",
  "detourDescription": "",
  "blindVejInfo": "",
  "confidence": "high|medium|low"
}
${DANISH_SIGNS_GUIDE}
KRAV TIL FORMAT:
- Skriv placeringen af hvert fysisk O45-skilt / vejarbejder-ikon i "closureLocations" som en ren søgbar adresse ("Vejnavn Husnr, Postnr By") eller et rent kryds ("Vej A & Vej B, Postnr By"). Undgå fyldord som "ud for", "ca.", husnummerintervaller eller gæt.
- Skriv konkrete skilte og hvor de sidder i "signsFound".
- "lat" og "lon" må KUN udfyldes, hvis eksakte WGS84 GPS-koordinater står skrevet direkte på planen; ellers skal de være null.
- Sæt "confidence" til "low", hvis kortet er uklart, eller du er i tvivl om den præcise placering.${multiHint}${cropHint}${textBlock}`;
}

export function buildCopilotPrompt({ fileName = '', extraInfo = '' } = {}) {
  return [
    `Aflæs denne vejarbejds-skilteplan og svar KUN med en JSON-kodeblok i dette format (ingen ekstra forklaring):
\`\`\`json
{
  "title": "projektnavn",
  "locality": "landsby/bydel hvis forskellig fra postby, ellers tom streng",
  "address": "vejnavn + evt. husnr + evt. landsby + postnr + by",
  "lat": null,
  "lon": null,
  "closureLocations": ["præcis adresse/husnr eller vejkryds (Vej A & Vej B, postnr by) ved hvert O45-skilt"],
  "closedIntersections": ["kryds der selv er spærret af 2+ O45-bomme i vinkel (ellers [])"],
  "betweenCrossStreets": ["tværvej på den ene side af spærringen", "tværvej på den anden side (hvis synlige)"],
  "relativeLocation": null,
  "signsFound": ["kort liste over hvilke skilte du ser og hvor"],
  "closedStreet": "navn på spærret vej",
  "closedDescription": "præcis strækning der er fysisk spærret (fra-til)",
  "detourDescription": "omkørsel hvis vist, ellers tom streng",
  "blindVejInfo": "hvor der er skiltet med blind vej",
  "confidence": "high|medium|low"
}
\`\`\`
${DANISH_SIGNS_GUIDE}
VIGTIGT: "lat" og "lon" må KUN udfyldes hvis præcise GPS-koordinater står skrevet direkte på planen — ellers skal de være null.`,
    fileName ? `Filnavn: ${fileName}` : '',
    extraInfo ? `Yderligere info: ${extraInfo}` : '',
  ]
    .filter(Boolean)
    .join('\n\n');
}

export function buildVisualGroundPrompt({ planCount = 1, hasCrop = false, info = null, junctions = [], extraText = '' } = {}) {
  const isTextOnly = planCount === 0;
  const planDesc = isTextOnly
    ? 'Der er IKKE vedhæftet et skilteplan-billede — du bruger tekstbeskrivelsen herunder sammen med OpenStreetMap-kortet.'
    : planCount > 1
      ? hasCrop
        ? `BILLEDE 1 til ${planCount} er flere skilteplaner/detailkort for den samme sag, og BILLEDE ${planCount + 1} er et skarpt nærbillede af et arbejdsområde. Kombinér samtlige fysiske O45-spærringer på tværs af alle planbillederne.`
        : `BILLEDE 1 til ${planCount} er flere skilteplaner/detailkort for den samme sag (fx oversigtsplan + detailplaner). Kombinér samtlige fysiske O45-spærringer på tværs af alle planbillederne.`
      : hasCrop
        ? 'BILLEDE 1 er hele skilteplanen og BILLEDE 2 er et skarpt nærbillede af spærringen.'
        : 'BILLEDE 1 er skilteplanen.';
  const hintParts = [];
  if (info?.closedStreet) hintParts.push(`Foreløbig vej: ${info.closedStreet}`);
  if (info?.closedDescription) hintParts.push(`Foreløbig beskrivelse: ${info.closedDescription}`);
  if (isTextOnly && Array.isArray(info?.closureLocations) && info.closureLocations.length) {
    hintParts.push(`Spærringspunkter: ${info.closureLocations.join(' | ')}`);
  }
  if (isTextOnly && extraText) {
    hintParts.push(`Original brugertekst: ${String(extraText).trim().slice(0, 1200)}`);
  }
  const hintLine = hintParts.length ? `\nKontekst fra trin 1: ${hintParts.join(' | ')}` : '';
  const junctionBlock = junctions.length
    ? `\nNUMMEREREDE VEJKRYDS PÅ OPENSTREETMAP-KORTET (mørkeblå nummererede cirkler):\n${junctions
        .map((j) => `#${j.id}: ${j.names.join(' & ') || 'Vejkryds'}${j.isRoundabout ? ' (rundkørsel)' : ''}`)
        .join('\n')}\n`
    : '';
  const introLine = isTextOnly
    ? 'Du matcher en dansk tekstbeskrivelse af en vejspærring mod et skarpt OpenStreetMap-kort over området:'
    : 'Du sammenligner to kort over det SAMME område i Danmark:';
  return `${introLine}
- ${planDesc}
- DET SIDSTE BILLEDE er et skarpt OpenStreetMap-kort over samme område med et blåt koordinatgitter (X: 0..1000 venstre→højre, Y: 0..1000 top→bund)${junctions.length ? ' samt nummererede mørkeblå cirkler (#1, #2, ...) på hvert vejkryds' : ''}.
${junctionBlock}
OPGAVE:
1. Tjek om ${isTextOnly ? 'tekstbeskrivelsen' : 'skilteplanen'} og OpenStreetMap-kortet viser det samme område ("mapMatches": true/false). Hvis du er i tvivl eller ${isTextOnly ? 'vejen/området' : 'kortene'} ikke stemmer overens, sæt "mapMatches": false.
2. Find HVER ENESTE fysiske spærring på skilteplanen: rød/hvide O45-spærrebomme (også små bomme med gule blink/prikker tæt ved rundkørsler eller gule omkørselspile), C21-forbudsskilte, røde tværstreger hen over en vej, farvede/skraverede "Arbejdsområde"-bånd langs vejen, eller vejarbejder-ikon på busrutens normalstreg.
   - TJEK NORDPIL & ROTATION: Hvis skilteplanen er roteret i forhold til OpenStreetMap-kortet (hvor nord altid er opad), skal du kompensere for rotationen, så spærringen lander på den rigtige side af hovedvejen/krydset.
   - INDSNÆVRING ER IKKE SPÆRRING: Kegler/N42/N44-indsnævring eller signalregulering i ét spor på en hovedvej lukker IKKE hovedvejen — medtag kun veje, der faktisk er totalspærret.
   - FØLG HENVISNINGSPILE: Hvis et stort O45-symbol svæver ved siden af vejen med en tynd pil ind mod kørebanen, er det pilens spids (ikke selve ikonets svæveposition), der er spærringens placering.
   - IGNORÉR blå L11/L12 "blind vej"-skilte, A39-advarselstrekanter, gule/grønne/røde stiplede omkørselslinjer samt punktet hvor en stiplet bus-omkørsel rammer normalruten igen — en klynge af blåt L11-skilt + A39-trekant + gul tavle ved et kryds 50-150 m uden for et gråt/farvet arbejdsområde er KUN forvarsling, IKKE en O45-spærrebom.
   - FØLG ARBEJDSOMRÅDE-BÅND OG FARVEDE SPÆRRINGSLINJER: Hvis planen viser et gråt/sort-indrammet arbejdsområde, et farvet/skraveret bånd eller en sammenhængende rød spærringslinje langs en vej (også uden O45-ikoner), skal den spærrede strækning følge hele feltet/linjen trofast fra præcis dér hvor den starter (også forbi evt. sidevejskryds inde i feltet) til præcis dér hvor den slutter (stræk den ikke ud til et nærliggende kryds med hvidt mellemrum, og sæt aldrig startpunktet på den modsatte side af en krydsende hovedvej blot fordi vejnavnet står trykt dér).
   - O45-BOM SLÅR YDRE C21/C22-FORVARSLING: Når der på samme vej både står en fysisk rød/hvid O45-spærrebom og længere ude et fritstående C21/C22-skilt ("Indkørsel forbudt" / "Arbejdskørsel tilladt" / "Beboerkørsel tilladt"), slutter selve spærringen ved O45-bommen — træk den ikke videre ud til det ydre C21/C22-skilt.
   - O45-BOM MED "BEBOERKØRSEL TILLADT" SPÆRRER ALTID FOR GENNEMKØRSEL OG BUSSER: En fysisk rød/hvid O45-spærrebom — også når undertavlen siger "Spærret for gennemkørsel" eller "Beboerkørsel tilladt" — spærrer ALTID vejen for gennemkørende trafik og busser og SKAL medtages. Det er KUN fritstående C21/C22- eller L11-skilte UDEN O45-bom længere ude ad vejen, der er forvarsling.
   - SAMMENHÆNGENDE SPÆRRET STRÆKNING MELLEM O45-BOMME: Når der står O45-bomme i hver ende af den samme vej (fx 300-2500 m fra hinanden uden farvet streg imellem), eller omkring et sammenhængende kvarter, er HELE vejstrækningen mellem bommene spærret og SKAL forbindes som ét sammenhængende segment — tegn aldrig løse stumper ved hver bom med et åbent hul i midten.
   - FLERE SEPARATE O45-PAR / DELETAPER PÅ SAMME VEJ: Når en skilteplan viser flere tydeligt adskilte spærrezoner/deletaper på samme gade (hver med sit eget par fysiske O45-spærrebomme og synligt åbent vejrum eller åbent kryds imellem), skal HVER separat spærrezone returneres som sit eget segment i "closedSegments" — udelad aldrig den ene zone.
3. Tjek om HELE den spærrede strækning — både samtlige fysiske O45-bomme OG begge ender af en evt. rød/farvet spærringslinje/arbejdsområde (IKKE gule omkørselsskilte eller omkørselslinjer) — ligger synligt inden for OpenStreetMap-kortet:
   - Hvis en fysisk O45-bom ELLER en ende af en rød/farvet spærringslinje ligger uden for eller helt ude ved kanten af OpenStreetMap-kortet, sæt "needsWiderMap": true og "shiftDirection" ("north"|"south"|"east"|"west"|"northeast"|"northwest"|"southeast"|"southwest"); ellers sæt "needsWiderMap": false og "shiftDirection": null.
4. Match hver fysisk spærring nøjagtigt over på OpenStreetMap-kortet (sammenlign husnumre, bygninger, rundkørsler, sideveje og krydsnumre) og angiv dens (x, y) i 0..1000 i "o45Markers" (ved farvede spærringslinjer uden O45-ikoner angives linjens start- og slutpunkt i "o45Markers").
5. Angiv alle fysisk SPÆRREDE vejstrækninger i "closedSegments":
   - INGEN FALSKE BAGVEJS-LØKKER: Forbind aldrig to sidevejs-spærringer ad en parallel bagvej, medmindre selve bagvejen også er fysisk spærret. Forbind i stedet den spærrede hovedgade hele vejen mellem dens yderste spærringer (uden at splitte hovedgaden op omkring en spærret rundkørsel midt på strækningen).
   - GENNEMGÅENDE HOVEDGADE FORBI SPÆRRET KRYDS: Hvis en spærret hovedgade fortsætter forbi et spærret kryds hen til en O45-bom på den anden side af krydset (fx 30-100 m længere ude), må hovedgaden IKKE stoppe ved krydsets #-knude — sæt i stedet den ende til null og angiv den præcise [x, y]-position ved selve den yderste O45-bom i "points".
   - SKARPE KNÆK / SVING: Hvis en spærret strækning har et skarpt sving eller skifter retning undervejs, angiv 3-6 koordinatpunkter i "points" (start, hvert skarpt knæk/sving, slut), så hele forløbet følges korrekt.
   - "startNode" OG "endNode": Brug KUN et kryds-ID (#), hvis spærringens ende faktisk ligger lige ved dét kryds (inden for ~25 m). Hvis en spærrebom eller en rød spærringslinje ender midt på en vej mellem to kryds (fx etape-afspærring ud for et husnummer eller ved en kommunegrænse), sæt den ende til null og angiv dens præcise [x, y] i "points" (stræk aldrig stregen ud til et kryds hvor der kun er blind vej).
   - ÅBENT VS. LUKKET KRYDS: Sæt "startOpen": true (eller "endOpen": true), når selve krydset/rundkørslen i den ende er ÅBENT for krydsende trafik/omkørsel; sæt false når selve krydset er fysisk spærret.
   - SIDEVEJE:
     * Står en O45-bom et stykke inde ad en sidevej til en spærret hovedgade, forbindes sidevejsstykket sammenhængende ind mod hovedgaden ("startNode" ved sidevejskrydset, "endNode" ved hovedgadekrydset med "endOpen": false).
     * Står en O45-bom blot lige ved indkørslen (0-12 m) fra en åben sidevej ind i en allerede spærret hovedgade/rundkørsel, skal der IKKE tegnes en lang arm ud ad den åbne sidevej.
     * For en kort blind sidegren (15-40 m fra et kryds): sæt "startNode", "endNode": null, eksakt "roadName" fra OpenStreetMap-kortet, kompasretning "direction", "metersFromNode" og "points".${hintLine}

Svar KUN med ren JSON:
{
  "mapMatches": true,
  "needsWiderMap": false,
  "shiftDirection": null,
  "o45Markers": [{"label": "præcist vejnavn/kryds fra OpenStreetMap-kortet", "x": 500, "y": 500}],
  "closedSegments": [
    {
      "road": "vejnavn(e) fra OpenStreetMap-kortet",
      "roadName": "eksakt navn på sidegren hvis sidegren, ellers tom streng",
      "startNode": null,
      "startOpen": false,
      "endNode": null,
      "endOpen": false,
      "direction": null,
      "metersFromNode": null,
      "points": [[x1, y1], [x2, y2]]
    }
  ],
  "notes": "kort forklaring af det visuelle match"
}`;
}

const modelsCacheByKey = new Map();
const unavailableByKey = new Map();

function getUnavailableSet(key) {
  let set = unavailableByKey.get(key);
  if (!set) {
    set = new Set();
    unavailableByKey.set(key, set);
  }
  return set;
}

function parseGeminiVersion(name) {
  const s = String(name || '');
  const m = s.match(/gemini-(\d+(?:\.\d+)?)/i);
  if (m) return parseFloat(m[1]);
  if (/latest/i.test(s)) return 2.99;
  return 0;
}

export async function listGeminiModels(apiKey, tier = 'pro') {
  const key = String(apiKey || '').trim();
  const unavailableModels = getUnavailableSet(key);
  const proFallback = ['gemini-pro-latest', 'gemini-flash-latest', 'gemini-3.5-flash-lite'];
  const flashFallback = ['gemini-flash-latest', 'gemini-3.5-flash-lite', 'gemini-pro-latest'];
  const fallback = tier === 'flash' ? flashFallback : proFallback;

  let cachedAllModels = modelsCacheByKey.get(key) || null;
  if (!cachedAllModels && key) {
    try {
      const resp = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(key)}`
      );
      if (resp.ok) {
        const data = await resp.json();
        cachedAllModels = (data.models || [])
          .filter(
            (m) =>
              Array.isArray(m.supportedGenerationMethods) &&
              m.supportedGenerationMethods.includes('generateContent') &&
              /gemini/i.test(m.name) &&
              !/image|tts|audio|live|omni|embedding|aqa|robotics|computer-use|vision|customtools/i.test(m.name)
          )
          .map((m) => m.name.replace(/^models\//, ''));
        modelsCacheByKey.set(key, cachedAllModels);
      }
    } catch {}
  }

  const all = Array.isArray(cachedAllModels) && cachedAllModels.length
    ? cachedAllModels.filter((n) => !unavailableModels.has(n))
    : [];
  const modern = all.filter((n) => parseGeminiVersion(n) >= 2.5);
  const pool = modern.length ? modern : all;
  const sortModels = (list) =>
    [...list].sort((a, b) => {
      const vDiff = parseGeminiVersion(b) - parseGeminiVersion(a);
      if (vDiff !== 0) return vDiff;
      const rank = (s) => (/lite/i.test(s) ? 3 : /preview|exp/i.test(s) ? 2 : /latest/i.test(s) ? 1 : 0);
      const rDiff = rank(a) - rank(b);
      return rDiff !== 0 ? rDiff : b.localeCompare(a);
    });

  const proList = sortModels(pool.filter((n) => /\bpro\b|-pro/i.test(n) && !/flash/i.test(n)));
  const flashList = sortModels(pool.filter((n) => /flash/i.test(n) && !/thinking/i.test(n)));

  if (pool.length) {
    const ordered =
      tier === 'flash'
        ? [...new Set([...flashList, ...proList])]
        : [...new Set([...proList, ...flashList])];
    if (ordered.length) return ordered;
  }
  return fallback.filter((n) => !unavailableModels.has(n));
}

export async function listGeminiFlashModels(apiKey) {
  return listGeminiModels(apiKey, 'flash');
}

const DKK_PER_USD = 6.9;

export function estimateGeminiCostUsd(model, promptTokens = 0, outputTokens = 0) {
  const name = String(model || '').toLowerCase();
  const p = Math.max(0, Number(promptTokens) || 0);
  const o = Math.max(0, Number(outputTokens) || 0);
  let inPerM = 0.5;
  let outPerM = 3.0;
  if (/\bpro\b|-pro/.test(name) && !name.includes('flash')) {
    const longCtx = p > 200000;
    inPerM = longCtx ? 4.0 : 2.0;
    outPerM = longCtx ? 18.0 : 12.0;
  } else if (name.includes('lite')) {
    inPerM = 0.1;
    outPerM = 0.4;
  } else if (name.includes('flash')) {
    inPerM = 0.5;
    outPerM = 3.0;
  }
  return (p * inPerM + o * outPerM) / 1_000_000;
}

export function formatUsageSummary(usages) {
  const list = (Array.isArray(usages) ? usages : []).filter(Boolean);
  if (!list.length) return '';
  let totalIn = 0;
  let totalOut = 0;
  let totalThoughts = 0;
  let totalUsd = 0;
  let allFree = true;
  for (const u of list) {
    totalIn += Number(u.promptTokens) || 0;
    totalOut += Number(u.outputTokens) || 0;
    totalThoughts += Number(u.thoughtsTokens) || 0;
    if (!u.isFreeFallback) {
      allFree = false;
      totalUsd += Number(u.costUsd) || 0;
    }
  }
  if (!totalIn && !totalOut) return '';
  const fmtInt = (n) => Math.round(n).toLocaleString('da-DK');
  const thoughtPart = totalThoughts > 0 ? ` inkl. ${fmtInt(totalThoughts)} tænke` : '';
  const tokenPart = `${fmtInt(totalIn)} ind · ${fmtInt(totalOut)} ud${thoughtPart}`;
  if (allFree) {
    return `0 kr. (gratis backup-nøgle · ${tokenPart})`;
  }
  const dkk = totalUsd * DKK_PER_USD;
  const priceText =
    dkk < 0.01
      ? '< 1 øre'
      : dkk < 1
        ? `ca. ${Math.round(dkk * 100)} øre`
        : `ca. ${dkk.toFixed(2).replace('.', ',')} kr.`;
  return `${priceText} (${tokenPart})`;
}

function extractUsage(data, model) {
  const u = data?.usageMetadata;
  if (!u || typeof u !== 'object') return null;
  const promptTokens = Number(u.promptTokenCount) || 0;
  const candidatesTokens = Number(u.candidatesTokenCount) || 0;
  const thoughtsTokens = Number(u.thoughtsTokenCount) || 0;
  const totalTokens = Number(u.totalTokenCount) || promptTokens + candidatesTokens + thoughtsTokens;
  const outputTokens = Math.max(candidatesTokens + thoughtsTokens, Math.max(0, totalTokens - promptTokens));
  return {
    model,
    promptTokens,
    outputTokens,
    thoughtsTokens,
    totalTokens,
    costUsd: estimateGeminiCostUsd(model, promptTokens, outputTokens),
    isFreeFallback: false,
  };
}

function parseJsonResponseText(rawText) {
  const cleaned = String(rawText || '{}')
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();
  return JSON.parse(cleaned || '{}');
}

async function runGeminiAttemptLoop({
  key,
  parts,
  tier,
  onProgress,
  timeoutMs,
  maxModels,
  progressSuffix = '',
}) {
  const unavailableModels = getUnavailableSet(key);
  const effectiveTimeout = timeoutMs || (tier === 'pro' ? 120000 : 45000);
  const bodyStr = JSON.stringify({
    contents: [{ parts }],
    generationConfig: { responseMimeType: 'application/json', temperature: 0 },
  });

  const models = await listGeminiModels(key, tier);
  const attempts = [];
  let realAttempts = 0;
  let sawPaymentOrQuota = false;
  let skipProAfter402 = false;

  for (const model of models) {
    if (unavailableModels.has(model)) continue;
    const isProModel = /\bpro\b|-pro/i.test(model) && !/flash/i.test(model);
    if (skipProAfter402 && isProModel) continue;
    if (realAttempts >= maxModels) break;
    if (onProgress) onProgress(`${model}${progressSuffix}`);
    let resp;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), effectiveTimeout);
    try {
      resp = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: bodyStr,
          signal: controller.signal,
        }
      );
    } catch (err) {
      realAttempts++;
      const msg =
        err.name === 'AbortError'
          ? `Timeout efter ${Math.round(effectiveTimeout / 1000)}s`
          : err.message;
      attempts.push(`${model}: ${msg}`);
      continue;
    } finally {
      clearTimeout(timer);
    }
    if (resp.ok) {
      try {
        const data = await resp.json();
        const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
        const parsed = parseJsonResponseText(rawText);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          parsed._model = model;
          parsed._fellBack = tier === 'pro' && !isProModel;
          const usage = extractUsage(data, model);
          if (usage) parsed._usage = usage;
        }
        return { ok: true, parsed };
      } catch (parseErr) {
        realAttempts++;
        attempts.push(`${model}: ugyldigt JSON-svar (${parseErr.message})`);
        continue;
      }
    }
    let errMsg = '';
    try {
      const errData = await resp.json();
      if (errData?.error?.message) errMsg = errData.error.message;
    } catch {}
    const detail = `HTTP ${resp.status} (${model})${errMsg ? `: ${errMsg}` : ''}`;
    if (resp.status === 404) {
      unavailableModels.add(model);
      attempts.push(`${model}: HTTP 404 (ikke tilgængelig)`);
      continue;
    }
    if (resp.status === 402) {
      sawPaymentOrQuota = true;
      realAttempts++;
      attempts.push(`${model}: HTTP 402${errMsg ? ` (${errMsg.slice(0, 140)})` : ' (manglende kredit)'}`);
      if (isProModel) {
        // Pro failed due to depleted credits — skip remaining Pro models and test if a Flash model works
        skipProAfter402 = true;
        continue;
      }
      // Flash also returned 402 -> whole project has no credits left
      break;
    }
    if (![429, 500, 503, 504].includes(resp.status)) {
      return { ok: false, fatal: true, error: detail, sawPaymentOrQuota };
    }
    if (resp.status === 429) sawPaymentOrQuota = true;
    realAttempts++;
    attempts.push(`${model}: HTTP ${resp.status}${errMsg ? ` (${errMsg.slice(0, 120)})` : ''}`);
  }

  const realErrs = attempts.filter((a) => !a.includes('HTTP 404'));
  const summary = (realErrs.length ? realErrs : attempts).slice(0, 4).join(' · ');
  return {
    ok: false,
    fatal: false,
    error: summary || 'Ingen tilgængelig Gemini-model fundet.',
    sawPaymentOrQuota,
  };
}

export async function callGeminiGenerate({
  apiKey,
  fallbackApiKey = '',
  parts,
  tier = 'pro',
  onProgress,
  timeoutMs,
  maxModels = 6,
}) {
  const key = String(apiKey || '').trim();
  const fbKey = String(fallbackApiKey || '').trim();
  if (!key && !fbKey) {
    throw new Error('Ingen Gemini API-nøgle angivet.');
  }

  // If only the free backup key is configured, run directly on it with Flash
  if (!key && fbKey) {
    const res = await runGeminiAttemptLoop({
      key: fbKey,
      parts,
      tier: 'flash',
      onProgress,
      timeoutMs,
      maxModels,
      progressSuffix: ' (gratis backup-nøgle)',
    });
    if (res.ok) {
      if (res.parsed && typeof res.parsed === 'object' && !Array.isArray(res.parsed)) {
        res.parsed._usedFallbackKey = true;
        res.parsed._fellBack = tier === 'pro';
        if (res.parsed._usage) {
          res.parsed._usage.isFreeFallback = true;
          res.parsed._usage.costUsd = 0;
        }
      }
      return res.parsed;
    }
    throw new Error(res.error);
  }

  const primary = await runGeminiAttemptLoop({
    key,
    parts,
    tier,
    onProgress,
    timeoutMs,
    maxModels,
  });
  if (primary.ok) return primary.parsed;

  // Automatic fallback to free-tier backup key on 402 (depleted credits) or 429 (quota/rate limit)
  if (primary.sawPaymentOrQuota && fbKey && fbKey !== key) {
    const backup = await runGeminiAttemptLoop({
      key: fbKey,
      parts,
      tier: 'flash',
      onProgress,
      timeoutMs: timeoutMs || 45000,
      maxModels,
      progressSuffix: ' (gratis backup-nøgle)',
    });
    if (backup.ok) {
      if (backup.parsed && typeof backup.parsed === 'object' && !Array.isArray(backup.parsed)) {
        backup.parsed._usedFallbackKey = true;
        backup.parsed._fellBack = true;
        if (backup.parsed._usage) {
          backup.parsed._usage.isFreeFallback = true;
          backup.parsed._usage.costUsd = 0;
        }
      }
      return backup.parsed;
    }
    throw new Error(`Primær nøgle fejlede (${primary.error}) · Gratis backup-nøgle fejlede (${backup.error})`);
  }

  throw new Error(primary.error);
}
