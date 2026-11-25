// Minimal .xlsx writer for the browser. No library: an .xlsx file is a zip of a few XML files.
//
//   Xlsx.build({ name, cols:[width], rows:[[cell]], merges:['A1:C1'], heights:{ rowIndex: points },
//                freeze:{ row, col }, filter:'A4:H4' }) -> Blob
//   cell = null | 'text' | number | { v, s, edge, link }
//     s    = a style name from STYLES below
//     edge = 'cat' (medium black bottom line) or 'res' (thin black bottom line), to close a block
//     link = https URL; the cell becomes a clickable hyperlink
//
// Files are stored uncompressed (zip method 0): simpler and always valid, and an audit sheet is small.
// Strings are written inline (t="inlineStr"), so no shared-strings table is needed.
// Rows have no fixed height: Excel sizes wrapped rows itself when it opens the file.
(function () {
  // ---- styles: name -> [font, fill, alignment]. Order here = index in cellXfs. ----
  // Colours follow the client workbook (dark header, grey blocks, amber/green/blue/dark red).
  const FONTS = {
    normal: '<font><sz val="10"/><name val="Calibri"/></font>',
    bold: '<font><b/><sz val="10"/><name val="Calibri"/></font>',
    white: '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>',
    title: '<font><b/><sz val="14"/><name val="Calibri"/></font>',
    muted: '<font><sz val="10"/><color rgb="FF595959"/><name val="Calibri"/></font>',
    red: '<font><sz val="10"/><color rgb="FF9C2A2A"/><name val="Calibri"/></font>',
    amber: '<font><sz val="10"/><color rgb="FF7F5F00"/><name val="Calibri"/></font>',
    green: '<font><sz val="10"/><color rgb="FF006100"/><name val="Calibri"/></font>',
    band: '<font><b/><sz val="11"/><name val="Calibri"/></font>',
    banner: '<font><b/><sz val="16"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>',
    param: '<font><b/><sz val="14"/><name val="Calibri"/></font>',
    link: '<font><u/><sz val="10"/><color rgb="FF0563C1"/><name val="Calibri"/></font>',
  };
  const FILLS = { none: null, header: 'FF242424', block: 'FFD9D9D9', fail: 'FFFDE2E2', review: 'FFFFF2CC', pass: 'FFE2EFDA',
    high: 'FF9C2A2A', medium: 'FFFFC000', low: 'FF4D93D9', band: 'FFFFFF00' };
  const STYLES = {
    default: ['normal', 'none', ''],
    title: ['title', 'none', ''],
    meta: ['muted', 'none', ''],
    header: ['white', 'header', 'center'],
    block: ['bold', 'block', 'center'],
    question: ['normal', 'none', 'top'],
    fail: ['red', 'fail', 'top'],
    error: ['red', 'fail', 'top'],
    review: ['amber', 'review', 'top'],
    pass: ['green', 'pass', 'top'],
    na: ['muted', 'none', 'top'],
    High: ['white', 'high', 'middle'],
    Medium: ['bold', 'medium', 'middle'],
    Low: ['white', 'low', 'middle'],
    None: ['muted', 'none', 'middle'],
    band: ['band', 'band', 'middle'],
    banner: ['banner', 'header', 'middle'],
    param: ['param', 'block', 'rotate'],
    link: ['link', 'none', 'top'],
  };
  const fontKeys = Object.keys(FONTS), fillKeys = Object.keys(FILLS), styleKeys = Object.keys(STYLES);
  const EDGES = ['cat', 'res']; // bottom lines: medium black, thin black
  const ALIGN = {
    '': '',
    center: '<alignment vertical="center" wrapText="1"/>',
    top: '<alignment vertical="top" wrapText="1"/>',
    middle: '<alignment horizontal="center" vertical="center"/>',
    rotate: '<alignment horizontal="center" vertical="center" textRotation="90" wrapText="1"/>', // text reads bottom to top
  };

  function stylesXml() {
    // Fill 0 and 1 are reserved by Excel (none, gray125).
    const fills = ['<fill><patternFill patternType="none"/></fill>', '<fill><patternFill patternType="gray125"/></fill>',
      ...fillKeys.slice(1).map((k) => `<fill><patternFill patternType="solid"><fgColor rgb="${FILLS[k]}"/><bgColor indexed="64"/></patternFill></fill>`)];
    const fillId = (k) => (k === 'none' ? 0 : fillKeys.indexOf(k) + 1);
    // Every style once per EDGES entry: normal border, then a bottom line closing a block.
    // Index of a cell's style = style position + edge position * styleKeys.length.
    const xf = (k, edge) => {
      const [font, fill, align] = STYLES[k];
      // borders: 0 none, 1 thin grey, then one per EDGES entry
      const border = edge ? EDGES.indexOf(edge) + 2 : k === 'title' || k === 'meta' || k === 'default' ? 0 : 1;
      return `<xf numFmtId="0" fontId="${fontKeys.indexOf(font)}" fillId="${fillId(fill)}" borderId="${border}" xfId="0"` +
        ` applyFont="1" applyFill="1" applyBorder="1"${align ? ' applyAlignment="1">' + ALIGN[align] + '</xf>' : '/>'}`;
    };
    const xfs = [null, ...EDGES].flatMap((edge) => styleKeys.map((k) => xf(k, edge)));
    const side = (s, w = 'thin', c = 'FFBFBFBF') => `<${s} style="${w}"><color rgb="${c}"/></${s}>`;
    const box = (bottom) => side('left') + side('right') + side('top') + bottom + '<diagonal/>';
    const borders = ['<left/><right/><top/><bottom/><diagonal/>', box(side('bottom')),
      box(side('bottom', 'medium', 'FF000000')), // edge "cat": end of a category
      box(side('bottom', 'thin', 'FF000000'))];   // edge "res": end of a resource block
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
      '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
      `<fonts count="${fontKeys.length}">${fontKeys.map((k) => FONTS[k]).join('')}</fonts>` +
      `<fills count="${fills.length}">${fills.join('')}</fills>` +
      `<borders count="${borders.length}">${borders.map((b) => `<border>${b}</border>`).join('')}</borders>` +
      '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
      `<cellXfs count="${xfs.length}">${xfs.join('')}</cellXfs>` +
      '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
  }

  // ---- sheet ----
  const col = (n) => { let s = ''; for (n++; n; n = Math.floor((n - 1) / 26)) s = String.fromCharCode(65 + ((n - 1) % 26)) + s; return s; };
  // XML-safe text: escape, drop control characters XML forbids, respect Excel's 32767-character cell limit.
  const xml = (s) => String(s).slice(0, 32000).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
    .replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  function cellXml(c, ref, links) {
    if (c == null) return '';
    const v = typeof c === 'object' ? c.v : c;
    const o = typeof c === 'object' ? c : {};
    const edge = EDGES.indexOf(o.edge) + 1; // 0 = no closing line
    const s = o.s || edge ? ` s="${Math.max(0, styleKeys.indexOf(o.s || 'default')) + edge * styleKeys.length}"` : '';
    if (o.link && /^https:\/\//.test(o.link)) links.push({ ref, url: o.link });
    if (v == null || v === '') return s ? `<c r="${ref}"${s}/>` : '';
    if (typeof v === 'number') return `<c r="${ref}"${s}><v>${v}</v></c>`;
    return `<c r="${ref}"${s} t="inlineStr"><is><t xml:space="preserve">${xml(v)}</t></is></c>`;
  }

  function sheetXml(sh) {
    const pane = sh.freeze ? `<sheetViews><sheetView workbookViewId="0"><pane xSplit="${sh.freeze.col}" ySplit="${sh.freeze.row}" ` +
      `topLeftCell="${col(sh.freeze.col)}${sh.freeze.row + 1}" activePane="bottomRight" state="frozen"/></sheetView></sheetViews>`
      : '<sheetViews><sheetView workbookViewId="0"/></sheetViews>';
    const cols = sh.cols.length ? `<cols>${sh.cols.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join('')}</cols>` : '';
    const links = sh.links; // filled while writing cells
    const ht = (i) => (sh.heights[i] ? ` ht="${sh.heights[i]}" customHeight="1"` : '');
    const rows = sh.rows.map((r, i) => `<row r="${i + 1}"${ht(i)}>${r.map((c, j) => cellXml(c, col(j) + (i + 1), links)).join('')}</row>`).join('');
    const merges = sh.merges.length ? `<mergeCells count="${sh.merges.length}">${sh.merges.map((m) => `<mergeCell ref="${m}"/>`).join('')}</mergeCells>` : '';
    const hyper = links.length ? `<hyperlinks>${links.map((l, i) => `<hyperlink ref="${l.ref}" r:id="rId${i + 1}"/>`).join('')}</hyperlinks>` : '';
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
      '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
      '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>' + // print: fit all columns on the page width
      pane + '<sheetFormatPr defaultRowHeight="15"/>' + cols + `<sheetData>${rows}</sheetData>` +
      (sh.filter ? `<autoFilter ref="${sh.filter}"/>` : '') + merges + hyper +
      '<pageMargins left="0.5" right="0.5" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>' +
      '<pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>';
  }

  function workbookFiles(sh) {
    const name = xml(String(sh.name || 'Audit').replace(/[\\/?*[\]:]/g, ' ').slice(0, 31));
    const sheet = sheetXml(sh); // first, so sh.links is filled
    const files = {
      '[Content_Types].xml': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
      '_rels/.rels': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
      'xl/workbook.xml': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
        `<sheets><sheet name="${name}" sheetId="1" r:id="rId1"/></sheets>` +
        // The autofilter needs this hidden defined name, or Excel reports the file as damaged.
        (sh.filter ? `<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">'${name.replace(/'/g, "''")}'!${sh.filter.replace(/([A-Z]+)(\d+)/g, '$$$1$$$2')}</definedName></definedNames>` : '') +
        '</workbook>',
      'xl/_rels/workbook.xml.rels': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
      'xl/styles.xml': stylesXml(),
      'xl/worksheets/sheet1.xml': sheet,
    };
    // Links point outside the file, so each one is a relationship of the sheet.
    if (sh.links.length) files['xl/worksheets/_rels/sheet1.xml.rels'] = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      sh.links.map((l, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="${xml(l.url)}" TargetMode="External"/>`).join('') +
      '</Relationships>';
    return files;
  }

  // ---- zip (stored, no compression) ----
  const CRC = new Uint32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc32 = (b) => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

  // Returns the zip as one Uint8Array (works in the browser and in Node, for checking).
  function zip(files) {
    const enc = new TextEncoder(), parts = [], central = [];
    let offset = 0;
    const DOS_DATE = (2026 - 1980) << 9 | 1 << 5 | 1; // fixed date; Excel does not care
    for (const [name, text] of Object.entries(files)) {
      const n = enc.encode(name), d = enc.encode(text), crc = crc32(d);
      const head = new DataView(new ArrayBuffer(30));
      head.setUint32(0, 0x04034b50, true); head.setUint16(4, 20, true); head.setUint16(6, 0x0800, true); // UTF-8 names
      head.setUint16(8, 0, true); head.setUint16(10, 0, true); head.setUint16(12, DOS_DATE, true);
      head.setUint32(14, crc, true); head.setUint32(18, d.length, true); head.setUint32(22, d.length, true);
      head.setUint16(26, n.length, true); head.setUint16(28, 0, true);
      parts.push(new Uint8Array(head.buffer), n, d);
      const cd = new DataView(new ArrayBuffer(46));
      cd.setUint32(0, 0x02014b50, true); cd.setUint16(4, 20, true); cd.setUint16(6, 20, true); cd.setUint16(8, 0x0800, true);
      cd.setUint16(10, 0, true); cd.setUint16(12, 0, true); cd.setUint16(14, DOS_DATE, true);
      cd.setUint32(16, crc, true); cd.setUint32(20, d.length, true); cd.setUint32(24, d.length, true);
      cd.setUint16(28, n.length, true); cd.setUint32(42, offset, true);
      central.push(new Uint8Array(cd.buffer), n);
      offset += 30 + n.length + d.length;
    }
    const size = central.reduce((a, p) => a + p.length, 0), count = Object.keys(files).length;
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); end.setUint16(8, count, true); end.setUint16(10, count, true);
    end.setUint32(12, size, true); end.setUint32(16, offset, true);
    const all = [...parts, ...central, new Uint8Array(end.buffer)];
    const out = new Uint8Array(all.reduce((a, p) => a + p.length, 0));
    let at = 0;
    for (const p of all) { out.set(p, at); at += p.length; }
    return out;
  }

  const MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
  const bytes = (sheet) => zip(workbookFiles({ cols: [], rows: [], merges: [], heights: {}, ...sheet, links: [] }));
  const build = (sheet) => new Blob([bytes(sheet)], { type: MIME });
  const api = { build, bytes, col };
  if (typeof module !== 'undefined') module.exports = api; else window.Xlsx = api;
})();
