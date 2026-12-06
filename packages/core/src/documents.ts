import { inflateRawSync, inflateSync } from "node:zlib";

export type SupportedDocumentExt = ".pdf" | ".docx" | ".xlsx" | ".pptx";

export interface ExtractedDocument {
  text: string;
  format: "pdf" | "docx" | "xlsx" | "pptx";
  units: number;
  warning?: string;
}

export function detectDocumentExtension(filePath: string): SupportedDocumentExt | null {
  const lower = filePath.trim().toLowerCase();
  if (lower.endsWith(".pdf")) return ".pdf";
  if (lower.endsWith(".docx")) return ".docx";
  if (lower.endsWith(".xlsx")) return ".xlsx";
  if (lower.endsWith(".pptx")) return ".pptx";
  return null;
}

const MAX_ZIP_ENTRIES = 1024;

function decodeXmlEntities(raw: string): string {
  return raw.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (full, ent: string) => {
    if (ent === "amp") return "&";
    if (ent === "lt") return "<";
    if (ent === "gt") return ">";
    if (ent === "quot") return '"';
    if (ent === "apos") return "'";
    if (ent.startsWith("#x")) {
      const code = Number.parseInt(ent.slice(2), 16);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : full;
    }
    if (ent.startsWith("#")) {
      const code = Number.parseInt(ent.slice(1), 10);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : full;
    }
    return full;
  });
}

/** Minimal PKZIP Central Directory reader with strict entry & uncompressed-byte limits against zip bombs. */
function readZipEntries(buf: Buffer, maxTotalUncompressedBytes: number): Map<string, Buffer> {
  if (buf.length < 22 || buf.readUInt32LE(0) !== 0x04034b50) {
    throw new Error("Invalid Office Open XML archive (missing PKZIP header).");
  }

  // Locate End of Central Directory (0x06054b50) within the last 65 KB.
  const minSearch = Math.max(0, buf.length - 65_557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minSearch; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error("Corrupt Office Open XML archive (missing central directory).");
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`Archive contains too many entries (${totalEntries} > ${MAX_ZIP_ENTRIES}).`);
  }
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const files = new Map<string, Buffer>();
  let totalUncompressed = 0;
  let ptr = cdOffset;

  for (let idx = 0; idx < totalEntries && ptr + 46 <= buf.length; idx++) {
    if (buf.readUInt32LE(ptr) !== 0x02014b50) break;
    const method = buf.readUInt16LE(ptr + 10);
    const compSize = buf.readUInt32LE(ptr + 20);
    const uncompSize = buf.readUInt32LE(ptr + 24);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);
    const localHeaderOffset = buf.readUInt32LE(ptr + 42);

    const name = buf.subarray(ptr + 46, ptr + 46 + nameLen).toString("utf8");
    ptr += 46 + nameLen + extraLen + commentLen;

    // Only decompress XML/rels entries needed for DOCX and XLSX text extraction.
    if (!/\.(?:xml|rels)$/i.test(name)) continue;

    if (uncompSize > maxTotalUncompressedBytes || totalUncompressed + uncompSize > maxTotalUncompressedBytes) {
      throw new Error("Document uncompressed XML exceeds maximum allowed size.");
    }
    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Corrupt local header for "${name}".`);
    }

    const lNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > buf.length) {
      throw new Error(`Truncated archive entry "${name}".`);
    }

    const rawSlice = buf.subarray(dataStart, dataEnd);
    const remainingBudget = maxTotalUncompressedBytes - totalUncompressed;
    let outBuf: Buffer;
    if (method === 0) {
      outBuf = rawSlice;
    } else if (method === 8) {
      outBuf = inflateRawSync(rawSlice, { maxOutputLength: remainingBudget });
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} in "${name}".`);
    }

    totalUncompressed += outBuf.length;
    files.set(name, outBuf);
  }

  return files;
}

function extractWordXmlText(xml: string): string {
  const withBreaks = xml
    .replace(/<w:tab\b[^>]*\/>/g, "\t")
    .replace(/<w:(?:br|cr)\b[^>]*\/>/g, "\n")
    .replace(/<\/w:tc>/g, "\t")
    .replace(/<\/w:(?:p|tr)>/g, "\n")
    .replace(/<[^>]+>/g, "");
  return decodeXmlEntities(withBreaks)
    .replace(/\t+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function extractDocx(buf: Buffer, maxUncompressedBytes: number): ExtractedDocument {
  const entries = readZipEntries(buf, maxUncompressedBytes);
  const docXml = entries.get("word/document.xml");
  if (!docXml) {
    throw new Error("Invalid DOCX file (word/document.xml not found).");
  }

  const orderedNames = [...entries.keys()].filter(
    (k) =>
      /^word\/header\d*\.xml$/i.test(k) ||
      k === "word/document.xml" ||
      k === "word/footnotes.xml" ||
      k === "word/endnotes.xml" ||
      k === "word/comments.xml" ||
      k === "word/commentsExtended.xml" ||
      /^word\/footer\d*\.xml$/i.test(k),
  );
  orderedNames.sort((a, b) => {
    const rank = (n: string) =>
      n.startsWith("word/header")
        ? 0
        : n === "word/document.xml"
          ? 1
          : n.startsWith("word/f") && !n.startsWith("word/footer")
            ? 2
            : n.startsWith("word/comments")
              ? 3
              : 4;
    return rank(a) - rank(b) || a.localeCompare(b);
  });

  const sections: string[] = [];
  for (const name of orderedNames) {
    const part = extractWordXmlText(entries.get(name)!.toString("utf8"));
    if (part) sections.push(part);
  }

  return {
    text: sections.join("\n\n"),
    format: "docx",
    units: sections.length || 1,
  };
}

function colLettersToIndex(col: string): number {
  let idx = 0;
  for (let i = 0; i < col.length; i++) {
    idx = idx * 26 + (col.charCodeAt(i) - 64);
  }
  return Math.max(0, idx - 1);
}

function extractXlsx(buf: Buffer, maxUncompressedBytes: number): ExtractedDocument {
  const entries = readZipEntries(buf, maxUncompressedBytes);

  // 1. Shared string table
  const sharedStrings: string[] = [];
  const sstBuf = entries.get("xl/sharedStrings.xml");
  if (sstBuf) {
    const sstXml = sstBuf.toString("utf8");
    for (const siMatch of sstXml.matchAll(/<si\b[^>]*>([\s\S]*?)<\/si>/g)) {
      const parts: string[] = [];
      for (const tMatch of siMatch[1]!.matchAll(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g)) {
        parts.push(decodeXmlEntities(tMatch[1]!));
      }
      sharedStrings.push(parts.join(""));
    }
  }

  // 2. Map relationship IDs -> worksheet paths
  const relMap = new Map<string, string>();
  const relsBuf = entries.get("xl/_rels/workbook.xml.rels");
  if (relsBuf) {
    const relsXml = relsBuf.toString("utf8");
    for (const m of relsXml.matchAll(/<Relationship\b([^>]+?)\/?>/g)) {
      const attrs = m[1]!;
      const id = /\bId="([^"]+)"/.exec(attrs)?.[1];
      const target = /\bTarget="([^"]+)"/.exec(attrs)?.[1];
      if (id && target) {
        const cleanTarget = target.replace(/^\/+/, "");
        relMap.set(id, cleanTarget.startsWith("xl/") ? cleanTarget : `xl/${cleanTarget}`);
      }
    }
  }

  // 3. Ordered sheets from workbook.xml (fallback to sorted xl/worksheets/sheet*.xml)
  const sheets: Array<{ name: string; path: string }> = [];
  const wbBuf = entries.get("xl/workbook.xml");
  if (wbBuf) {
    const wbXml = wbBuf.toString("utf8");
    let idx = 1;
    for (const m of wbXml.matchAll(/<sheet\b([^>]+?)\/?>/g)) {
      const attrs = m[1]!;
      const name = decodeXmlEntities(/\bname="([^"]+)"/.exec(attrs)?.[1] ?? `Sheet${idx}`);
      const rId = /\br:id="([^"]+)"/.exec(attrs)?.[1];
      const mapped = (rId ? relMap.get(rId) : undefined) ?? `xl/worksheets/sheet${idx}.xml`;
      if (entries.has(mapped)) sheets.push({ name, path: mapped });
      idx += 1;
    }
  }
  if (sheets.length === 0) {
    const fallback = [...entries.keys()].filter((k) => /^xl\/worksheets\/sheet\d+\.xml$/i.test(k)).sort();
    fallback.forEach((p, i) => sheets.push({ name: `Sheet${i + 1}`, path: p }));
  }
  if (sheets.length === 0) {
    throw new Error("Invalid XLSX file (no worksheets found).");
  }

  const outSections: string[] = [];
  for (const sheet of sheets) {
    const xml = entries.get(sheet.path)!.toString("utf8");
    const rowsOut: string[] = [];
    for (const rowMatch of xml.matchAll(/<row\b[^>]*>([\s\S]*?)<\/row>/g)) {
      const cells: string[] = [];
      let nextCol = 0;
      for (const cMatch of rowMatch[1]!.matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
        const attrs = cMatch[1]!;
        const inner = cMatch[2] ?? "";
        const ref = /\br="([A-Z]+)\d+"/.exec(attrs)?.[1];
        const colIdx = ref ? colLettersToIndex(ref) : nextCol;
        while (cells.length < colIdx) cells.push("");
        nextCol = colIdx + 1;

        const cellType = /\bt="([^"]+)"/.exec(attrs)?.[1] ?? "";
        let val = "";
        if (cellType === "inlineStr") {
          const tParts: string[] = [];
          for (const tm of inner.matchAll(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g)) {
            tParts.push(decodeXmlEntities(tm[1]!));
          }
          val = tParts.join("");
        } else {
          const rawV = /<v(?:\s[^>]*)?>([\s\S]*?)<\/v>/.exec(inner)?.[1] ?? "";
          if (cellType === "s") {
            const sIdx = Number.parseInt(rawV.trim(), 10);
            val = Number.isFinite(sIdx) ? (sharedStrings[sIdx] ?? "") : "";
          } else if (cellType === "b") {
            val = rawV.trim() === "1" ? "TRUE" : rawV.trim() === "0" ? "FALSE" : rawV;
          } else {
            val = decodeXmlEntities(rawV);
          }
        }
        cells.push(val.replace(/\r?\n/g, " ").replace(/\t/g, " "));
      }
      if (cells.some((c) => c.length > 0)) {
        rowsOut.push(cells.join("\t"));
      }
    }
    if (rowsOut.length > 0) {
      outSections.push(`# Sheet: ${sheet.name}\n${rowsOut.join("\n")}`);
    }
  }

  // 4. Hidden Excel cell comments & threaded review comments
  const commentNames = [...entries.keys()]
    .filter((k) => /^xl\/(?:comments\d*|threadedComments\/threadedComment\d*)\.xml$/i.test(k))
    .sort();
  const commentLines: string[] = [];
  for (const cName of commentNames) {
    const cXml = entries.get(cName)!.toString("utf8");
    for (const tm of cXml.matchAll(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g)) {
      const decoded = decodeXmlEntities(tm[1]!).trim();
      if (decoded) commentLines.push(decoded);
    }
  }
  if (commentLines.length > 0) {
    outSections.push(`# Comments\n${commentLines.join("\n")}`);
  }

  return {
    text: outSections.join("\n\n"),
    format: "xlsx",
    units: sheets.length,
  };
}

function extractPptxParagraphs(xml: string): string {
  const paras: string[] = [];
  for (const pMatch of xml.matchAll(/<a:p\b[^>]*>([\s\S]*?)<\/a:p>/g)) {
    const inner = pMatch[1]!.replace(/<a:br\b[^>]*\/>/g, "\n");
    const runs: string[] = [];
    for (const tMatch of inner.matchAll(/<a:t(?:\s[^>]*)?>([\s\S]*?)<\/a:t>/g)) {
      runs.push(decodeXmlEntities(tMatch[1]!));
    }
    const line = runs.join("").trim();
    if (line) paras.push(line);
  }
  return paras.join("\n");
}

function extractPptx(buf: Buffer, maxUncompressedBytes: number): ExtractedDocument {
  const entries = readZipEntries(buf, maxUncompressedBytes);
  const slideEntries = [...entries.keys()]
    .map((k) => {
      const m = /^ppt\/slides\/slide(\d+)\.xml$/i.exec(k);
      return m ? { num: Number.parseInt(m[1]!, 10), path: k } : null;
    })
    .filter((x): x is { num: number; path: string } => x !== null)
    .sort((a, b) => a.num - b.num);

  if (slideEntries.length === 0) {
    throw new Error("Invalid PPTX file (no slides found in ppt/slides/).");
  }

  const sections: string[] = [];
  for (const slide of slideEntries) {
    const slideText = extractPptxParagraphs(entries.get(slide.path)!.toString("utf8"));
    const notesKey = `ppt/notesSlides/notesSlide${slide.num}.xml`;
    const notesBuf = entries.get(notesKey);
    const notesText = notesBuf ? extractPptxParagraphs(notesBuf.toString("utf8")) : "";
    const combined = [slideText, notesText ? `[Notes]\n${notesText}` : ""].filter(Boolean).join("\n");
    if (combined) {
      sections.push(`# Slide ${slide.num}\n${combined}`);
    }
  }

  return {
    text: sections.join("\n\n"),
    format: "pptx",
    units: slideEntries.length,
  };
}

function decodePdfLiteral(inner: string): string {
  let bytes: number[] = [];
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch !== "\\") {
      bytes.push(inner.charCodeAt(i) & 0xff);
      continue;
    }
    const next = inner[++i];
    if (next === undefined) break;
    if (next === "n") bytes.push(10);
    else if (next === "r") bytes.push(13);
    else if (next === "t") bytes.push(9);
    else if (next === "b") bytes.push(8);
    else if (next === "f") bytes.push(12);
    else if (next === "\r") {
      if (inner[i + 1] === "\n") i += 1;
    } else if (next === "\n") {
      /* line continuation */
    } else if (next >= "0" && next <= "7") {
      let oct = next;
      if (inner[i + 1] && inner[i + 1]! >= "0" && inner[i + 1]! <= "7") oct += inner[++i];
      if (inner[i + 1] && inner[i + 1]! >= "0" && inner[i + 1]! <= "7") oct += inner[++i];
      bytes.push(Number.parseInt(oct, 8) & 0xff);
    } else {
      bytes.push(next.charCodeAt(0) & 0xff);
    }
  }

  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = "";
    for (let j = 2; j + 1 < bytes.length; j += 2) {
      out += String.fromCharCode((bytes[j]! << 8) | bytes[j + 1]!);
    }
    return out;
  }
  return Buffer.from(bytes).toString("latin1");
}

function hexToUtf16OrLatin(hexClean: string): string {
  if (hexClean.length % 2 === 1) hexClean += "0";
  const buf = Buffer.from(hexClean, "hex");
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    let out = "";
    for (let i = 2; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i]! << 8) | buf[i + 1]!);
    }
    return out;
  }
  if (buf.length >= 2 && buf.length % 2 === 0) {
    let out = "";
    for (let i = 0; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i]! << 8) | buf[i + 1]!);
    }
    return out;
  }
  return buf.toString("latin1");
}

function parseToUnicodeCmap(streamText: string, cmap: Map<string, string>): void {
  for (const bf of streamText.matchAll(/beginbfchar([\s\S]*?)endbfchar/g)) {
    for (const pair of bf[1]!.matchAll(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g)) {
      cmap.set(pair[1]!.toUpperCase(), hexToUtf16OrLatin(pair[2]!));
    }
  }
  for (const br of streamText.matchAll(/beginbfrange([\s\S]*?)endbfrange/g)) {
    for (const rng of br[1]!.matchAll(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g)) {
      const start = Number.parseInt(rng[1]!, 16);
      const end = Number.parseInt(rng[2]!, 16);
      let dst = Number.parseInt(rng[3]!, 16);
      const width = rng[1]!.length;
      if (!Number.isFinite(start) || !Number.isFinite(end) || end - start > 1024) continue;
      for (let code = start; code <= end; code++, dst++) {
        const key = code.toString(16).toUpperCase().padStart(width, "0");
        cmap.set(key, String.fromCodePoint(dst));
      }
    }
  }
}

function decodePdfHex(hexRaw: string, cmap: Map<string, string>): string {
  const clean = hexRaw.replace(/\s+/g, "").toUpperCase();
  if (!clean) return "";
  const padded = clean.length % 2 === 1 ? clean + "0" : clean;
  if (padded.startsWith("FEFF") && padded.length >= 8) {
    return hexToUtf16OrLatin(padded);
  }
  if (cmap.size > 0) {
    // Try 4-hex-digit (2-byte CID) lookup if present, else 2-hex-digit (1-byte glyph) lookup.
    const has4 = [...cmap.keys()].some((k) => k.length === 4);
    if (has4 && padded.length % 4 === 0) {
      let mapped = "";
      let matchedAny = false;
      for (let i = 0; i < padded.length; i += 4) {
        const chunk = padded.slice(i, i + 4);
        const hit = cmap.get(chunk);
        if (hit !== undefined) {
          mapped += hit;
          matchedAny = true;
        } else {
          mapped += String.fromCharCode(Number.parseInt(chunk, 16));
        }
      }
      if (matchedAny) return mapped;
    }
    let mapped2 = "";
    let matched2 = false;
    for (let i = 0; i < padded.length; i += 2) {
      const chunk = padded.slice(i, i + 2);
      const hit = cmap.get(chunk);
      if (hit !== undefined) {
        mapped2 += hit;
        matched2 = true;
      } else {
        mapped2 += String.fromCharCode(Number.parseInt(chunk, 16));
      }
    }
    if (matched2) return mapped2;
  }
  return Buffer.from(padded, "hex").toString("latin1");
}

function extractTextFromPdfContentStream(content: string, cmap: Map<string, string>): string {
  const blocks: string[] = [];
  const btRegex = /\bBT\b([\s\S]*?)\bET\b/g;
  let btMatch: RegExpExecArray | null;

  const parseSegment = (seg: string): string => {
    let out = "";
    // Match PDF literal strings (...), hex strings <...>, arrays [...], and text positioning/showing operators.
    const tokRe =
      /\((?:\\[\s\S]|[^\\()])*\)|<[0-9A-Fa-f\s]+>|\[(?:\\[\s\S]|\((?:\\[\s\S]|[^\\()])*\)|<[0-9A-Fa-f\s]+>|[^\]])*\]|-?\d+(?:\.\d+)?|\b(?:Tj|TJ|Td|TD|Tm|T\*)\b|['"]/g;
    const prevNums: number[] = [];
    let lastY: number | null = null;
    let lastStr = "";

    let m: RegExpExecArray | null;
    while ((m = tokRe.exec(seg)) !== null) {
      const tok = m[0];
      if (tok.startsWith("(") && tok.endsWith(")")) {
        lastStr = decodePdfLiteral(tok.slice(1, -1));
      } else if (tok.startsWith("<") && tok.endsWith(">")) {
        lastStr = decodePdfHex(tok.slice(1, -1), cmap);
      } else if (tok.startsWith("[") && tok.endsWith("]")) {
        const inner = tok.slice(1, -1);
        let arrText = "";
        const itemRe = /\((?:\\[\s\S]|[^\\()])*\)|<[0-9A-Fa-f\s]+>|-?\d+(?:\.\d+)?/g;
        let im: RegExpExecArray | null;
        while ((im = itemRe.exec(inner)) !== null) {
          const it = im[0];
          if (it.startsWith("(")) arrText += decodePdfLiteral(it.slice(1, -1));
          else if (it.startsWith("<")) arrText += decodePdfHex(it.slice(1, -1), cmap);
          else {
            const kern = Number(it);
            if (kern < -120 && !arrText.endsWith(" ")) arrText += " ";
          }
        }
        lastStr = arrText;
      } else if (/^-?\d/.test(tok)) {
        prevNums.push(Number(tok));
        if (prevNums.length > 6) prevNums.shift();
      } else if (tok === "Tj" || tok === "TJ") {
        out += lastStr;
        lastStr = "";
        prevNums.length = 0;
      } else if (tok === "'" || tok === '"') {
        if (out && !out.endsWith("\n")) out += "\n";
        out += lastStr;
        lastStr = "";
        prevNums.length = 0;
      } else if (tok === "T*") {
        if (out && !out.endsWith("\n")) out += "\n";
        prevNums.length = 0;
      } else if (tok === "Td" || tok === "TD") {
        const dy = prevNums[prevNums.length - 1] ?? 0;
        const dx = prevNums[prevNums.length - 2] ?? 0;
        if (Math.abs(dy) > 1) {
          if (out && !out.endsWith("\n")) out += "\n";
        } else if (dx > 5 && out && !/\s$/.test(out)) {
          out += " ";
        }
        prevNums.length = 0;
      } else if (tok === "Tm") {
        if (prevNums.length >= 6) {
          const y = prevNums[prevNums.length - 1]!;
          if (lastY !== null && Math.abs(y - lastY) > 2 && out && !out.endsWith("\n")) {
            out += "\n";
          }
          lastY = y;
        }
        prevNums.length = 0;
      }
    }
    return out.trim();
  };

  while ((btMatch = btRegex.exec(content)) !== null) {
    const t = parseSegment(btMatch[1]!);
    if (t) blocks.push(t);
  }
  return blocks.join("\n");
}

function extractPdf(buf: Buffer, maxUncompressedBytes: number): ExtractedDocument {
  if (buf.length < 8 || buf.subarray(0, 5).toString("latin1") !== "%PDF-") {
    throw new Error("Invalid PDF file (missing %PDF- header).");
  }

  const latin = buf.toString("latin1");
  if (/\/Encrypt\s+\d+\s+\d+\s+R\b|\/Encrypt\s*<</.test(latin)) {
    throw new Error("Encrypted PDF files are not supported.");
  }

  const pageMatches = latin.match(/\/Type\s*\/Page\b(?!s)/g);
  const pageCount = pageMatches ? pageMatches.length : 1;

  const decodedStreams: string[] = [];
  let totalDecompressed = 0;
  let searchPos = 0;

  while (searchPos < latin.length) {
    const sIdx = latin.indexOf("stream", searchPos);
    if (sIdx < 0) break;
    // Ensure "stream" is a standalone keyword, not "endstream"
    if (sIdx >= 3 && latin.slice(sIdx - 3, sIdx) === "end") {
      searchPos = sIdx + 6;
      continue;
    }
    let dataStart = sIdx + 6;
    if (latin[dataStart] === "\r" && latin[dataStart + 1] === "\n") dataStart += 2;
    else if (latin[dataStart] === "\n") dataStart += 1;
    else {
      searchPos = sIdx + 6;
      continue;
    }

    const eIdx = latin.indexOf("endstream", dataStart);
    if (eIdx < 0) break;
    let dataEnd = eIdx;
    if (latin[dataEnd - 2] === "\r" && latin[dataEnd - 1] === "\n") dataEnd -= 2;
    else if (latin[dataEnd - 1] === "\n" || latin[dataEnd - 1] === "\r") dataEnd -= 1;

    const dictWindow = latin.slice(Math.max(0, sIdx - 512), sIdx);
    searchPos = eIdx + 9;

    // Skip embedded raster images & binary font programs
    if (/\/Subtype\s*\/Image\b|\/DCTDecode\b|\/JPXDecode\b|\/Length1\b/.test(dictWindow)) {
      continue;
    }

    const rawSlice = buf.subarray(dataStart, dataEnd);
    const remainingBudget = maxUncompressedBytes - totalDecompressed;
    if (remainingBudget <= 0) {
      throw new Error("PDF decompressed content exceeds maximum allowed size.");
    }

    if (/\/FlateDecode\b/.test(dictWindow)) {
      let inflated: Buffer | null = null;
      try {
        inflated = inflateSync(rawSlice, { maxOutputLength: remainingBudget });
      } catch {
        try {
          inflated = inflateRawSync(rawSlice, { maxOutputLength: remainingBudget });
        } catch {
          inflated = null;
        }
      }
      if (inflated) {
        totalDecompressed += inflated.length;
        decodedStreams.push(inflated.toString("latin1"));
      }
    } else if (!/\/\w*Decode\b/.test(dictWindow)) {
      if (rawSlice.length <= remainingBudget) {
        totalDecompressed += rawSlice.length;
        decodedStreams.push(rawSlice.toString("latin1"));
      }
    }
  }

  const cmap = new Map<string, string>();
  for (const s of decodedStreams) {
    if (s.includes("beginbfchar") || s.includes("beginbfrange")) {
      parseToUnicodeCmap(s, cmap);
    }
  }

  const chunks: string[] = [];
  for (const s of decodedStreams) {
    if (!s.includes("BT")) continue;
    const text = extractTextFromPdfContentStream(s, cmap);
    if (text) chunks.push(text);
  }

  const fullText = chunks.join("\n\n").replace(/\u0000/g, "").trim();
  if (!fullText) {
    return {
      text: "",
      format: "pdf",
      units: pageCount,
      warning: "PDF contains no extractable text layer (scanned image OCR is not enabled).",
    };
  }

  return {
    text: fullText,
    format: "pdf",
    units: pageCount,
  };
}

export function extractDocumentText(
  buffer: Buffer,
  ext: SupportedDocumentExt,
  opts: { maxOutputBytes?: number } = {},
): ExtractedDocument {
  const maxUncompressed = Math.max(1_000_000, (opts.maxOutputBytes ?? 1_000_000) * 5);
  if (ext === ".docx") return extractDocx(buffer, maxUncompressed);
  if (ext === ".xlsx") return extractXlsx(buffer, maxUncompressed);
  if (ext === ".pptx") return extractPptx(buffer, maxUncompressed);
  return extractPdf(buffer, maxUncompressed);
}
