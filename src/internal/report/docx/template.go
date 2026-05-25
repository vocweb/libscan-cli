// Package docx renders a ScanReport as a hand-rolled .docx (Office Open
// XML — ECMA-376) file using only the Go standard library
// (archive/zip + encoding/xml). The template strings in this file are
// the static OOXML "boilerplate" parts that every minimal Word document
// needs; the dynamic word/document.xml body is built in docx.go.
//
// References:
//   - ECMA-376 Part 1, §11 (WordprocessingML)
//   - The OOXML container layout: a ZIP archive with the parts below.
//
// Minimum parts required for Word/LibreOffice to open the file:
//
//	[Content_Types].xml              -- MIME map
//	_rels/.rels                      -- package-level relationships
//	word/document.xml                -- the body
//	word/_rels/document.xml.rels     -- document-level relationships
//	word/styles.xml                  -- referenced by document.xml
package docx

import (
	"fmt"
	"strings"
)

// contentTypesXML maps every part's URI suffix to its OOXML content
// type. Word will refuse to open the file if a referenced part has no
// entry here.
const contentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>`

// packageRelsXML is the package-level relationships file (_rels/.rels).
// It points the consumer at word/document.xml as the main document.
const packageRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`

// documentRelsXML is the document-level relationships file
// (word/_rels/document.xml.rels). It declares styles.xml so the
// document body can reference style IDs defined there.
const documentRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`

// Font-family choices for the styles part. The Latin family is used for
// every locale; an East-Asian companion family is injected via
// <w:rFonts w:eastAsia="..."/> on every styled paragraph so CJK glyphs
// have a deterministic fallback in Word / LibreOffice even when the user
// system lacks Noto. Noto Sans CJK JP is chosen because:
//   - it is the family Google ships for Japanese (and the same family
//     name resolves to system equivalents on macOS/Windows/Linux);
//   - it covers the Hiragana / Katakana / Kanji ranges used in ja.json;
//   - it is the same family the PDF renderer (T011) will embed, so the
//     two report formats stay visually consistent.
const (
	latinFontFamily = "Noto Sans"
	cjkFontFamily   = "Noto Sans CJK JP"
)

// stylesXMLTemplate is the minimal styles part with a %s placeholder for
// the optional eastAsia hint that buildStylesXML splices in. It defines:
//   - "Normal"   the default paragraph style;
//   - "Title"    a large bold heading used for the report title;
//   - "Heading1" a medium bold heading used for ecosystem section
//     headings;
//   - "Heading2" a smaller bold heading used for the Warnings /
//     Glossary subsections.
//
// Word requires these style IDs to exist if document.xml references
// them via <w:pStyle>.
const stylesXMLTemplate = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:rPr>%[1]s<w:sz w:val="22"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Title">
    <w:name w:val="Title"/>
    <w:basedOn w:val="Normal"/>
    <w:rPr>%[1]s<w:b/><w:sz w:val="40"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:rPr>%[1]s<w:b/><w:sz w:val="28"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="heading 2"/>
    <w:basedOn w:val="Normal"/>
    <w:rPr>%[1]s<w:b/><w:sz w:val="24"/></w:rPr>
  </w:style>
</w:styles>`

// rFontsTag returns the <w:rFonts .../> element to splice into style
// rPr blocks and run rPr blocks. For CJK locales it includes the
// eastAsia attribute so Word picks the CJK family for ideographic
// glyphs; for Latin-only locales (en, vi) it returns the same tag
// without the eastAsia override.
//
// Centralising the construction here means adding more CJK languages
// (zh, ko) later is a one-line change in isCJKLang.
func rFontsTag(lang string) string {
	var b strings.Builder
	b.WriteString(`<w:rFonts w:ascii="`)
	b.WriteString(latinFontFamily)
	b.WriteString(`" w:hAnsi="`)
	b.WriteString(latinFontFamily)
	b.WriteString(`" w:cs="`)
	b.WriteString(latinFontFamily)
	b.WriteString(`"`)
	if isCJKLang(lang) {
		b.WriteString(` w:eastAsia="`)
		b.WriteString(cjkFontFamily)
		b.WriteString(`"`)
	}
	b.WriteString(`/>`)
	return b.String()
}

// isCJKLang reports whether the resolved locale code needs East-Asian
// font fallback in the run properties. The set is conservative —
// extend it when a new CJK locale is added to i18n/locales.
func isCJKLang(lang string) bool {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "ja", "zh", "zh-cn", "zh-tw", "ko":
		return true
	default:
		return false
	}
}

// buildStylesXML splices the locale-appropriate rFonts tag into every
// style rPr block. The same rFonts string is also written into per-run
// rPr blocks in docx.go so explicit run overrides do not lose the
// East-Asian hint.
func buildStylesXML(lang string) string {
	return fmt.Sprintf(stylesXMLTemplate, rFontsTag(lang))
}

// docPartNames lists the archive paths of every part written by the
// renderer in stable order. Useful for tests that need to assert the
// zip has exactly the expected contents.
var docPartNames = []string{
	"[Content_Types].xml",
	"_rels/.rels",
	"word/_rels/document.xml.rels",
	"word/styles.xml",
	"word/document.xml",
}
