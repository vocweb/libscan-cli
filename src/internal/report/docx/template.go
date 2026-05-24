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

// stylesXML is the minimal styles part. It defines:
//   - "Normal"   the default paragraph style;
//   - "Title"    a large bold heading used for the report title;
//   - "Heading1" a medium bold heading used for ecosystem section
//     headings.
//
// Word requires these style IDs to exist if document.xml references
// them via <w:pStyle>.
const stylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:rPr><w:sz w:val="22"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Title">
    <w:name w:val="Title"/>
    <w:basedOn w:val="Normal"/>
    <w:rPr><w:b/><w:sz w:val="40"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:rPr><w:b/><w:sz w:val="28"/></w:rPr>
  </w:style>
</w:styles>`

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
