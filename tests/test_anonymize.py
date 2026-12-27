"""Tests de non-régression : identités et documents entièrement fictifs.

Lancer : python -m unittest discover -s tests
"""

import contextlib
import io
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import anonymize as A  # noqa: E402
import batch as B  # noqa: E402

# Identités fictives (aucun lien avec des personnes réelles)
PRENOM, NOM = "Ysolde", "Quenelle-Brasier"
PRENOM2, NOM2 = "Barnabé", "Tremblay"
RAW = ("ysolde", "quenelle", "brasier", "barnabe", "tremblay")

W_NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def make_docx(path, runs, author="Ysolde Quenelle-Brasier"):
    body = "".join('<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r>' % r for r in runs)
    parts = {
        "[Content_Types].xml": "<Types/>",
        "_rels/.rels": '<Relationships><Relationship Id="r1" Target="docProps/thumbnail.jpeg" Type="t"/></Relationships>',
        "word/document.xml": '<w:document %s><w:body><w:p>%s</w:p></w:body></w:document>' % (W_NS, body),
        "docProps/core.xml": "<cp><dc:creator>%s</dc:creator></cp>" % author,
        "docProps/thumbnail.jpeg": "binary",
    }
    with zipfile.ZipFile(str(path), "w") as z:
        for k, v in parts.items():
            z.writestr(k, v)


def make_odt(path, spans):
    body = "".join('<text:span text:style-name="T1">%s</text:span>' % s for s in spans)
    parts = {
        "content.xml": '<office:document-content xmlns:office="o" xmlns:text="t"><text:p>%s</text:p></office:document-content>' % body,
        "meta.xml": "<office:document-meta><dc:creator>%s %s</dc:creator></office:document-meta>" % (PRENOM, NOM),
        "Thumbnails/thumbnail.png": "binary",
        "META-INF/manifest.xml": '<manifest><manifest:file-entry manifest:full-path="Thumbnails/thumbnail.png"/>'
                                 '<manifest:file-entry manifest:full-path="content.xml"/></manifest>',
    }
    with zipfile.ZipFile(str(path), "w") as z:
        for k, v in parts.items():
            z.writestr(k, v)


def pseudo():
    p = A.Pseudonymizer("sel")
    p.add_identity(PRENOM, NOM, "etu1")
    p.add_identity(PRENOM2, NOM2, "etu2")
    return p


class NameVariants(unittest.TestCase):
    def test_accents_case_separators(self):
        p = pseudo()
        for text in ("BARNABE TREMBLAY", "tremblay  barnabé", "Barnabé\u00a0Tremblay",
                     "Ysolde Quenelle Brasier", "ysolde QUENELLE\u2011brasier", "Quenelle’Brasier"):
            out = p.apply_names(text)
            self.assertFalse(any(r in A.fold(out) for r in RAW), (text, out))

    def test_common_word_not_blindly_removed(self):
        p = A.Pseudonymizer()
        p.add_identity("Léa", "Roux", "etu1")
        self.assertEqual(p.apply_names("le panda roux"), "le panda roux")
        self.assertEqual(p.apply_names("Léa Roux"), "etu1")
        self.assertIn("roux", p.ambiguous)
        d = A.LeakDetector([("etu1", "Léa", "Roux")])
        self.assertIn(("etu1", "AMBIGU"), d.scan("le panda roux"))


class Placeholders(unittest.TestCase):
    def test_pseudonyms_are_not_flagged_but_real_data_is(self):
        p = pseudo()
        clean = A.scrub_text("IBAN FR76 3000 6000 0112 3456 7890 189, tel 06 12 34 56 78, a@b.fr", p)
        d = A.LeakDetector([("etu1", PRENOM, NOM)])
        self.assertEqual(d.scan(clean), [])
        self.assertEqual(d.scan("tel 06 12 34 56 78"), [("", "COORDONNEES")])


class OfficeRuns(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.tmp), True)

    def test_docx_name_split_over_runs(self):
        src, dst = self.tmp / "a.docx", self.tmp / "b.docx"
        make_docx(src, ["Rendu de Ysol", "de Quenelle", "-Brasier, merci"])
        A.anonymize_office(src, dst, pseudo())
        text = A.extract_office_text(dst)
        self.assertEqual([k for k in A.LeakDetector([("etu1", PRENOM, NOM)]).scan(text)], [])
        with zipfile.ZipFile(str(dst)) as z:
            xml = z.read("word/document.xml").decode()
            self.assertEqual(xml.count("<w:b/>"), 3)  # formatage conservé
            self.assertNotIn("docProps/thumbnail.jpeg", z.namelist())
            self.assertNotIn("thumbnail", z.read("_rels/.rels").decode())
            self.assertNotIn("Quenelle", z.read("docProps/core.xml").decode())

    def test_odt_name_split_over_spans(self):
        src, dst = self.tmp / "a.odt", self.tmp / "b.odt"
        make_odt(src, ["Signé : Barn", "abé Trem", "blay"])
        A.anonymize_office(src, dst, pseudo())
        text = A.extract_office_text(dst)
        self.assertEqual(A.LeakDetector([("etu2", PRENOM2, NOM2)]).scan(text), [])
        self.assertIn("etu2", text)
        with zipfile.ZipFile(str(dst)) as z:
            self.assertEqual(z.read("content.xml").decode().count("text:span text:style-name"), 3)
            self.assertNotIn("Thumbnails/thumbnail.png", z.namelist())
            self.assertNotIn("Thumbnails", z.read("META-INF/manifest.xml").decode())


class BatchBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.root), True)
        (self.root / "5A").mkdir()
        self.rows = []

    def student(self, prenom, nom, fichier, groupe=""):
        self.rows.append("%s;%s;%s;%s" % (nom, prenom, groupe, fichier))

    def run_batch(self, *extra):
        (self.root / "liste.csv").write_text(
            "nom;prenom;groupe;fichier\n" + "\n".join(self.rows) + "\n", encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = B.main([str(self.root), "--continue", "--purge", *extra])
        self.assertEqual(code, 0, out.getvalue())
        self.data = self.root / "DATA"
        self.report = (self.root / "rapport.txt").read_text(encoding="utf-8")
        return sorted(p.relative_to(self.data).as_posix() for p in self.data.rglob("*") if p.is_file())

    def assertNoRawName(self, text):
        self.assertFalse(any(r in A.fold(text) for r in RAW), text)


class BatchTests(BatchBase):
    def test_names_in_paths_and_text_signatures(self):
        name = "YSOLDE_quenelle brasier - Rendu de Ysolde.txt"
        (self.root / "5A" / name).write_text("Signé : Quenelle‑Brasier Ysolde\nBarnabé T.\n", encoding="utf-8")
        self.student(PRENOM, NOM, name)
        self.student(PRENOM2, NOM2, "")
        files = self.run_batch()
        out = [f for f in files if f.endswith(".txt")]
        self.assertEqual(len(out), 1)
        self.assertNoRawName(out[0])
        self.assertNoRawName((self.data / out[0]).read_text(encoding="utf-8"))
        self.assertNoRawName(self.report)

    def test_office_split_runs_end_to_end(self):
        make_docx(self.root / "5A" / "rendu.docx", ["Barn", "abé Trem", "blay"], author="Barnabé Tremblay")
        self.student(PRENOM2, NOM2, "rendu.docx")
        files = self.run_batch()
        self.assertEqual(len(files) - 1, 1)  # + liste_anonyme.csv
        docx = [f for f in files if f.endswith(".docx")][0]
        self.assertEqual(A.LeakDetector([("etu1", PRENOM2, NOM2)]).scan(
            A.extract_office_text(self.data / docx)), [])

    def test_post_check_blocks_leak_and_report_has_no_name(self):
        (self.root / "5A" / "tp.txt").write_text("Travail de %s %s\n" % (PRENOM, NOM), encoding="utf-8")
        self.student(PRENOM, NOM, "tp.txt")

        def copy_only(src, dst, p, columns=None):  # simule une anonymisation défaillante
            Path(dst).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(src), str(dst))
            return True

        with mock.patch.object(B, "anonymize_file", copy_only):
            files = self.run_batch()
        self.assertEqual(files, ["liste_anonyme.csv"])
        self.assertIn("FUITE", self.report)
        self.assertIn("etu1", self.report)
        self.assertNoRawName(self.report)
        self.assertNoRawName((self.data / "liste_anonyme.csv").read_text(encoding="utf-8"))

    def test_unsupported_type_skipped_by_default(self):
        (self.root / "5A" / "vieux.xyz").write_bytes(b"contenu inconnu")
        self.student(PRENOM, NOM, "vieux.xyz")
        self.assertEqual(self.run_batch(), ["liste_anonyme.csv"])
        self.assertIn("type non géré", self.report)

    def test_unsupported_type_copied_only_on_request(self):
        (self.root / "5A" / "vieux.xyz").write_bytes(b"contenu inconnu")
        self.student(PRENOM, NOM, "vieux.xyz")
        files = self.run_batch("--copy-unsupported")
        self.assertEqual(len(files), 2)
        self.assertIn("NON anonymisé", self.report)


try:
    import pymupdf as _fitz
except ImportError:
    try:
        import fitz as _fitz
        if not hasattr(_fitz, "open"):
            _fitz = None
    except ImportError:
        _fitz = None


@unittest.skipIf(_fitz is None, "PyMuPDF non installé")
class ScannedAndImages(BatchBase):
    def make_pdf(self, path, text=None, author=""):
        doc = _fitz.open()
        page = doc.new_page()
        if text:
            page.insert_text((72, 100), text)
        doc.set_metadata({"author": author})
        doc.save(str(path))
        doc.close()

    def make_png(self, path):
        pix = _fitz.Pixmap(_fitz.csRGB, _fitz.IRect(0, 0, 200, 60), False)
        pix.set_rect(pix.irect, (255, 255, 255))
        pix.save(str(path))

    def test_scanned_pdf_excluded_when_ocr_unavailable(self):
        self.make_pdf(self.root / "5A" / "scan.pdf")  # aucune couche de texte
        self.student(PRENOM, NOM, "scan.pdf")
        with mock.patch.object(B, "ocr_words", return_value=None):
            files = self.run_batch()
        self.assertEqual(files, ["liste_anonyme.csv"])
        self.assertIn("NON VÉRIFIÉ", self.report)
        self.assertIn("OCR indisponible", self.report)
        self.assertNotIn("INCLUS", self.report)

    def test_unverified_kept_only_with_explicit_option(self):
        self.make_pdf(self.root / "5A" / "scan.pdf")
        self.student(PRENOM, NOM, "scan.pdf")
        with mock.patch.object(B, "ocr_words", return_value=None):
            files = self.run_batch("--include-unverified")
        self.assertEqual(len(files), 2)
        self.assertIn("INCLUS NON VÉRIFIÉ", self.report)

    def test_pdf_text_redacted_and_metadata_cleaned(self):
        self.make_pdf(self.root / "5A" / "t.pdf", "Rapport de %s %s" % (PRENOM, NOM), author="%s %s" % (PRENOM, NOM))
        self.student(PRENOM, NOM, "t.pdf")
        with mock.patch.object(B, "find_tool", return_value=None), \
                mock.patch.object(B, "ocr_words", return_value=None):
            files = self.run_batch()
        pdf = [f for f in files if f.endswith(".pdf")]
        self.assertEqual(len(pdf), 1, self.report)
        doc = _fitz.open(str(self.data / pdf[0]))
        try:
            self.assertNoRawName(doc[0].get_text())
            self.assertFalse(doc.metadata.get("author"))
        finally:
            doc.close()
        self.assertIn("PARTIEL", self.report)  # exiftool/qpdf absents : signalé, pas masqué

    def test_image_excluded_without_ocr_and_masked_with_ocr(self):
        self.make_png(self.root / "5A" / "photo.png")
        self.student(PRENOM, NOM, "photo.png")
        ok = mock.Mock(returncode=0, stdout=b"")
        with mock.patch.object(B, "ocr_words", return_value=None):
            self.assertEqual(self.run_batch(), ["liste_anonyme.csv"])
        self.assertIn("OCR", self.report)

        word = {"text": PRENOM, "box": (10, 10, 50, 20), "line": ("1", "1", "1")}
        calls = []

        def fake_ocr(img):  # 1er passage : nom lu ; passages suivants : image masquée
            calls.append(img)
            return [word] if len(calls) == 1 else [{"text": "ok", "box": (1, 1, 1, 1), "line": ("1", "1", "1")}]

        with mock.patch.object(B, "ocr_words", fake_ocr), \
                mock.patch.object(B, "find_tool", return_value="x"), \
                mock.patch.object(B, "run", return_value=ok):
            files = self.run_batch()
        self.assertEqual(len([f for f in files if f.endswith(".png")]), 1, self.report)
        self.assertEqual(len(calls), 2)  # masquage puis contrôle final

        with mock.patch.object(B, "ocr_words", return_value=[word]), \
                mock.patch.object(B, "find_tool", return_value="x"), \
                mock.patch.object(B, "run", return_value=ok):
            files = self.run_batch()  # impossible de masquer durablement : nom relu => exclu
        self.assertEqual(files, ["liste_anonyme.csv"])
        self.assertIn("FUITE", self.report)
        self.assertNoRawName(self.report)


if __name__ == "__main__":
    unittest.main()
