#!/usr/bin/env python3
"""Anonymisation de travaux d'étudiants avant soumission à une IA.

Bibliothèque standard uniquement (Python 3.8+).

Usage : python anonymize.py entree [-o sortie] [--columns a,b] [--salt x]
"""

import argparse
import csv
import hashlib
import io
import re
import sys
import unicodedata
import zipfile
from pathlib import Path

CODE_EXTS = {
    ".html", ".htm", ".css", ".js", ".mjs", ".ts", ".xml", ".json", ".py",
    ".php", ".java", ".c", ".cpp", ".sql",
}
TEXT_EXTS = {".csv", ".tsv", ".txt", ".md"} | CODE_EXTS
OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}

# En-têtes CSV normalisés -> type de donnée
HEADER_KINDS = {
    "nom": "NOM", "lastname": "NOM", "surname": "NOM", "name": "NOM",
    "nomdefamille": "NOM", "nomcomplet": "NOM", "fullname": "NOM",
    "prenom": "PRENOM", "firstname": "PRENOM", "givenname": "PRENOM",
    "email": "EMAIL", "mail": "EMAIL", "courriel": "EMAIL",
    "telephone": "TEL", "tel": "TEL", "phone": "TEL", "mobile": "TEL",
    "portable": "TEL",
    "adresse": "ADRESSE", "address": "ADRESSE",
    "groupe": "GROUPE", "groupes": "GROUPE", "group": "GROUPE",
    "groups": "GROUPE",
    "auteur": "AUTEUR", "author": "AUTEUR",
    "datedenaissance": "DATE", "naissance": "DATE", "birthdate": "DATE",
    "iban": "IBAN",
}

NAME_KINDS = {"NOM", "PRENOM", "AUTEUR"}

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")
PHONE_FR_RE = re.compile(
    r"(?<![\w+])(?:(?:\+|00)33[\s.-]?\(?0?\)?[\s.-]?|0)[1-9](?:[\s.-]?\d{2}){4}(?!\d)"
)
PHONE_INTL_RE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[\s.-]?\d{1,4}){2,5}(?!\d)")


def normalize_header(value):
    """Minuscules, sans accents ni ponctuation."""
    value = unicodedata.normalize("NFKD", value)
    value = "".join(c for c in value if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]", "", value.lower())


def read_text(path):
    """Lit un fichier texte : UTF-8-sig, puis cp1252, puis latin-1."""
    raw = Path(path).read_bytes()
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1")


class Pseudonymizer:
    def __init__(self, salt=""):
        self.salt = salt or ""
        self._names = {}  # nom en minuscules -> remplacement
        self._regex = None

    def _hash(self, kind, value):
        data = (self.salt + kind + value.strip().lower()).encode("utf-8")
        return hashlib.sha256(data).hexdigest()[:6]

    def pseudo(self, kind, value):
        if kind == "EMAIL":
            return "user_%s@anonyme.invalid" % self._hash(kind, value)
        if kind == "TEL":
            return "00 00 00 00 00"
        if kind == "IBAN":
            return "XX00 0000 0000 0000"
        if kind == "DATE":
            return "01/01/1900"
        return "%s_%s" % (kind, self._hash(kind, value))

    def add_name(self, nom, remplacement):
        nom = " ".join(nom.split())
        if len(nom) < 2:
            return
        self._names[nom.lower()] = remplacement
        self._regex = None

    @property
    def names(self):
        return dict(self._names)

    def apply_names(self, text):
        if not self._names:
            return text
        if self._regex is None:
            names = sorted(self._names, key=len, reverse=True)
            parts = [r"\s+".join(re.escape(w) for w in n.split()) for n in names]
            self._regex = re.compile(
                r"\b(?:%s)\b" % "|".join(parts), re.IGNORECASE
            )
        return self._regex.sub(
            lambda m: self._names.get(" ".join(m.group(0).lower().split()), m.group(0)),
            text,
        )

    def pseudonymize(self, kind, value):
        """Pseudonyme d'une valeur ; un nom connu garde son remplacement."""
        if not value.strip():
            return value
        if kind in NAME_KINDS:
            known = self.apply_names(value)
            if known != value:
                rest = known
                for rep in set(self._names.values()):
                    rest = rest.replace(rep, "")
                if not re.search(r"[^\W\d_]", rest):
                    return known
        if kind in ("GROUPE", "NOM", "PRENOM") and "," in value:
            parts = [x.strip() for x in value.split(",") if x.strip()]
            return ", ".join(self.pseudonymize(kind, x) for x in parts)
        return self.pseudo(kind, value)


def scrub_patterns(text, p):
    text = EMAIL_RE.sub(lambda m: p.pseudo("EMAIL", m.group(0)), text)
    text = IBAN_RE.sub(p.pseudo("IBAN", ""), text)
    text = PHONE_FR_RE.sub(p.pseudo("TEL", ""), text)
    text = PHONE_INTL_RE.sub(p.pseudo("TEL", ""), text)
    return p.apply_names(text)


# (libellés, type) ; l'ordre compte : les libellés longs avant les courts
_LABELS = [
    (r"pr[ée]nom", "PRENOM"),
    (r"first[ \t]+name|given[ \t]+name", "PRENOM"),
    (r"nom(?:[ \t]+de[ \t]+famille)?|last[ \t]+name|surname|name", "NOM"),
    (r"groupes?", "GROUPE"),
    (r"auteur|author", "AUTEUR"),
    (r"e-?mail|courriel|mail", "EMAIL"),
    (r"t[ée]l[ée]phone|t[ée]l|phone|mobile|portable", "TEL"),
    (r"adresse|address", "ADRESSE"),
]
_LABEL_RES = [
    (re.compile(r"(?<![\w])((?:%s)[ \t]*:[ \t]*)([^\r\n]*\S)" % lab, re.IGNORECASE), kind)
    for lab, kind in _LABELS
]


def scrub_text(text, p):
    for rx, kind in _LABEL_RES:
        text = rx.sub(
            lambda m, k=kind: m.group(1) + p.pseudonymize(k, m.group(2)), text
        )
    return scrub_patterns(text, p)


_META_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_META_AUTHOR_RE = re.compile(r"""\bname\s*=\s*["']author["']""", re.IGNORECASE)
_META_CONTENT_RE = re.compile(r"""(\bcontent\s*=\s*)(["'])(.*?)\2""", re.IGNORECASE | re.DOTALL)
_AUTHOR_TAG_RE = re.compile(
    r"(@(?:author|auteur|copyright)\b)[^\r\n]*?(?=[ \t]*(?:\*/|-->|\r|$))",
    re.IGNORECASE | re.MULTILINE,
)


def _meta_author(match):
    tag = match.group(0)
    if not _META_AUTHOR_RE.search(tag):
        return tag
    return _META_CONTENT_RE.sub(lambda m: "%s%sanonyme%s" % (m.group(1), m.group(2), m.group(2)), tag)


def scrub_code(text, p):
    text = _META_RE.sub(_meta_author, text)
    text = _AUTHOR_TAG_RE.sub(lambda m: m.group(1) + " anonyme", text)
    return scrub_patterns(text, p)


def detect_delimiter(text):
    first = text.lstrip("\ufeff").splitlines()[0] if text.strip() else ""
    try:
        delim = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|").delimiter
        if delim in first:
            return delim
    except csv.Error:
        pass
    counts = {d: first.count(d) for d in ",;\t|"}
    best = max(counts, key=counts.get)
    return best if counts[best] else ","


def anonymize_csv(text, p, columns=None):
    delim = detect_delimiter(text)
    rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delim))
    if not rows:
        return ""
    header = rows[0]
    wanted = None
    if columns:
        wanted = {normalize_header(c) for c in columns}
    kinds = {}
    for i, h in enumerate(header):
        key = normalize_header(h)
        if wanted is not None:
            if key in wanted:
                kinds[i] = HEADER_KINDS.get(key, "VALEUR")
        elif key in HEADER_KINDS:
            kinds[i] = HEADER_KINDS[key]
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter=delim, lineterminator="\n")
    writer.writerow(header)
    for row in rows[1:]:
        new = []
        for i, cell in enumerate(row):
            if i in kinds:
                new.append(p.pseudonymize(kinds[i], cell))
            else:
                new.append(scrub_patterns(cell, p))
        writer.writerow(new)
    return out.getvalue()


_BLANK_TAGS = [
    "dc:creator", "cp:lastModifiedBy", "dc:title", "dc:subject",
    "dc:description", "cp:keywords", "Company", "Manager",
    "meta:initial-creator", "meta:user-defined",
]
_BLANK_RES = [
    re.compile(
        r"(<%s(?=[\s>/])(?:\s[^>]*?)?(?<!/)>)(.*?)(</%s>)" % (re.escape(t), re.escape(t)),
        re.DOTALL,
    )
    for t in _BLANK_TAGS
]
_META_PARTS = {"docProps/core.xml", "docProps/app.xml", "meta.xml"}


def _blank_metadata(xml):
    for rx in _BLANK_RES:
        xml = rx.sub(r"\1\3", xml)
    return xml


def anonymize_office(src, dst, p):
    with zipfile.ZipFile(str(src)) as zin, zipfile.ZipFile(str(dst), "w") as zout:
        for info in zin.infolist():
            name = info.filename
            if name == "docProps/custom.xml":
                continue
            data = zin.read(name)
            lower = name.lower()
            if lower.endswith(".xml") or lower.endswith(".rels"):
                try:
                    xml = data.decode("utf-8")
                except UnicodeDecodeError:
                    xml = None
                if xml is not None:
                    if name == "[Content_Types].xml":
                        xml = re.sub(r'<Override\b[^>]*PartName="/docProps/custom\.xml"[^>]*/>', "", xml)
                    elif name.endswith(".rels"):
                        xml = re.sub(r'<Relationship\b[^>]*Target="/?docProps/custom\.xml"[^>]*/>', "", xml)
                    else:
                        if name in _META_PARTS:
                            xml = _blank_metadata(xml)
                        xml = scrub_patterns(xml, p)
                    data = xml.encode("utf-8")
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)


def anonymize_file(src, dst, p, columns=None):
    """Anonymise src vers dst. Retourne False si le type n'est pas géré."""
    src, dst = Path(src), Path(dst)
    ext = src.suffix.lower()
    if ext in OFFICE_EXTS:
        dst.parent.mkdir(parents=True, exist_ok=True)
        anonymize_office(src, dst, p)
        return True
    if ext not in TEXT_EXTS:
        return False
    text = read_text(src)
    if ext in (".csv", ".tsv"):
        result = anonymize_csv(text, p, columns)
    elif ext in CODE_EXTS:
        result = scrub_code(text, p)
    else:
        result = scrub_text(text, p)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(str(dst), "w", encoding="utf-8", newline="") as f:
        f.write(result)
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(description="Anonymise un fichier d'étudiant.")
    ap.add_argument("entree")
    ap.add_argument("-o", "--sortie")
    ap.add_argument("--columns", help="colonnes CSV à pseudonymiser (a,b)")
    ap.add_argument("--salt", default="")
    args = ap.parse_args(argv)

    src = Path(args.entree)
    if not src.is_file():
        print("Fichier introuvable : %s" % src, file=sys.stderr)
        return 1
    dst = Path(args.sortie) if args.sortie else src.with_name(src.stem + ".anonyme" + src.suffix)
    columns = [c.strip() for c in args.columns.split(",")] if args.columns else None
    if not anonymize_file(src, dst, Pseudonymizer(args.salt), columns):
        print("Type de fichier non géré : %s" % src.suffix, file=sys.stderr)
        return 1
    print("Écrit : %s" % dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
