#!/usr/bin/env python3
"""Anonymisation de travaux d'étudiants avant soumission à une IA.

Bibliothèque standard uniquement (Python 3.8+).

Usage : python anonymize.py entree [-o sortie] [--columns a,b] [--salt x]
"""

import argparse
import csv
import hashlib
import html
import io
import re
import sys
import unicodedata
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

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


TEL_PLACEHOLDER = "00 00 00 00 00"
IBAN_PLACEHOLDER = "XX00 0000 0000 0000"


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


# Particules ignorées comme mots isolés d'un nom
PARTICLES = frozenset({"de", "du", "des", "la", "le", "les", "van", "von", "der", "den", "el", "al", "ben"})

# Mots courants (sans accents ni casse) qui sont aussi des noms/prénoms possibles :
# jamais supprimés isolément, seulement signalés ; les identités complètes restent traitées.
COMMON_WORDS = frozenset({
    "roux", "blanc", "blanche", "noir", "noire", "brun", "brune", "petit", "petite",
    "grand", "grande", "gros", "grosse", "jaune", "vert", "verte", "rose", "gris", "grise",
    "fort", "forte", "bon", "bonne", "joli", "jolie", "roy", "maitre", "prince", "france",
    "paris", "lion", "loup", "renard", "lapin", "marron", "bleu", "bleue", "rouge",
    "panda", "gavial", "kakapo", "quokka", "condor", "saola", "okapi", "tasmanie",
})

_SEP = r"[\s\-\u2010-\u2015'’‘`´_]+"


def fold(text):
    """Minuscules sans accents, de même longueur que le texte d'origine."""
    out = []
    for c in text:
        d = unicodedata.normalize("NFD", c)
        f = (d[0] if d else c).lower()
        out.append(f if len(f) == 1 else c)
    return "".join(out)


def name_key(name):
    """Forme canonique : sans casse ni accents, espaces/apostrophes/traits d'union unifiés."""
    return " ".join(w for w in re.split(_SEP, fold(name)) if w)


class NameMatcher:
    """Recherche de noms insensible à la casse, aux accents et aux séparateurs."""

    def __init__(self):
        self._forms = {}  # clé canonique -> (étiquette, type)
        self._rx = None

    def add(self, name, label, kind="NOM"):
        key = name_key(name)
        if len(key.replace(" ", "")) < 2:
            return
        self._forms[key] = (label, kind)
        self._rx = None

    def get(self, name):
        return self._forms.get(name_key(name))

    def remove(self, name):
        self._forms.pop(name_key(name), None)
        self._rx = None

    @property
    def forms(self):
        return dict(self._forms)

    def search(self, text):
        """Liste de (début, fin, étiquette, type) ; positions valables dans text."""
        if not self._forms:
            return []
        if self._rx is None:
            keys = sorted(self._forms, key=len, reverse=True)
            alts = [_SEP.join(re.escape(w) for w in k.split(" ")) for k in keys]
            self._rx = re.compile(r"(?<![^\W_])(?:%s)(?![^\W_])" % "|".join(alts))
        out = []
        for m in self._rx.finditer(fold(text)):
            label, kind = self._forms[name_key(m.group(0))]
            out.append((m.start(), m.end(), label, kind))
        return out


def _splice(text, spans):
    """Remplace des spans (début, fin, texte) sans chevauchement."""
    out, pos = [], 0
    for a, b, rep in sorted(spans):
        if a < pos:
            continue
        out.append(text[pos:a])
        out.append(rep)
        pos = b
    out.append(text[pos:])
    return "".join(out)


class Pseudonymizer:
    def __init__(self, salt=""):
        self.salt = salt or ""
        self._matcher = NameMatcher()
        self.ambiguous = set()  # mots isolés laissés tels quels car ambigus

    def _hash(self, kind, value):
        data = (self.salt + kind + value.strip().lower()).encode("utf-8")
        return hashlib.sha256(data).hexdigest()[:6]

    def pseudo(self, kind, value):
        if kind == "EMAIL":
            return "user_%s@anonyme.invalid" % self._hash(kind, value)
        if kind == "TEL":
            return TEL_PLACEHOLDER
        if kind == "IBAN":
            return IBAN_PLACEHOLDER
        if kind == "DATE":
            return "01/01/1900"
        return "%s_%s" % (kind, self._hash(kind, value))

    def add_name(self, nom, remplacement):
        nom = " ".join(nom.split())
        if len(nom) < 2:
            return
        self._matcher.add(nom, remplacement)

    def add_identity(self, prenom, nom, remplacement, owner=False):
        """Identité d'un étudiant : formes complètes toujours, mots isolés si non ambigus."""
        for full in ("%s %s" % (prenom, nom), "%s %s" % (nom, prenom)):
            self.add_name(full, remplacement)
        for value in (nom, prenom):
            tokens = [t for t in name_key(value).split() if len(t) >= 3 and t not in PARTICLES]
            if len(tokens) > 1:
                self.add_name(value, remplacement)
            for t in tokens:
                self._add_bare(t, remplacement, owner)

    def _add_bare(self, token, rep, owner):
        if token in COMMON_WORDS:
            self.ambiguous.add(token)
            return
        known = self._matcher.get(token)
        if owner:
            self.ambiguous.discard(token)
        elif token in self.ambiguous:
            return
        elif known and known[0] != rep:
            self._matcher.remove(token)
            self.ambiguous.add(token)
            return
        self._matcher.add(token, rep)

    @property
    def names(self):
        return {k: v[0] for k, v in self._matcher.forms.items()}

    def name_spans(self, text):
        return [(a, b, rep) for a, b, rep, _ in self._matcher.search(text)]

    def apply_names(self, text):
        return _splice(text, self.name_spans(text))

    def pseudonymize(self, kind, value):
        """Pseudonyme d'une valeur ; un nom connu garde son remplacement."""
        if not value.strip():
            return value
        if kind in NAME_KINDS:
            known = self.apply_names(value)
            if known != value:
                rest = known
                for rep in set(self.names.values()):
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


def find_spans(text, p):
    """Spans (début, fin, remplacement) : noms connus et coordonnées, sans chevauchement."""
    spans = list(p.name_spans(text))
    for rx, make in (
        (EMAIL_RE, lambda m: p.pseudo("EMAIL", m.group(0))),
        (IBAN_RE, lambda m: p.pseudo("IBAN", "")),
        (PHONE_FR_RE, lambda m: p.pseudo("TEL", "")),
        (PHONE_INTL_RE, lambda m: p.pseudo("TEL", "")),
    ):
        spans += [(m.start(), m.end(), make(m)) for m in rx.finditer(text)]
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    out, end = [], -1
    for sp in spans:
        if sp[0] >= end:
            out.append(sp)
            end = sp[1]
    return out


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


_PARA_RE = re.compile(r"<(w:p|a:p|text:p|text:h|si)(?=[\s>])[^>]*>.*?</\1>", re.DOTALL)
_TAG_SPLIT = re.compile(r"(<[^>]*>)")
_VIRTUAL = re.compile(r"<(?:w:tab|w:br|w:cr|text:tab|text:s|text:line-break|a:br)(?=[\s/>])[^>]*>")
_DROPPED_PARTS = re.compile(
    r"^(?:docProps/custom\.xml|docProps/thumbnail\.\w+|Thumbnails/.*)$", re.IGNORECASE
)
_DROPPED_REFS = re.compile(
    r"(?:docProps/custom\.xml|docProps/thumbnail\.\w+|Thumbnails/[^\"']*)", re.IGNORECASE
)


_AUTHOR_ATTR_RE = re.compile(r'(\bw:(?:author|initials))="[^"]*"')


def merge_runs_scrub(xml, p):
    """Remplace noms et coordonnées même coupés entre plusieurs runs XML.

    Le texte d'un paragraphe est concaténé pour la recherche ; le remplacement va dans
    le premier run touché, les autres perdent seulement les caractères concernés.
    Les balises (donc le formatage) ne sont jamais modifiées.
    """
    def fix(m):
        parts = _TAG_SPLIT.split(m.group(0))
        chars, owner = [], []
        for i, part in enumerate(parts):
            if i % 2:
                if _VIRTUAL.match(part):
                    chars.append(" ")
                    owner.append(-1)
            elif part:
                text = html.unescape(part)
                chars.extend(text)
                owner.extend([i] * len(text))
        joined = "".join(chars)
        spans = find_spans(joined, p)
        if not spans:
            return m.group(0)
        out = list(joined)
        changed = set()
        for a, b, rep in spans:
            first = True
            for k in range(a, b):
                if owner[k] == -1:
                    continue
                out[k] = rep if first else ""
                first = False
                changed.add(owner[k])
        new = {i: [] for i in changed}
        for k, o in enumerate(owner):
            if o in new:
                new[o].append(out[k])
        for i in changed:
            parts[i] = xml_escape("".join(new[i]))
        return "".join(parts)

    return _PARA_RE.sub(fix, xml)


def anonymize_office(src, dst, p):
    with zipfile.ZipFile(str(src)) as zin, zipfile.ZipFile(str(dst), "w") as zout:
        for info in zin.infolist():
            name = info.filename
            if _DROPPED_PARTS.match(name):  # métadonnées personnalisées et miniatures (contiennent le texte)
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
                        xml = re.sub(r'<Relationship\b[^>]*Target="/?%s"[^>]*/>' % _DROPPED_REFS.pattern, "", xml)
                    elif name == "META-INF/manifest.xml":
                        xml = re.sub(r'<manifest:file-entry\b[^>]*manifest:full-path="Thumbnails/[^"]*"[^>]*/>', "", xml)
                    else:
                        xml = _blank_metadata(xml)
                        if name not in _META_PARTS:
                            xml = _AUTHOR_ATTR_RE.sub(r'\1="anonyme"', xml)
                            xml = merge_runs_scrub(xml, p)
                        xml = scrub_patterns(xml, p)
                    data = xml.encode("utf-8")
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)


_BLOCK_END = re.compile(r"</(?:w:p|a:p|text:p|text:h|si|w:tr|table:table-row|row)>")
_ATTR_RE = re.compile(r'="([^"]*)"')


def extract_office_text(path):
    """Texte inspectable d'un document Office : noms de parties, texte (runs joints), attributs."""
    chunks = []
    with zipfile.ZipFile(str(path)) as z:
        for info in z.infolist():
            chunks.append(info.filename)
            if not info.filename.lower().endswith((".xml", ".rels")):
                continue
            try:
                xml = z.read(info.filename).decode("utf-8")
            except UnicodeDecodeError:
                continue
            chunks.extend(html.unescape(v) for v in _ATTR_RE.findall(xml))
            body = _BLOCK_END.sub("\n", _VIRTUAL.sub(" ", xml))
            chunks.append(html.unescape(re.sub(r"<[^>]*>", "", body)))
    return "\n".join(chunks)


_LEAK_LABELS = {
    "NOM_COMPLET": "nom complet", "NOM": "nom de famille", "PRENOM": "prénom",
    "COORDONNEES": "coordonnées (e-mail, téléphone, IBAN)",
    "AMBIGU": "mot ambigu (nom ou prénom qui est aussi un mot courant)",
}


def leak_label(kind):
    return _LEAK_LABELS.get(kind, kind)


class LeakDetector:
    """Contrôle final : cherche les identités connues (et coordonnées) dans un texte.

    identities : liste de (étiquette, prénom, nom), ex. ("etu3", "Jean", "Dupont").
    scan() retourne des couples (étiquette, type) triés, jamais le texte détecté.
    """

    def __init__(self, identities):
        self._m = NameMatcher()
        for label, prenom, nom in identities:
            for value, kind in ((nom, "NOM"), (prenom, "PRENOM")):
                tokens = [t for t in name_key(value).split() if len(t) >= 3 and t not in PARTICLES]
                if len(tokens) > 1:
                    self._m.add(value, label, kind)
                for t in tokens:
                    if self._m.get(t) is None:
                        self._m.add(t, label, "AMBIGU" if t in COMMON_WORDS else kind)
            for full in ("%s %s" % (prenom, nom), "%s %s" % (nom, prenom)):
                self._m.add(full, label, "NOM_COMPLET")

    def scan(self, text):
        found = {(label, kind) for _, _, label, kind in self._m.search(text)}
        for m in EMAIL_RE.finditer(text):
            if not m.group(0).lower().endswith("@anonyme.invalid"):
                found.add(("", "COORDONNEES"))
        text = text.replace(IBAN_PLACEHOLDER, "").replace(TEL_PLACEHOLDER, "")
        for rx in (IBAN_RE, PHONE_FR_RE, PHONE_INTL_RE):
            if rx.search(text):
                found.add(("", "COORDONNEES"))
        return sorted(found)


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
