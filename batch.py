#!/usr/bin/env python3
"""Anonymisation par lot d'un dossier d'évaluation.

Usage : python batch.py Eval-Nom [--csv liste.csv] [--data DATA] [--continue] [--purge] [--salt x]
                        [--include-unverified] [--copy-unsupported]
"""

import argparse
import csv
import io
import os
import shutil
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from anonymize import (
    OFFICE_EXTS, TEXT_EXTS, LeakDetector, Pseudonymizer, _splice, anonymize_file,
    detect_delimiter, extract_office_text, find_spans, leak_label, normalize_header,
    read_text, scrub_text,
)

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".tif", ".tiff", ".bmp", ".webp", ".heic"}
PDF_EXT = ".pdf"
SEP = ";"

INSTALL = {
    "pymupdf": (
        "caviarder les noms dans les PDF en gardant le format PDF "
        "(sinon les PDF sont convertis en .txt)",
        "pip install pymupdf",
        "pip install pymupdf",
        "pip install pymupdf",
    ),
    "pdftotext": (
        "extraire le texte des PDF pour l'anonymiser",
        "winget install oschwartz10612.Poppler  (ou, avec Scoop : scoop install poppler)",
        "sudo apt install poppler-utils",
        "brew install poppler",
    ),
    "exiftool": (
        "supprimer les métadonnées des images et PDF",
        "winget install OliverBetz.ExifTool",
        "sudo apt install libimage-exiftool-perl",
        "brew install exiftool",
    ),
    "tesseract": (
        "lire le texte des images et PDF scannés (OCR local) pour les vérifier et masquer les noms",
        "winget install UB-Mannheim.TesseractOCR  (ajouter aussi le pack de langue français)",
        "sudo apt install tesseract-ocr tesseract-ocr-fra",
        "brew install tesseract tesseract-lang",
    ),
    "qpdf": (
        "réécrire les PDF pour effacer les anciennes métadonnées",
        "winget install QPDF.QPDF",
        "sudo apt install qpdf",
        "brew install qpdf",
    ),
}


class BatchError(Exception):
    pass


class Report:
    def __init__(self):
        self.lines = []

    def add(self, level, msg):
        self.lines.append((level, msg))

    def of(self, level):
        return [m for l, m in self.lines if l == level]


def find_csv(root, explicit):
    if explicit:
        path = Path(explicit)
        if not path.is_file() and (root / explicit).is_file():
            path = root / explicit
        if not path.is_file():
            raise BatchError("CSV introuvable : %s" % explicit)
        return path
    found = sorted(
        f for f in root.glob("*.csv")
        if f.is_file() and f.name.lower() != "correspondance.csv"
    )
    if not found:
        raise BatchError("Aucun .csv trouvé à la racine de %s" % root)
    if len(found) > 1:
        raise BatchError(
            "Plusieurs .csv à la racine (%s) : précisez --csv."
            % ", ".join(f.name for f in found)
        )
    return found[0]


def read_list(csv_path):
    text = read_text(csv_path)
    delim = detect_delimiter(text)
    rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delim))
    rows = [r for r in rows if any(c.strip() for c in r)]
    if not rows:
        raise BatchError("CSV vide : %s" % csv_path)
    header = rows[0]
    cols = {}
    for i, h in enumerate(header):
        cols.setdefault(normalize_header(h), i)
    missing = [c for c in ("nom", "prenom", "fichier") if c not in cols]
    if missing:
        raise BatchError(
            "Colonnes obligatoires manquantes dans %s : %s (colonnes trouvées : %s)"
            % (csv_path.name, ", ".join(missing), ", ".join(h.strip() for h in header))
        )
    return header, rows[1:], cols


def source_dirs(root, data_name):
    return sorted(
        d for d in root.iterdir()
        if d.is_dir() and d.name != data_name and not d.name.startswith(".")
    )


def _visible(path, base):
    return not any(part.startswith(".") for part in path.relative_to(base).parts)


def find_file(ref, root, sources, report):
    ref = ref.strip().replace("\\", "/")
    if not ref:
        return None
    root_res = root.resolve()
    candidates = [root / ref] + [s / ref for s in sources]
    for cand in candidates:
        try:
            res = cand.resolve()
            rel = res.relative_to(root_res)
        except (ValueError, OSError):
            continue
        if res.is_file() and any(_under(res, s.resolve()) for s in sources):
            return root / rel
    name = ref.rsplit("/", 1)[-1]
    matches = []
    for s in sources:
        matches += sorted(
            f for f in s.rglob("*")
            if f.is_file() and f.name == name and _visible(f, root)
        )
    if not matches:
        lowered = name.lower()
        for s in sources:
            matches += sorted(
                f for f in s.rglob("*")
                if f.is_file() and f.name.lower() == lowered and _visible(f, root)
            )
    if len(matches) > 1:
        report.add("WARN", "Fichier ambigu : %d correspondances pour une référence, la première est retenue"
                   % len(matches))
    return matches[0] if matches else None


def _under(path, base):
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


def load_pymupdf():
    try:
        import pymupdf
        return pymupdf
    except ImportError:
        pass
    try:
        import fitz
        return fitz if hasattr(fitz, "open") else None
    except ImportError:
        return None


def preflight(files, report, allow, copy_unsupported=False):
    exts = {f.suffix.lower() for f in files}
    tools = []
    if PDF_EXT in exts:
        tools = ["exiftool", "qpdf", "tesseract"] if load_pymupdf() else ["pymupdf", "pdftotext", "exiftool", "qpdf", "tesseract"]
    if exts & IMAGE_EXTS:
        tools += [t for t in ("exiftool", "tesseract") if t not in tools]
    missing = [t for t in tools if not (t == "pymupdf" or find_tool(t))]
    if "pymupdf" in tools:
        missing.insert(0, "pymupdf")
    handled = TEXT_EXTS | OFFICE_EXTS | IMAGE_EXTS | {PDF_EXT}
    unhandled = sorted(e or "(sans extension)" for e in exts - handled)

    if unhandled:
        if copy_unsupported:
            print("Types non gérés copiés TELS QUELS (--copy-unsupported, contenu NON anonymisé) : %s"
                  % ", ".join(unhandled))
            report.add("ATTENTION", "Types non gérés copiés tels quels sur demande : %s" % ", ".join(unhandled))
        else:
            print("Types non gérés, IGNORÉS (non copiés dans DATA) : %s" % ", ".join(unhandled))
            print("  Conseil : convertir les .doc/.rtf avant, par ex. "
                  "soffice --headless --convert-to pdf fichier.doc")
            report.add("WARN", "Types non gérés ignorés : %s" % ", ".join(unhandled))
    if not missing:
        return True
    print("=== Vérifications préalables ===")
    for tool in missing:
        why, win, lin, mac = INSTALL[tool]
        print("Outil manquant : %s (sert à %s)" % (tool, why))
        print("  Windows : %s" % win)
        print("  Linux   : %s" % lin)
        print("  macOS   : %s" % mac)
        report.add("PARTIEL", "Outil manquant : %s (%s)" % (tool, why))
    print("Les fichiers qui ne peuvent pas être vérifiés sans ces outils seront EXCLUS de DATA "
          "(sauf avec --include-unverified).")
    print("Après installation, ouvrez un nouveau terminal.")
    if allow:
        return True
    if sys.stdin is not None and sys.stdin.isatty():
        return input("Continuer quand même ? [o/N] ").strip().lower() in ("o", "oui", "y", "yes")
    print("Arrêt (entrée non interactive). Relancez avec --continue pour forcer.")
    return False


_TOOL_CACHE = {}


def find_tool(name):
    """Chemin d'un outil : PATH, puis dossiers d'installation usuels sous Windows."""
    if name in _TOOL_CACHE:
        return _TOOL_CACHE[name]
    found = shutil.which(name)
    if not found and os.name == "nt":
        env = os.environ
        bases = [
            Path(env.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Packages",
            Path(env.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Links",
            Path(env.get("USERPROFILE", "")) / "scoop" / "shims",
            Path(env.get("USERPROFILE", "")) / "scoop" / "apps",
            Path(env.get("ProgramData", "")) / "chocolatey" / "bin",
        ]
        shallow = [Path(env.get("ProgramFiles", "")), Path(env.get("ProgramFiles(x86)", ""))]
        for base in shallow:
            if base.is_dir():
                for pat in ("*/bin/%s.exe", "*/%s.exe", "*/*/bin/%s.exe"):
                    hit = next(base.glob(pat % name), None)
                    if hit:
                        _TOOL_CACHE[name] = str(hit)
                        return _TOOL_CACHE[name]
        for base in bases:
            if not base.is_dir():
                continue
            try:
                hit = next(base.rglob(name + ".exe"), None)
            except OSError:
                hit = None
            if hit:
                found = str(hit)
                break
    _TOOL_CACHE[name] = found
    return found


def run(cmd):
    cmd = [find_tool(cmd[0]) or cmd[0]] + cmd[1:]
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        return None


def clean_metadata(dst, is_pdf, issues, verified=False):
    """Nettoie les métadonnées avec exiftool (+ qpdf pour les PDF).

    Un échec est consigné : NON VÉRIFIÉ (fichier exclu par défaut), ou PARTIEL si un autre
    contrôle a déjà prouvé que les métadonnées sont vides (verified=True).
    """
    partial = []
    if find_tool("exiftool"):
        r = run(["exiftool", "-all=", "-overwrite_original", str(dst)])
        if r is None or r.returncode != 0:
            partial.append("exiftool a échoué")
    else:
        partial.append("exiftool absent")
    if is_pdf:
        if find_tool("qpdf"):
            tmp = str(dst) + ".tmp"
            r = run(["qpdf", "--linearize", "--object-streams=disable", str(dst), tmp])
            if r is not None and r.returncode in (0, 3) and os.path.exists(tmp):
                os.replace(tmp, str(dst))
            else:
                partial.append("qpdf a échoué")
                if os.path.exists(tmp):
                    os.remove(tmp)
        else:
            partial.append("qpdf absent")
    if partial:
        add_issue(issues, "PARTIEL" if verified else "NON VÉRIFIÉ",
                  "métadonnées non entièrement nettoyées (%s)" % ", ".join(partial))
    return not partial


def add_issue(issues, level, msg):
    if (level, msg) not in issues:
        issues.append((level, msg))


def unique_path(path):
    if not path.exists():
        return path
    n = 2
    while True:
        cand = path.with_name("%s_%d%s" % (path.stem, n, path.suffix))
        if not cand.exists():
            return cand
        n += 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="Anonymise un dossier d'évaluation.")
    ap.add_argument("racine")
    ap.add_argument("--csv")
    ap.add_argument("--data", default="DATA")
    ap.add_argument("--continue", dest="force", action="store_true")
    ap.add_argument("--purge", action="store_true")
    ap.add_argument("--salt", default="")
    ap.add_argument("--include-unverified", dest="include_unverified", action="store_true",
                    help="garde dans DATA les fichiers impossibles à vérifier (RISQUE : peuvent contenir des noms)")
    ap.add_argument("--copy-unsupported", dest="copy_unsupported", action="store_true",
                    help="copie tels quels les types non gérés (RISQUE : contenu NON anonymisé)")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    root = Path(args.racine)
    report = Report()
    try:
        return process(root, args, report)
    except BatchError as e:
        print("Erreur : %s" % e, file=sys.stderr)
        return 1


def process(root, args, report):
    if not root.is_dir():
        raise BatchError("Dossier introuvable : %s" % root)
    data = root / args.data
    csv_path = find_csv(root, args.csv)
    header, rows, cols = read_list(csv_path)
    sources = source_dirs(root, data.name)

    def cell(row, key):
        i = cols.get(key)
        return row[i].strip() if i is not None and i < len(row) else ""

    # Index étudiants et groupes dans l'ordre du CSV
    students = {}  # clé -> dict(n, nom, prenom)
    groups = {}
    entries = []  # (row, etu, grp, [refs])
    for row in rows:
        nom, prenom = cell(row, "nom"), cell(row, "prenom")
        if not nom and not prenom:
            continue
        key = (normalize_header(nom), normalize_header(prenom))
        if key not in students:
            students[key] = {"n": len(students) + 1, "nom": nom, "prenom": prenom}
        grp = None
        gval = cell(row, "groupe")
        if gval:
            gkey = (gval.casefold(), cell(row, "classe").casefold())
            if gkey not in groups:
                groups[gkey] = len(groups) + 1
            grp = groups[gkey]
        refs = [r.strip() for r in cell(row, "fichier").split("|") if r.strip()]
        entries.append((row, students[key]["n"], grp, refs, cell(row, "classe")))

    members = {}  # groupe -> numéros d'étudiants
    for _, n, g, _, _ in entries:
        if g and n not in members.setdefault(g, []):
            members[g].append(n)

    # Résolution des fichiers (aucune écriture)
    plan = {}  # chemin -> {"etus": set, "grps": [..], "refs": [..]}
    order = []
    ref_path = {}  # (ligne, ref) -> chemin
    for idx, (row, n, g, refs, classe) in enumerate(entries):
        srcs = sources
        if classe:
            srcs = [s for s in sources if s.name.casefold() == classe.casefold()]
            if not srcs:
                report.add("WARN", "Classe '%s' (etu%d) : dossier introuvable, recherche dans tous" % (classe, n))
                srcs = sources
        for ref in refs:
            path = find_file(ref, root, srcs, report)
            if path is None:
                report.add("INTROUVABLE", "fichier référencé par etu%d introuvable" % n)
                continue
            ref_path[(idx, ref)] = path
            info = plan.get(path)
            if info is None:
                info = plan[path] = {"etus": [], "grps": []}
                order.append(path)
            if n not in info["etus"]:
                info["etus"].append(n)
            if g and g not in info["grps"]:
                info["grps"].append(g)

    if not preflight(order, report, args.force, args.copy_unsupported):
        return 1

    if data.exists():
        if any(data.iterdir()):
            if not (data / "liste_anonyme.csv").is_file():
                raise BatchError("%s existe et n'est pas un dossier généré par ce script." % data)
            if not args.purge:
                raise BatchError("%s existe déjà : relancez avec --purge pour le vider et recommencer." % data)
            shutil.rmtree(str(data))
    data.mkdir(parents=True, exist_ok=True)

    # Noms et destinations
    by_n = {s["n"]: s for s in students.values()}
    all_nums = sorted(by_n)
    scrub_name = build_name_scrubber(list(students.values()))
    detector = LeakDetector(
        [("etu%d" % s["n"], s["prenom"], s["nom"]) for s in students.values()]
    )

    def make_pseudonymizer(owners):
        p = Pseudonymizer(args.salt)
        for n in all_nums:
            p.add_identity(by_n[n]["prenom"], by_n[n]["nom"], "etu%d" % n)
        for n in owners:  # les propriétaires l'emportent sur les homonymes
            p.add_identity(by_n[n]["prenom"], by_n[n]["nom"], "etu%d" % n, owner=True)
        return p

    results = {}  # chemin -> nom anonymisé relatif à DATA (str) ou None
    for path in order:
        info = plan[path]
        rel = path.relative_to(root)
        issues = []
        grp = info["grps"][0] if info["grps"] else None
        if len(info["grps"]) > 1:
            add_issue(issues, "WARN", "référencé dans plusieurs groupes, retenu gr%d" % grp)
        if grp:
            owners = sorted(members[grp])
            prefix = "gr%d-etu%s-" % (grp, "_".join(str(n) for n in owners))
        else:
            owners = sorted(info["etus"])
            prefix = "etu%s-" % "_".join(str(n) for n in owners)
            if len(owners) > 1:
                add_issue(issues, "WARN", "partagé sans groupe par plusieurs étudiants")
        info["owners"] = owners
        ext = path.suffix.lower()
        stem = scrub_name(path.stem) or "fichier"
        newname = prefix + stem + path.suffix

        p = make_pseudonymizer(owners)
        sub = [scrub_name(part) or "dossier" for part in rel.parent.parts[1:]]
        dst_dir = data.joinpath(*(rel.parent.parts[:1] + tuple(sub)))
        dst = unique_path(dst_dir / newname)
        outcome, forced = None, False
        try:
            if ext == PDF_EXT:
                outcome = handle_pdf(path, dst, p, issues)
            elif ext in IMAGE_EXTS:
                outcome = handle_image(path, dst, p, issues)
            elif ext in OFFICE_EXTS or ext in TEXT_EXTS:
                anonymize_file(path, dst, p)
                outcome = dst
            elif args.copy_unsupported:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(path), str(dst))
                outcome, forced = dst, True
                add_issue(issues, "ATTENTION", "type non géré copié tel quel sur demande : "
                          "contenu NON anonymisé et NON vérifié")
            else:
                add_issue(issues, "NON COPIÉ", "type non géré, ignoré")
        except Exception as e:  # un fichier défectueux ne doit pas tout arrêter
            add_issue(issues, "ERREUR", "traitement impossible (%s)" % e.__class__.__name__)
            if dst.exists():
                dst.unlink()
            outcome = None

        label = (outcome or dst).relative_to(data).as_posix()
        if outcome is not None and not forced:
            verify_output(outcome, data, detector, issues)
        leak = any(lv == "FUITE" for lv, _ in issues)
        unverified = any(lv == "NON VÉRIFIÉ" for lv, _ in issues)
        if outcome is not None and (leak or (unverified and not args.include_unverified)):
            if outcome.exists():
                outcome.unlink()
            outcome = None
            add_issue(issues, "NON COPIÉ", "exclu de DATA (%s)"
                      % ("informations personnelles détectées" if leak else "contenu impossible à vérifier"))
        for level, msg in issues:
            if level == "NON VÉRIFIÉ" and outcome is not None:
                level = "INCLUS NON VÉRIFIÉ"
            report.add(level, "%s : %s" % (label, msg))
        results[path] = outcome.relative_to(data).as_posix() if outcome else None

    for d in sorted((x for x in data.rglob("*") if x.is_dir()), key=lambda x: -len(x.parts)):
        if not any(d.iterdir()):
            d.rmdir()

    # Listes
    by_grp = {}
    for path in order:
        g = plan[path]["grps"][0] if plan[path]["grps"] else None
        if g and results[path]:
            by_grp.setdefault(g, []).append(results[path])

    corr_rows = []
    liste = []
    seen = set()
    for idx, (row, n, g, refs, _) in enumerate(entries):
        files = []
        for ref in refs:
            path = ref_path.get((idx, ref))
            if path and results.get(path) and results[path] not in files:
                files.append(results[path])
        for f in by_grp.get(g, []):
            if f not in files:
                files.append(f)
        padded = list(row) + [""] * (len(header) - len(row))
        classes = []
        for f in files:
            if classe_of(f) not in classes:
                classes.append(classe_of(f))
        corr_rows.append(padded + [str(n), "gr%d" % g if g else "", "|".join(files), "|".join(classes)])
        for f in files or [""]:
            line = ("etu%d" % n, "gr%d" % g if g else "", f, classe_of(f))
            if line not in seen:
                seen.add(line)
                liste.append(line)

    write_csv(data / "liste_anonyme.csv", ["index_etu", "index_groupe", "fichier_anonymise", "classe"], liste)
    write_csv(root / "correspondance.csv",
              list(header) + ["index_etu", "index_groupe", "fichier_anonymise", "classe"], corr_rows)

    write_report(root, report, len(students), len(order),
                 sum(1 for v in results.values() if v))
    return 0


def build_name_scrubber(students):
    """Retourne une fonction qui retire noms et prénoms d'un nom de fichier/dossier.

    Identités complètes toujours retirées ; un mot isolé n'est retiré que s'il n'est pas
    ambigu (mot courant) ; le contrôle final signale ceux qui restent.
    """
    p = Pseudonymizer()
    for s in students:
        p.add_identity(s["prenom"], s["nom"], "")

    def scrub(text):
        spans = [(a, b, " ") for a, b, _ in p.name_spans(text)]
        if not spans:
            return text
        text = _splice(text, spans)
        text = re.sub(r"(?:[\s_\-–]*[-_–][\s_\-–]*)+", " - ", text)
        text = re.sub(r"\s{2,}", " ", text).strip(" -_–.,")
        return text

    return scrub


def classe_of(rel):
    """Classe = dossier source (premier niveau) du fichier anonymisé."""
    return rel.split("/", 1)[0] if "/" in rel else ""


OCR_ZOOM = 3


def ocr_words(img_path):
    """Mots reconnus [{text, box, line}] par tesseract (local), ou None si OCR indisponible/en échec."""
    if not find_tool("tesseract"):
        return None
    r = None
    for lang in ("fra+eng", None):
        cmd = ["tesseract", str(img_path), "stdout"] + (["-l", lang] if lang else []) + ["tsv"]
        r = run(cmd)
        if r is not None and r.returncode == 0:
            break
    else:
        return None
    words = []
    for line in r.stdout.decode("utf-8", "replace").splitlines()[1:]:
        cols = line.split("\t")
        if len(cols) < 12 or cols[0] != "5" or not cols[11].strip():
            continue
        try:
            box = tuple(int(cols[i]) for i in (6, 7, 8, 9))
        except ValueError:
            continue
        words.append({"text": cols[11].strip(), "box": box, "line": tuple(cols[2:5])})
    return words


def ocr_text(words):
    """Texte reconstitué des mots OCR et propriétaire (indice de mot, -1 = séparateur) de chaque caractère."""
    text, owner, prev = [], [], None
    for i, w in enumerate(words):
        if prev is not None:
            text.append("\n" if w["line"] != prev else " ")
            owner.append(-1)
        text.append(w["text"])
        owner.extend([i] * len(w["text"]))
        prev = w["line"]
    return "".join(text), owner


def ocr_matches(words, p):
    """[(remplacement, [boîtes des mots])] pour les noms/coordonnées reconnus par OCR."""
    text, owner = ocr_text(words)
    out = []
    for a, b, rep in find_spans(text, p):
        idx = sorted({owner[k] for k in range(a, b) if owner[k] >= 0})
        if idx:
            out.append((rep, [words[i]["box"] for i in idx]))
    return out


def ocr_pdf_page(fitz, page, p=None):
    """OCR d'une page : (mots, rectangles à caviarder) ou (None, None) si OCR indisponible."""
    pix = page.get_pixmap(matrix=fitz.Matrix(OCR_ZOOM, OCR_ZOOM))
    with tempfile.TemporaryDirectory() as td:
        img = os.path.join(td, "page.png")
        pix.save(img)
        words = ocr_words(img)
    if words is None:
        return None, None
    rects = []
    if p is not None:
        back = ~fitz.Matrix(OCR_ZOOM, OCR_ZOOM) * page.derotation_matrix
        for rep, boxes in ocr_matches(words, p):
            for k, (l, t, w, h) in enumerate(boxes):
                rects.append((fitz.Rect(l, t, l + w, t + h) * back, rep if k == 0 else ""))
    return words, rects


def _search_groups(page, needle):
    """[(rect, utilise_remplacement)] pour un texte ; mot par mot si le texte est coupé."""
    needle = " ".join(needle.split())
    rects = page.search_for(needle)
    if rects:
        return [(r, True) for r in rects]
    out = []
    for i, word in enumerate(needle.split()):
        out += [(r, i == 0) for r in page.search_for(word)]
    return out


def redact_pdf(fitz, path, dst, p, issues):
    """Caviarde noms et données personnelles en conservant le format PDF ; OCR des pages sans texte."""
    doc = fitz.open(str(path))
    try:
        if doc.needs_pass:
            add_issue(issues, "NON VÉRIFIÉ", "PDF protégé par mot de passe, contenu illisible")
            return None
        for number, page in enumerate(doc, 1):
            text = page.get_text()
            claimed, targets, pixels = [], [], fitz.PDF_REDACT_IMAGE_NONE
            if text.strip():
                for a, b, rep in find_spans(text, p):
                    for rect, first in _search_groups(page, text[a:b]):
                        targets.append((rect, rep if first else ""))
            else:
                words, rects = ocr_pdf_page(fitz, page, p)
                if words is None:
                    add_issue(issues, "NON VÉRIFIÉ",
                              "page %d sans texte (scannée ?) : OCR indisponible ou en échec" % number)
                else:
                    targets, pixels = rects, fitz.PDF_REDACT_IMAGE_PIXELS
                    add_issue(issues, "ATTENTION",
                              "page %d lue par OCR : masquage best-effort, une faute de lecture peut laisser un nom" % number)
            for rect, rep in targets:
                if any(rect in big for big in claimed):
                    continue
                claimed.append(rect)
                page.add_redact_annot(
                    rect, text=rep, fill=(1, 1, 1),
                    fontsize=max(6, min(11, rect.height * 0.8)),
                )
            if claimed:
                page.apply_redactions(images=pixels)
        doc.set_metadata({})
        try:
            doc.del_xml_metadata()
        except Exception:
            pass
        dst.parent.mkdir(parents=True, exist_ok=True)
        doc.save(str(dst), garbage=4, deflate=True)
    finally:
        doc.close()
    clean_metadata(dst, True, issues, verified=pdf_metadata_ok(fitz, dst))
    add_issue(issues, "ATTENTION", "PDF caviardé : les noms dessinés dans des images ne sont pas détectés")
    return dst


def pdf_metadata_ok(fitz, path):
    try:
        doc = fitz.open(str(path))
        try:
            md = doc.metadata or {}
            xmp = doc.get_xml_metadata() if hasattr(doc, "get_xml_metadata") else ""
        finally:
            doc.close()
    except Exception:
        return False
    return not any(md.get(k) for k in ("author", "title", "subject", "keywords")) and not (xmp or "").strip()


def handle_pdf(path, dst, p, issues):
    fitz = load_pymupdf()
    if fitz:
        return redact_pdf(fitz, path, dst, p, issues)
    if find_tool("pdftotext"):
        r = run(["pdftotext", "-enc", "UTF-8", "-layout", str(path), "-"])
        text = r.stdout.decode("utf-8", "replace") if r is not None and r.returncode == 0 else ""
        if text.strip():
            out = unique_path(dst.with_suffix(".txt"))
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(str(out), "w", encoding="utf-8", newline="") as f:
                f.write(scrub_text(text, p))
            return out
        add_issue(issues, "NON VÉRIFIÉ", "aucun texte extrait (PDF scanné ?) : installer pymupdf et tesseract")
    else:
        add_issue(issues, "NON VÉRIFIÉ", "PDF copié sans anonymisation du contenu (ni pymupdf ni pdftotext)")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(str(path), str(dst))
    clean_metadata(dst, True, issues)
    return dst


_RECODABLE = {".png", ".jpg", ".jpeg"}


def handle_image(path, dst, p, issues):
    """Copie l'image, masque par OCR les noms reconnus (PyMuPDF requis), nettoie les métadonnées."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    fitz = load_pymupdf()
    out = None
    if fitz:
        try:
            out = _mask_image(fitz, path, dst, p)
        except Exception as e:
            add_issue(issues, "NON VÉRIFIÉ", "masquage OCR impossible (%s)" % e.__class__.__name__)
    if out is None:
        out = dst
        shutil.copyfile(str(path), str(out))
    clean_metadata(out, False, issues)
    add_issue(issues, "ATTENTION", "image : visages et écriture manuscrite non détectés par l'OCR")
    return out


def _mask_image(fitz, path, dst, p):
    pix = fitz.Pixmap(str(path))
    if pix.colorspace is None or pix.colorspace.n != 3:
        pix = fitz.Pixmap(fitz.csRGB, pix)
    if pix.alpha:
        pix = fitz.Pixmap(pix, 0)
    with tempfile.TemporaryDirectory() as td:
        tmp = os.path.join(td, "img.png")
        pix.save(tmp)
        words = ocr_words(tmp)
    if not words:
        return None
    matches = ocr_matches(words, p)
    if not matches:
        return None
    for _, boxes in matches:
        for l, t, w, h in boxes:
            pix.set_rect(fitz.IRect(l - 2, t - 2, l + w + 2, t + h + 2), (255, 255, 255))
    out = dst if dst.suffix.lower() in _RECODABLE else dst.with_suffix(".png")
    try:
        pix.save(str(out))
    except Exception:
        out = dst.with_suffix(".png")
        pix.save(str(out))
    return out


_SENSITIVE_TAGS = re.compile(
    r"(?im)^\[[^\]]*\]\s*(?:Artist|Author|Creator|Copyright|OwnerName|CameraOwnerName|By-?line|"
    r"XPAuthor|XPComment|UserComment|SerialNumber|GPS\w*)\b"
)


def verify_output(dst, data, detector, issues):
    """Contrôle final d'un fichier produit : chemin, contenu inspectable et métadonnées.

    Ajoute des issues (jamais le texte détecté) : FUITE (info personnelle trouvée),
    NON VÉRIFIÉ (contenu non contrôlable), WARN (mot ambigu).
    """
    def check(text, where):
        for label, kind in detector.scan(text):
            who = " (%s)" % label if label else ""
            if kind == "AMBIGU":
                add_issue(issues, "WARN", "%s : %s%s, à vérifier" % (where, leak_label(kind), who))
            else:
                add_issue(issues, "FUITE", "%s : %s détecté%s" % (where, leak_label(kind), who))

    check("\n".join(dst.relative_to(data).parts), "chemin")
    ext = dst.suffix.lower()
    try:
        if ext in TEXT_EXTS:
            check(read_text(dst), "contenu")
        elif ext in OFFICE_EXTS:
            check(extract_office_text(dst), "contenu")
        elif ext == PDF_EXT:
            _verify_pdf(dst, check, issues)
        elif ext in IMAGE_EXTS:
            _verify_image(dst, check, issues)
        else:
            add_issue(issues, "NON VÉRIFIÉ", "type non vérifiable")
    except Exception as e:
        add_issue(issues, "NON VÉRIFIÉ", "vérification impossible (%s)" % e.__class__.__name__)


def _verify_pdf(dst, check, issues):
    fitz = load_pymupdf()
    if fitz:
        doc = fitz.open(str(dst))
        try:
            for number, page in enumerate(doc, 1):
                text = page.get_text()
                if not text.strip():
                    words, _ = ocr_pdf_page(fitz, page)
                    if words is None:
                        add_issue(issues, "NON VÉRIFIÉ",
                                  "page %d sans texte (scannée ?) : OCR indisponible ou en échec" % number)
                        continue
                    text = ocr_text(words)[0]
                check(text, "contenu (page %d)" % number)
            md = doc.metadata or {}
            if any(md.get(k) for k in ("author", "title", "subject", "keywords")):
                add_issue(issues, "FUITE", "métadonnées : champ auteur/titre/sujet/mots-clés non vide")
            check("\n".join(str(v) for v in md.values() if v), "métadonnées")
            xmp = doc.get_xml_metadata() if hasattr(doc, "get_xml_metadata") else ""
            if (xmp or "").strip():
                check(xmp, "métadonnées XMP")
                add_issue(issues, "NON VÉRIFIÉ", "métadonnées XMP présentes")
        finally:
            doc.close()
        return
    r = run(["pdftotext", "-enc", "UTF-8", str(dst), "-"]) if find_tool("pdftotext") else None
    text = r.stdout.decode("utf-8", "replace") if r is not None and r.returncode == 0 else ""
    if text.strip():
        check(text, "contenu")
    else:
        add_issue(issues, "NON VÉRIFIÉ", "contenu PDF non vérifiable (pymupdf/pdftotext/OCR indisponibles)")


def _verify_image(dst, check, issues):
    words = ocr_words(dst)
    if words is None:
        add_issue(issues, "NON VÉRIFIÉ", "texte de l'image non vérifiable : OCR (tesseract) indisponible ou en échec")
    else:
        check(ocr_text(words)[0], "contenu (OCR)")
    r = run(["exiftool", "-a", "-s", "-G1", str(dst)]) if find_tool("exiftool") else None
    if r is None or r.returncode != 0:
        add_issue(issues, "NON VÉRIFIÉ", "métadonnées non vérifiables (exiftool absent ou en échec)")
        return
    out = "\n".join(
        l for l in r.stdout.decode("utf-8", "replace").splitlines()
        if not l.startswith(("[System]", "[ExifTool]"))
    )
    if _SENSITIVE_TAGS.search(out):
        add_issue(issues, "FUITE", "métadonnées : auteur, copyright, numéro de série ou GPS présents")
    check(out, "métadonnées")


def write_csv(path, header, rows):
    with open(str(path), "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter=SEP, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def write_report(root, report, n_students, n_files, n_copied):
    lines = [
        "RAPPORT D'ANONYMISATION",
        "Étudiants : %d - fichiers référencés trouvés : %d - sortis dans DATA : %d"
        % (n_students, n_files, n_copied),
        "Les fichiers sont désignés par leur nom anonymisé ; aucun nom détecté n'est affiché.",
        "",
    ]
    for level in ("INTROUVABLE", "FUITE", "NON VÉRIFIÉ", "INCLUS NON VÉRIFIÉ", "NON COPIÉ",
                  "PARTIEL", "ERREUR", "WARN", "ATTENTION"):
        items = report.of(level)
        if items:
            lines.append("%s (%d)" % (level, len(items)))
            lines += ["  - " + m for m in items]
            lines.append("")
    lines += [
        "RAPPEL : les noms dessinés dans des images, visages et écriture manuscrite ne sont pas détectés ;",
        "l'OCR peut se tromper. Relisez les fichiers avant de les soumettre à une IA.",
        "Ce rapport et correspondance.csv sont CONFIDENTIELS : ne les partagez pas.",
    ]
    text = "\n".join(lines) + "\n"
    (root / "rapport.txt").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    sys.exit(main())
