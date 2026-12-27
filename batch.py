#!/usr/bin/env python3
"""Anonymisation par lot d'un dossier d'évaluation.

Usage : python batch.py Eval-Nom [--csv liste.csv] [--data DATA] [--continue] [--purge] [--salt x]
"""

import argparse
import csv
import io
import os
import shutil
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

from anonymize import (
    EMAIL_RE, IBAN_RE, OFFICE_EXTS, PHONE_FR_RE, PHONE_INTL_RE, TEXT_EXTS, Pseudonymizer, anonymize_file, detect_delimiter,
    normalize_header, read_text, scrub_text,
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
        report.add("WARN", "Fichier ambigu '%s' : %d correspondances, retenu %s"
                   % (ref, len(matches), matches[0].relative_to(root).as_posix()))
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


def preflight(files, report, allow):
    exts = {f.suffix.lower() for f in files}
    tools = []
    if PDF_EXT in exts:
        tools = ["exiftool", "qpdf"] if load_pymupdf() else ["pymupdf", "pdftotext", "exiftool", "qpdf"]
    elif exts & IMAGE_EXTS:
        tools = ["exiftool"]
    missing = [t for t in tools if not (t == "pymupdf" or find_tool(t))]
    if "pymupdf" in tools:
        missing.insert(0, "pymupdf")
    handled = TEXT_EXTS | OFFICE_EXTS | IMAGE_EXTS | {PDF_EXT}
    unhandled = sorted(e or "(sans extension)" for e in exts - handled)

    if not missing and not unhandled:
        return True
    print("=== Vérifications préalables ===")
    for tool in missing:
        why, win, lin, mac = INSTALL[tool]
        print("Outil manquant : %s (sert à %s)" % (tool, why))
        print("  Windows : %s" % win)
        print("  Linux   : %s" % lin)
        print("  macOS   : %s" % mac)
        report.add("PARTIEL", "Outil manquant : %s (%s)" % (tool, why))
    if missing:
        print("Après installation, ouvrez un nouveau terminal.")
    if unhandled:
        print("Types non gérés (copiés tels quels) : %s" % ", ".join(unhandled))
        print("  Conseil : convertir les .doc/.rtf avant, par ex. "
              "soffice --headless --convert-to pdf fichier.doc")
        report.add("WARN", "Types non gérés : %s" % ", ".join(unhandled))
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


def clean_metadata(dst, is_pdf, report, label):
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
        report.add("PARTIEL", "%s : métadonnées non entièrement nettoyées (%s)"
                   % (label, ", ".join(partial)))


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
                report.add("INTROUVABLE", "%s (étudiant etu%d)" % (ref, n))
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

    if not preflight(order, report, args.force):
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
    def names_for(p, nums):
        by_n = {s["n"]: s for s in students.values()}
        for n in nums:
            s = by_n[n]
            rep = "etu%d" % n
            p.add_name("%s %s" % (s["prenom"], s["nom"]), rep)
            p.add_name("%s %s" % (s["nom"], s["prenom"]), rep)
            p.add_name(s["nom"], rep)
            p.add_name(s["prenom"], rep)

    all_nums = sorted(s["n"] for s in students.values())
    scrub_name = build_name_scrubber(list(students.values()))
    results = {}  # chemin -> nom anonymisé relatif à DATA (str) ou None
    for path in order:
        info = plan[path]
        rel = path.relative_to(root)
        grp = info["grps"][0] if info["grps"] else None
        if len(info["grps"]) > 1:
            report.add("WARN", "%s référencé dans plusieurs groupes, retenu gr%d" % (rel.as_posix(), grp))
        if grp:
            owners = sorted(members[grp])
            prefix = "gr%d-etu%s-" % (grp, "_".join(str(n) for n in owners))
        else:
            owners = sorted(info["etus"])
            prefix = "etu%s-" % "_".join(str(n) for n in owners)
            if len(owners) > 1:
                report.add("WARN", "%s partagé sans groupe par plusieurs étudiants" % rel.as_posix())
        info["owners"] = owners
        ext = path.suffix.lower()
        stem = scrub_name(path.stem) or "fichier"
        newname = prefix + stem + path.suffix

        p = Pseudonymizer(args.salt)
        names_for(p, all_nums)
        names_for(p, owners)  # les propriétaires l'emportent sur les homonymes

        sub = [scrub_name(part) or "dossier" for part in rel.parent.parts[1:]]
        dst_dir = data.joinpath(*(rel.parent.parts[:1] + tuple(sub)))
        dst = unique_path(dst_dir / newname)
        label = rel.as_posix()
        outcome = None
        try:
            if ext == PDF_EXT:
                outcome = handle_pdf(path, dst, p, label, report)
            elif ext in IMAGE_EXTS:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(path), str(dst))
                clean_metadata(dst, False, report, label)
                outcome = dst
                report.add("ATTENTION", "%s : image copiée, texte/visages non anonymisés" % label)
            elif anonymize_file(path, dst, p):
                outcome = dst
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(path), str(dst))
                outcome = dst
                report.add("WARN", "%s : type non géré, copié tel quel" % label)
        except Exception as e:  # un fichier défectueux ne doit pas tout arrêter
            report.add("ERREUR", "%s : %s" % (label, e))
            if dst.exists():
                dst.unlink()
        results[path] = outcome.relative_to(data).as_posix() if outcome else None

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


_PARTICLES = {"de", "du", "des", "la", "le", "les", "van", "von", "der", "den", "el", "al", "ben"}


def _fold(text):
    """Minuscules sans accents, même longueur que le texte d'origine."""
    out = []
    for c in text:
        d = unicodedata.normalize("NFD", c)
        out.append((d[0] if d else c).lower())
    return "".join(out)


def build_name_scrubber(students):
    """Retourne une fonction qui retire noms et prénoms d'un nom de fichier/dossier."""
    phrases, tokens = set(), set()
    for s in students:
        for value in (s["nom"], s["prenom"], "%s %s" % (s["prenom"], s["nom"]),
                      "%s %s" % (s["nom"], s["prenom"])):
            value = " ".join(value.split())
            if len(value) >= 3:
                phrases.add(_fold(value))
        for part in re.split(r"[\s\-'’_.]+", "%s %s" % (s["nom"], s["prenom"])):
            f = _fold(part)
            if len(f) >= 3 and f not in _PARTICLES:
                tokens.add(f)
    words = sorted(phrases | tokens, key=len, reverse=True)
    if not words:
        return lambda text: text
    rx = re.compile(
        r"(?<![^\W_])(?:%s)(?![^\W_])" % "|".join(
            r"\s+".join(re.escape(w) for w in x.split()) for x in words)
    )

    def scrub(text):
        folded = _fold(text)
        spans = [m.span() for m in rx.finditer(folded)]
        if not spans:
            return text
        for a, z in reversed(spans):
            text = text[:a] + " " + text[z:]
        text = re.sub(r"(?:[\s_\-–]*[-_–][\s_\-–]*)+", " - ", text)
        text = re.sub(r"\s{2,}", " ", text).strip(" -_–.,")
        return text

    return scrub


def classe_of(rel):
    """Classe = dossier source (premier niveau) du fichier anonymisé."""
    return rel.split("/", 1)[0] if "/" in rel else ""


def redact_pdf(fitz, path, dst, p, label, report):
    """Caviarde noms et données personnelles en conservant le format PDF."""
    variants = sorted(p.names.items(), key=lambda kv: len(kv[0]), reverse=True)
    doc = fitz.open(str(path))
    try:
        if not any(page.get_text().strip() for page in doc):
            report.add("NON COPIÉ", "%s : aucun texte extrait (PDF scanné ?)" % label)
            return None
        for page in doc:
            targets = [(name, rep) for name, rep in variants]
            text = page.get_text()
            for rx, rep in ((EMAIL_RE, None), (IBAN_RE, p.pseudo("IBAN", "")),
                            (PHONE_FR_RE, p.pseudo("TEL", "")), (PHONE_INTL_RE, p.pseudo("TEL", ""))):
                for m in rx.finditer(text):
                    targets.append((m.group(0), rep or p.pseudo("EMAIL", m.group(0))))
            claimed = []
            for needle, rep in targets:
                for rect in page.search_for(needle):
                    if any(rect in big for big in claimed):
                        continue
                    claimed.append(rect)
                    page.add_redact_annot(
                        rect, text=rep, fill=(1, 1, 1),
                        fontsize=max(6, min(11, rect.height * 0.8)),
                    )
            if claimed:
                page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)
        doc.set_metadata({})
        try:
            doc.del_xml_metadata()
        except Exception:
            pass
        dst.parent.mkdir(parents=True, exist_ok=True)
        doc.save(str(dst), garbage=4, deflate=True)
    finally:
        doc.close()
    clean_metadata(dst, True, report, label)
    report.add("ATTENTION", "%s : PDF caviardé, vérifier le résultat (noms dans les images non détectés)" % label)
    return dst


def handle_pdf(path, dst, p, label, report):
    fitz = load_pymupdf()
    if fitz:
        return redact_pdf(fitz, path, dst, p, label, report)
    if find_tool("pdftotext"):
        r = run(["pdftotext", "-enc", "UTF-8", "-layout", str(path), "-"])
        text = r.stdout.decode("utf-8", "replace") if r is not None and r.returncode == 0 else ""
        if not text.strip():
            report.add("NON COPIÉ", "%s : aucun texte extrait (PDF scanné ?)" % label)
            return None
        out = dst.with_suffix(".txt")
        out = unique_path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(str(out), "w", encoding="utf-8", newline="") as f:
            f.write(scrub_text(text, p))
        return out
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(str(path), str(dst))
    clean_metadata(dst, True, report, label)
    report.add("ATTENTION", "%s : PDF copié, contenu non anonymisé (pdftotext absent)" % label)
    return dst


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
        "",
    ]
    for level in ("INTROUVABLE", "NON COPIÉ", "PARTIEL", "ERREUR", "WARN", "ATTENTION"):
        items = report.of(level)
        if items:
            lines.append("%s (%d)" % (level, len(items)))
            lines += ["  - " + m for m in items]
            lines.append("")
    lines += [
        "RAPPEL : le texte présent dans les images et les PDF scannés n'est PAS anonymisé ;",
        "relisez les fichiers avant de les soumettre à une IA.",
        "Ce rapport et correspondance.csv sont CONFIDENTIELS : ne les partagez pas.",
    ]
    text = "\n".join(lines) + "\n"
    (root / "rapport.txt").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    sys.exit(main())
