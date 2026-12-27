# anonymizer

Scripts Python pour anonymiser des travaux d'étudiants **avant** de les soumettre à une IA.
Python 3.8+, bibliothèque standard uniquement (PyMuPDF est une dépendance facultative pour garder le format PDF).

- `anonymize.py` : module et CLI pour anonymiser un fichier.
- `batch.py` : anonymise un dossier d'évaluation complet à partir d'une liste CSV d'étudiants.

## Prérequis

Python 3.8 ou plus récent. Outils externes (nécessaires pour traiter PDF et images) :

| Outil | Rôle | Windows (PowerShell) | Linux | macOS |
|---|---|---|---|---|
| `pdftotext` | extraire le texte des PDF | `winget install oschwartz10612.Poppler` (ou `scoop install poppler`, si [Scoop](https://scoop.sh) est installé) | `sudo apt install poppler-utils` | `brew install poppler` |
| `exiftool` | effacer les métadonnées des images et PDF | `winget install OliverBetz.ExifTool` | `sudo apt install libimage-exiftool-perl` | `brew install exiftool` |
| `qpdf` | réécrire les PDF pour supprimer les anciennes métadonnées | `winget install QPDF.QPDF` | `sudo apt install qpdf` | `brew install qpdf` |

Pour **conserver le format PDF** (noms caviardés dans le PDF), installez aussi PyMuPDF : `pip install pymupdf`. Sans lui, les PDF sont convertis en `.txt` anonymisé.

Après l'installation, **ouvrez un nouveau terminal** pour que le `PATH` soit mis à jour.
Le script vérifie la présence des outils au démarrage et indique ce qui manque.

## Structure du dossier d'évaluation

```
Eval-Nom/
├── liste.csv            # un seul .csv à la racine (hors correspondance.csv)
├── 5A/                  # dossiers sources : tout sous-dossier sauf DATA et ceux commençant par "."
│   ├── tp1.odt
│   └── sous-dossier/page.html
├── 5B/
└── DATA/                # créé par le script
```

## Format du CSV

Séparateur détecté automatiquement (`,` `;` tabulation `|`). En-têtes insensibles à la casse et aux accents :

| Colonne | |
|---|---|
| `nom` | obligatoire |
| `prenom` | obligatoire |
| `groupe` | facultatif (vide = travail individuel) |
| `classe` | facultatif : dossier source (ex. `5A`) où chercher le fichier ; un même `groupe` dans deux classes = deux groupes distincts |
| `fichier` | obligatoire : nom ou chemin relatif à la racine (`5A/tp1.odt`) ; plusieurs fichiers séparés par `\|` |

```
nom;prenom;groupe;fichier
Dupont;Jean;;5A/tp1.odt|page.html
Durand;Zoé;GA;rapport.pdf
Martin;Paul;GA;rapport.pdf
```

Un même fichier peut figurer sur plusieurs lignes (travail de groupe). Les fichiers non référencés ne sont jamais copiés.

Un dossier complet est fourni dans [`examples/Eval-Exemple`](examples/Eval-Exemple) (avec son `liste.csv`) : `python batch.py examples/Eval-Exemple`.

## Utilisation

```
python batch.py Eval-Nom
py batch.py Eval-Nom                  # Windows
python batch.py Eval-Nom --csv liste.csv
python batch.py Eval-Nom --continue   # poursuivre malgré outils manquants / types non gérés (sans question)
python batch.py Eval-Nom --purge      # vide DATA (déjà généré) puis recommence ; sans --purge, un DATA existant bloque
python batch.py Eval-Nom --data DATA --salt secret
```

Si des outils manquent ou si des types ne sont pas gérés, le script le signale puis demande
« Continuer quand même ? [o/N] » (ou s'arrête si l'entrée n'est pas interactive, sauf avec `--continue`).

Anonymisation d'un seul fichier :

```
python anonymize.py entree [-o sortie] [--columns a,b] [--salt x]
```

### Renommage

- Étudiants numérotés `etu1`, `etu2`… dans l'ordre du CSV ; groupes `gr1`, `gr2`…
- Fichier individuel : `etuN-<nom>` ; fichier de groupe : `grM-etuA_B_C-<nom>` (tous les membres du groupe).
- L'arborescence est conservée : `DATA/5A/sous-dossier/…`.
- Les noms et prénoms présents dans le nom d'origine des fichiers (et des sous-dossiers) sont retirés : `Zoé Durand - fiche panda.pdf` → `etu2-fiche panda.pdf`.
- Dans le contenu, « Prénom Nom », « Nom Prénom », nom et prénom sont remplacés par `etuN`.

## Fichiers produits

| Fichier | Contenu | Partageable avec l'IA |
|---|---|---|
| `DATA/…` | travaux anonymisés | oui |
| `DATA/liste_anonyme.csv` | `index_etu;index_groupe;fichier_anonymise;classe` (classe = dossier source, ex. `5A`) | oui |
| `correspondance.csv` | CSV d'origine + `index_etu`, `index_groupe`, `fichier_anonymise`, `classe` | **NON – confidentiel** |
| `rapport.txt` | fichiers introuvables, non copiés, partiels, avertissements | **NON – confidentiel** |

Séparateur `;`, encodage UTF-8.

## Traitement par type de fichier

- **CSV/TSV** : colonnes sensibles (nom, prénom, e-mail, téléphone, adresse, groupe, auteur, date de naissance, IBAN…) pseudonymisées ; autres cellules nettoyées par motifs.
- **Texte (.txt, .md)** : libellés « Nom : », « Prénom : », « Groupe(s) : », auteur, e-mail, téléphone, adresse, plus les motifs.
- **Code (.html .htm .css .js .mjs .ts .xml .json .py .php .java .c .cpp .sql)** : `<meta name="author">`, `@author`/`@auteur`/`@copyright` → « anonyme », plus les motifs (pas de remplacement par libellé).
- **Motifs** : noms connus, e-mails, IBAN, téléphones FR/internationaux.
- **Office (.docx .xlsx .pptx .odt .ods .odp)** : métadonnées vidées (auteur, titre, société…), `docProps/custom.xml` supprimé, motifs appliqués au contenu XML, dates des entrées fixées à 1980-01-01.
- **PDF** : avec PyMuPDF, les noms, e-mails, téléphones et IBAN sont caviardés dans le PDF (qui reste un PDF) puis les métadonnées sont nettoyées (`exiftool`, `qpdf`). Sans PyMuPDF, avec `pdftotext`, le texte est extrait, anonymisé et écrit en `.txt` (le PDF n'est pas copié). Si le PDF n'a pas de texte (scanné) → « NON COPIÉ » dans le rapport. Sans aucun des deux, le PDF est copié renommé puis nettoyé (contenu non anonymisé).
- **Images** : copiées, métadonnées effacées (`exiftool -all=`).
- **Autres types** : copiés tels quels, avec avertissement.

## Limites

- Les noms présents **dans les images et les PDF scannés** ne sont pas détectés.
- Le renommage **casse les références entre fichiers** (ex. `<link href="style.css">` dans une page HTML).
- Un nom coupé par la mise en forme Office (plusieurs « runs ») peut ne pas être reconnu.
- La reconnaissance des noms est sensible aux accents (« Zoé » ≠ « Zoe ») et aux fautes de frappe.
- Les types non gérés (`.doc`, `.rtf`…) sont copiés tels quels : convertissez-les avant
  (`soffice --headless --convert-to pdf fichier.doc`).
- Relisez toujours un échantillon du résultat avant de l'envoyer à une IA.
