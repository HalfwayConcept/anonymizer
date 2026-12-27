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
| `tesseract` (OCR local) | lire le texte des images et PDF scannés pour les vérifier et masquer les noms | `winget install UB-Mannheim.TesseractOCR` (+ pack de langue français) | `sudo apt install tesseract-ocr tesseract-ocr-fra` | `brew install tesseract tesseract-lang` |
| `qpdf` | réécrire les PDF pour supprimer les anciennes métadonnées | `winget install QPDF.QPDF` | `sudo apt install qpdf` | `brew install qpdf` |

L'OCR est **local** (aucun fichier ni texte n'est envoyé à un service externe). Sans `tesseract`, les images et les PDF scannés ne peuvent pas être vérifiés : ils sont **exclus de `DATA`** par défaut (voir « Contrôle final »).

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
python batch.py Eval-Nom --include-unverified   # RISQUE : garde les fichiers impossibles à vérifier
python batch.py Eval-Nom --copy-unsupported     # RISQUE : copie tels quels les types non gérés
```

Si des outils manquent, le script le signale puis demande
« Continuer quand même ? [o/N] » (ou s'arrête si l'entrée n'est pas interactive, sauf avec `--continue`).

| Option | Effet |
|---|---|
| `--continue` | poursuit malgré les outils manquants, sans question |
| `--purge` | vide un `DATA` déjà généré puis recommence (sans elle, un `DATA` existant bloque) |
| `--include-unverified` | **risque** : garde dans `DATA` les fichiers dont le contenu ou les métadonnées n'ont pas pu être vérifiés (OCR absent, métadonnées non nettoyées…). Ils sont listés sous « INCLUS NON VÉRIFIÉ » dans le rapport. Ne s'applique jamais aux fuites détectées |
| `--copy-unsupported` | **risque** : copie tels quels (contenu **non anonymisé**) les types non gérés, qui sont sinon ignorés |

Anonymisation d'un seul fichier :

```
python anonymize.py entree [-o sortie] [--columns a,b] [--salt x]
```

### Renommage

- Étudiants numérotés `etu1`, `etu2`… dans l'ordre du CSV ; groupes `gr1`, `gr2`…
- Fichier individuel : `etuN-<nom>` ; fichier de groupe : `grM-etuA_B_C-<nom>` (tous les membres du groupe).
- L'arborescence est conservée : `DATA/5A/sous-dossier/…`.
- Les noms et prénoms présents dans le nom d'origine des fichiers (et des sous-dossiers) sont retirés : `Zoé Durand - fiche panda.pdf` → `etu2-fiche panda.pdf`.
- Dans le contenu, « Prénom Nom », « Nom Prénom », nom et prénom sont remplacés par `etuN`. La reconnaissance ignore la casse, les accents (« Zoé » = « ZOE »), et unifie espaces, apostrophes et traits d'union.
- Les identités complètes sont toujours traitées. Un nom ou prénom isolé qui est aussi un mot courant (ex. « Roux ») ou partagé par plusieurs étudiants n'est **pas** supprimé aveuglément : il est signalé en `WARN` (« mot ambigu ») pour vérification.

## Contrôle final

Après l'anonymisation, chaque fichier de `DATA` est relu et comparé aux identités du CSV : nom et dossiers du chemin, contenu inspectable (texte, Office avec runs joints, PDF, texte OCR des images) et métadonnées.

- **FUITE** : une identité (ou une coordonnée) subsiste. Le fichier est **retiré de `DATA`** et n'apparaît pas dans `liste_anonyme.csv`.
- **NON VÉRIFIÉ** : contenu ou métadonnées impossibles à contrôler (PDF scanné ou image sans OCR, OCR en échec, `exiftool` absent pour une image, PDF protégé…). Le fichier est **exclu de `DATA`** sauf avec `--include-unverified`.
- **WARN** : cas incertain (mot ambigu), à relire.

Le rapport n'affiche **jamais** le texte détecté : seulement le nom anonymisé du fichier (qui contient `etuN`/`grN`), le type d'alerte et l'identifiant `etuN` concerné. Les sources de `DATA` et vos documents d'origine ne sont pas modifiés.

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
- **Office (.docx .xlsx .pptx .odt .ods .odp)** : métadonnées vidées (auteur, titre, société…), auteurs des modifications/commentaires remplacés, `docProps/custom.xml` et miniatures (qui reproduisent le texte) supprimés, dates des entrées fixées à 1980-01-01. Les noms coupés entre plusieurs runs/spans XML sont retrouvés (texte du paragraphe concaténé) et remplacés dans le premier run, sans toucher aux balises : le formatage est conservé.
- **PDF** : avec PyMuPDF, les noms, e-mails, téléphones et IBAN sont caviardés dans le PDF (qui reste un PDF) puis les métadonnées sont vidées (PyMuPDF, vérifié par relecture) et nettoyées (`exiftool`, `qpdf`). Les pages **sans texte** (scannées) sont lues par OCR : les noms reconnus sont masqués dans l'image de la page. Sans PyMuPDF, avec `pdftotext`, le texte est extrait, anonymisé et écrit en `.txt`. Si le contenu ne peut pas être lu (pas d'OCR, pas d'outil), le PDF est « NON VÉRIFIÉ » donc exclu.
- **Images** : OCR local ; les noms reconnus sont masqués (PyMuPDF requis ; l'image est alors réencodée en PNG/JPEG), puis l'image est relue par OCR pour contrôle. Métadonnées effacées (`exiftool -all=`) puis vérifiées (auteur, copyright, GPS, numéro de série). Sans `tesseract` ou sans `exiftool` : « NON VÉRIFIÉ » donc exclue.
- **Métadonnées** : un échec de nettoyage n'est jamais masqué : il est consigné (`NON VÉRIFIÉ`, ou `PARTIEL` si PyMuPDF a prouvé que le PDF est propre) et le fichier est exclu par défaut.
- **Autres types** : **ignorés** (non copiés) et signalés. `--copy-unsupported` les copie tels quels, sans anonymisation ni contrôle.

## Limites

- L'OCR est **probabiliste** : une faute de lecture (« Dup0nt ») laisse passer un nom, et « aucune fuite détectée » n'est pas une preuve. Visages, signatures et écriture manuscrite ne sont pas détectés.
- Les noms dessinés dans des images **à l'intérieur de PDF ayant du texte** ou d'un document Office ne sont pas lus.
- Le renommage **casse les références entre fichiers** (ex. `<link href="style.css">` dans une page HTML).
- Seules les identités du CSV sont connues : une faute de frappe ou un surnom absent du CSV n'est pas détecté.
- Les types non gérés (`.doc`, `.rtf`…) sont ignorés : convertissez-les avant
  (`soffice --headless --convert-to pdf fichier.doc`).
- Relisez toujours un échantillon du résultat avant de l'envoyer à une IA.

## Tests

```
python -m unittest discover -s tests
```

Identités et documents entièrement fictifs. Les tests PDF/images nécessitent PyMuPDF (sinon ignorés) ; l'OCR est simulé.
