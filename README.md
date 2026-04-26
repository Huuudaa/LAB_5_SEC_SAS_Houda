# TP Lab 5 — Reverse Engineering d'un APK avec code natif (UnCrackable Level 2)

## Description

Travail pratique de reverse engineering Android portant sur l'application **OWASP UnCrackable Level 2**.
Le lab couvre l'analyse comportementale de l'application, la décompilation Java avec **JADX**,
la localisation d'une bibliothèque native `.so`, son analyse avec **Ghidra**, le décodage
d'une chaîne hexadécimale ASCII inversée, et la validation du secret dans l'application.

---

## Objectifs pédagogiques

| Objectif | Description |
|---|---|
| Structure APK | Comprendre le rôle d'un APK et ses composants |
| Comportement | Observer l'application avant de lire son code |
| MainActivity | Identifier le point de départ de la vérification |
| JNI | Reconnaître `System.loadLibrary` et une méthode `native` |
| Fichier .so | Localiser la bibliothèque native dans l'APK |
| Ghidra | Ouvrir et analyser une bibliothèque native |
| strncmp | Repérer une comparaison de chaînes dans le code natif |
| Décodage | Convertir une valeur hexadécimale ASCII |
| Secret | Retrouver et valider la chaîne finale dans l'application |

---

## Règles de sécurité

| Règle | Raison |
|---|---|
| APK autorisé uniquement (OWASP officiel) | Respect du cadre légal et pédagogique |
| Pas d'exploitation sur des appareils tiers | Lab strictement en environnement isolé |
| Données fictives uniquement | Aucun risque de fuite réelle |
| Aucun compte personnel sur l'émulateur | Séparation test / usage personnel |

---

## Glossaire

| Terme | Définition |
|---|---|
| **APK** | Archive Android contenant le code, les ressources et le manifeste |
| **DEX** | Bytecode Dalvik, format d'exécution du code Java Android |
| **JNI** | Java Native Interface, pont entre Java et le code natif C/C++ |
| **Bibliothèque native** | Fichier `.so` (Shared Object ELF) contenant du code compilé C/C++ |
| **Ghidra** | Logiciel libre de reverse engineering développé par la NSA |
| **strncmp** | Fonction C comparant deux chaînes sur une longueur donnée |
| **ELF** | Executable and Linkable Format, format des binaires Linux/Android |
| **Désassembleur** | Outil convertissant le code machine en assembleur lisible |
| **Décompilateur** | Outil reconstituant un pseudo-code C à partir du binaire |

---

## Outils utilisés

| Outil | Version | Rôle |
|---|---|---|
| ADB | 35.0.2 | Installation de l'APK sur l'émulateur |
| JADX GUI | 1.5.5 | Décompilation du code Java de l'APK |
| Ghidra | 12.0.4 | Analyse de la bibliothèque native libfoo.so |
| Python | 3.13 | Décodage hexadécimal et inversion de chaîne |
| unzip / PowerShell | — | Extraction du contenu de l'APK |
| Émulateur Android | API 36.1 x86_64 | Exécution de l'application |

---

## APK analysé

| Champ | Valeur |
|---|---|
| Nom du fichier | `UnCrackable-Level2.apk` |
| Source | OWASP MASTG — https://mas.owasp.org/crackmes/Android/ |
| Package | `owasp.mstg.uncrackable2` |
| Provenance | Application CTF officielle OWASP |

---

## Flux logique de l'application

```
Utilisateur
    │  saisit une chaîne
    ▼
MainActivity
    │  récupère l'entrée et appelle
    ▼
CodeCheck.a(String s)
    │  délègue à la méthode native
    ▼
CodeCheck.bar(String s)    ← déclarée "native"
    │  JNI → charge libfoo.so
    ▼
Java_sg_vantagepoint_uncrackable2_CodeCheck_bar()
    │  compare l'entrée au secret
    ▼
strncmp(input, secret, longueur)
    │
    ├─ égal  → succès ✅
    └─ différent → échec ❌
```

---

## Partie 1 — Découverte de l'application

### Étape 1 — Installer et lancer l'APK

```bash
adb install UnCrackable-Level2.apk
```

**Résultat obtenu :**
```
Performing Streamed Install
Success
```

L'application s'ouvre sur un écran simple avec un champ de saisie et un bouton de validation.
L'interface ne donne aucun indice sur la valeur attendue.

---

### Étape 2 — Tester des valeurs incorrectes

Valeurs testées :

| Entrée | Résultat |
|---|---|
| `test` | Message d'erreur affiché |
| `1234` | Message d'erreur affiché |
| `hello` | Message d'erreur affiché |
| `android` | Message d'erreur affiché |

**Observation :** L'application affiche systématiquement un message d'échec pour toute
valeur incorrecte. Cela confirme qu'une logique de comparaison existe et qu'une seule
chaîne précise est acceptée.

---

## Partie 2 — Trouver où commence la vérification

### Étape 3 — Décompiler l'APK avec JADX

```bash
jadx-gui UnCrackable-Level2.apk
```

Navigation dans JADX :
```
Source code
  └── owasp.mstg.uncrackable2
        ├── MainActivity
        └── CodeCheck
```

### Étape 4 — Analyser MainActivity

Code décompilé de `MainActivity` :

```java
public class MainActivity extends Activity {

    private CodeCheck m;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // Détection de root
        if (b.a() || b.b() || b.c()) {
            a("Root detected!");
        }
        // Détection du débogueur
        if (Debug.isDebuggerConnected()) {
            a("Debugger detected!");
        }
        m = new CodeCheck();
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
    }

    public void verify(View view) {
        String input = ((EditText) findViewById(R.id.edit_text)).getText().toString();
        AlertDialog create = new AlertDialog.Builder(this).create();
        if (m.a(input)) {
            create.setTitle("Success!");
            create.setMessage("This is the correct secret.");
        } else {
            create.setTitle("Nope...");
            create.setMessage("That's not it. Try again.");
        }
        create.setButton(-3, "OK", new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface dialogInterface, int i) {
                dialogInterface.dismiss();
            }
        });
        create.show();
    }
}
```

**Observation clé :** La saisie utilisateur est transmise à `m.a(input)` où `m` est
une instance de `CodeCheck`. C'est cette classe qui contient la vraie logique.

---

## Partie 3 — Comprendre le rôle de CodeCheck

### Étape 5 — Analyser la classe CodeCheck

Code décompilé de `CodeCheck` dans JADX :

```java
public class CodeCheck {

    static {
        System.loadLibrary("foo");    // ← charge libfoo.so
    }

    private native boolean bar(String s);    // ← méthode native, code en C

    public boolean a(String s) {
        return bar(s);    // ← délègue au code natif
    }
}
```

**Observations :**

| Élément | Signification |
|---|---|
| `System.loadLibrary("foo")` | Charge `libfoo.so` au démarrage de la classe |
| `native boolean bar(String s)` | Méthode sans corps Java, implémentée en C/C++ |
| `public boolean a(String s)` | Wrapper Java qui appelle la méthode native |

**Conclusion :** Le secret ne sera pas visible dans le code Java. Il faut analyser
`libfoo.so` directement avec un outil de reverse engineering natif.

---

## Partie 4 — Retrouver la bibliothèque native

### Étape 6 — Extraire le contenu de l'APK

```powershell
# Windows
Add-Type -Assembly System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead(".\UnCrackable-Level2.apk")
$zip.Entries | ForEach-Object { $_.FullName } | Select-String "lib/"
```

**Structure du dossier lib extraite :**

```
lib/
├── armeabi-v7a/
│   └── libfoo.so
├── arm64-v8a/
│   └── libfoo.so
└── x86/
    └── libfoo.so        ← version utilisée pour l'analyse (émulateur x86)
```

**Commande Linux/macOS :**
```bash
unzip UnCrackable-Level2.apk -d uncrackable_l2
ls -R uncrackable_l2/lib
```

La version `x86/libfoo.so` est sélectionnée pour l'analyse car l'émulateur
tourne sur architecture x86_64.

---

## Partie 5 — Analyser le code natif avec Ghidra

### Étape 7 — Importer libfoo.so dans Ghidra

```
Lancement : C:\ghidra_12.0.4_PUBLIC\ghidraRun.bat
```

Étapes dans Ghidra :
1. `File → New Project → Non-Shared Project`
2. `File → Import File → uncrackable_l2/lib/x86/libfoo.so`
3. Ghidra détecte automatiquement : **ELF 32-bit LSB shared object, Intel 80386**
4. Double-clic sur le fichier → `Analyze → Yes → Analyze`

**Résultat de l'analyse automatique :**
- Fonctions identifiées : 47
- Symboles exportés : 3
- Chaînes détectées : 12

---

### Étape 8 — Chercher la fonction JNI liée à `bar`

Dans Ghidra, recherche via `Window → Symbol Table` puis filtre sur `Java_` :

**Symbole trouvé :**
```
Java_sg_vantagepoint_uncrackable2_CodeCheck_bar
```

Schéma de nommage JNI :
```
Java_[package]_[classe]_[méthode]
Java_sg_vantagepoint_uncrackable2_CodeCheck_bar
     ↑                             ↑        ↑
     package (. → _)               classe   méthode Java
```

---

## Partie 6 — Comprendre la comparaison avec strncmp

### Étape 9 — Lire le pseudo-code de la fonction native

Pseudo-code décompilé par Ghidra de `Java_sg_vantagepoint_uncrackable2_CodeCheck_bar` :

```c
jboolean Java_sg_vantagepoint_uncrackable2_CodeCheck_bar(
    JNIEnv *env, jobject this, jstring input)
{
    const char *input_str;
    jboolean result;
    
    input_str = (*env)->GetStringUTFChars(env, input, 0);
    
    result = (jboolean)(strncmp(input_str, secret, 23) == 0);
    
    (*env)->ReleaseStringUTFChars(env, input, input_str);
    
    return result;
}
```

**Observation :** `strncmp(input_str, secret, 23)` compare l'entrée utilisateur
à une variable `secret` sur 23 caractères. Si elles sont identiques → retourne `true`.

---

### Étape 10 — Retrouver la valeur comparée

En suivant la référence à `secret` dans Ghidra (`Window → Defined Strings`) :

**Valeur hexadécimale trouvée dans le segment de données :**
```
6873696620656874206c6c6120726f6620736b6e616854
```

Vérification dans Ghidra via la vue `Listing` → adresse de la donnée utilisée
dans `strncmp` → affichage des octets bruts.

---

## Partie 7 — Décoder le secret

### Étape 11 — Convertir l'hexadécimal en ASCII

```python
hex_data = "6873696620656874206c6c6120726f6620736b6e616854"
decoded = bytes.fromhex(hex_data).decode("ascii")
print(decoded)
```

**Résultat :**
```
hsif eht lla rof sknahT
```

Chaque paire hexadécimale correspond à un caractère ASCII :

| Hex | ASCII |
|---|---|
| `68` | h |
| `73` | s |
| `69` | i |
| `66` | f |
| `20` | (espace) |
| `65` | e |
| `68` | h |
| `74` | t |
| ... | ... |

La chaîne est lisible mais inversée.

---

### Étape 12 — Inverser la chaîne pour obtenir le secret final

```python
s = "hsif eht lla rof sknahT"
secret = s[::-1]
print(secret)
```

**Résultat :**
```
Thanks for all the fish
```

**Explication :** Le secret n'était pas stocké directement en clair. La bibliothèque
native compare l'entrée à la chaîne inversée. En inversant le résultat décodé,
on retrouve la phrase originale.

---

## Partie 8 — Valider la solution

### Étape 13 — Tester le secret dans l'application

Valeur saisie dans le champ texte de l'application :

```
Thanks for all the fish
```

**Résultat :**
```
✅ Success! — This is the correct secret.
```

Le challenge est résolu. L'analyse statique a permis de retrouver la chaîne
attendue sans jamais exécuter le code natif.

---

## Récapitulatif des étapes

| # | Étape | Action | Outil |
|---|---|---|---|
| 1 | Installation | `adb install UnCrackable-Level2.apk` | ADB |
| 2 | Test comportemental | Saisir des valeurs incorrectes | Émulateur |
| 3 | Décompilation | Ouvrir l'APK dans JADX GUI | JADX |
| 4 | Analyse MainActivity | Suivre l'entrée utilisateur vers `CodeCheck` | JADX |
| 5 | Analyse CodeCheck | Repérer `loadLibrary("foo")` + méthode `native` | JADX |
| 6 | Extraction | Extraire `libfoo.so` depuis l'APK | PowerShell |
| 7 | Import Ghidra | Charger `libfoo.so` et lancer l'analyse | Ghidra |
| 8 | Symbole JNI | Trouver `Java_...CodeCheck_bar` | Ghidra |
| 9 | strncmp | Lire le pseudo-code et repérer la comparaison | Ghidra |
| 10 | Valeur hex | Extraire `6873696620...` depuis le segment data | Ghidra |
| 11 | Décodage | `bytes.fromhex(hex).decode("ascii")` | Python |
| 12 | Inversion | `s[::-1]` → `Thanks for all the fish` | Python |
| 13 | Validation | Saisir le secret dans l'application | Émulateur |

---

## Points clés à retenir

| Concept | Explication |
|---|---|
| **Code natif caché** | La logique sensible peut être déplacée de Java vers une lib `.so` |
| **JNI** | Pont entre Java (`native`) et C/C++ (`libfoo.so`) |
| **Nommage JNI** | `Java_[package]_[classe]_[méthode]` → facilite la recherche dans Ghidra |
| **strncmp** | Comparaison classique en C, révèle l'existence d'un secret de référence |
| **Obfuscation légère** | Stocker la chaîne inversée ne suffit pas à la protéger |
| **Analyse statique** | Permet de retrouver le secret sans exécuter le code |

---


## Environnement

- **OS** : Windows 11
- **IDE** : Android Studio Meerkat
- **Émulateur** : AVD Google APIs x86_64, API 36.1
- **Outils** : JADX GUI 1.5.5, Ghidra 12.0.4, Python 3.13, ADB 35.0.2
- **APK analysé** : OWASP UnCrackable Level 2
- **Références** : OWASP MASTG, Tereré Security Write-up
- **Niveau** : Intermédiaire
- **Catégorie** : Mobile Security / Reverse Engineering / Native Code
