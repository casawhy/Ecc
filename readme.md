# monECC - Chiffrement par courbes elliptiques

## Auteur

Mahmoud ADDI
## Description

Application en ligne de commande permettant de chiffrer et déchiffrer des messages en utilisant la cryptographie sur courbes elliptiques (ECC).

Courbe utilisée : Y² = X³ + 35X + 3 (modulo 101)  
Point de base : P(2, 9)

## Installation

### Prérequis

- Python 3.6 ou supérieur

### Dépendances

Installer la bibliothèque cryptography :

```bash
pip install cryptography
```

## Utilisation

### Syntaxe générale

```bash
python monECC.py <commande> [<clé>] [<texte>] [switchs]
```

### Commandes

#### 1. Générer une paire de clés

```bash
python monECC.py keygen
```

Génère deux fichiers :
- `monECC.priv` : clé privée
- `monECC.pub` : clé publique

#### 2. Chiffrer un message

```bash
python monECC.py crypt <fichier_clé_publique> "<message>"
```

Exemple :
```bash
python monECC.py crypt monECC.pub "Bonjour le monde"
```

#### 3. Déchiffrer un message

```bash
python monECC.py decrypt <fichier_clé_privée> "<message_chiffré>"
```

Exemple :
```bash
python monECC.py decrypt monECC.priv "VGV4dGVDaGlmZnLDqQ=="
```

#### 4. Afficher l'aide

```bash
python monECC.py help
```

### Options (switchs)

- `-f <nom>` : Spécifier le nom des fichiers de clés (par défaut : monECC)
- `-s <taille>` : Définir la plage aléatoire pour la génération de clé (par défaut : 1000)
- `-i <fichier>` : Lire le texte depuis un fichier
- `-o <fichier>` : Écrire le résultat dans un fichier

### Exemples complets

**Générer des clés avec un nom personnalisé :**
```bash
python monECC.py keygen -f alice -s 5000
```

**Chiffrer depuis un fichier et sauvegarder le résultat :**
```bash
python monECC.py crypt bob.pub "" -i message.txt -o chiffre.txt
```

**Déchiffrer depuis un fichier :**
```bash
python monECC.py decrypt bob.priv "" -i chiffre.txt -o clair.txt
```

## Exemple d'échange de messages

```bash
# Alice génère ses clés
python monECC.py keygen -f alice

# Bob génère ses clés
python monECC.py keygen -f bob

# Alice envoie un message à Bob (utilise la clé publique de Bob)
python monECC.py crypt bob.pub "Hello Bob!" -o message_pour_bob.txt

# Bob déchiffre le message (utilise sa clé privée)
python monECC.py decrypt bob.priv "" -i message_pour_bob.txt
```

## Format des fichiers de clés

### Clé privée (.priv)
```
---begin monECC private key---
<k encodé en base64>
---end monECC key---
```

### Clé publique (.pub)
```
---begin monECC public key---
<Qx;Qy encodé en base64>
---end monECC key---
```

## Note de sécurité

Cette implémentation est à but éducatif uniquement. Les paramètres de la courbe sont volontairement faibles et ne doivent pas être utilisés pour de vraies communications sécurisées.
