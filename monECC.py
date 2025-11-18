import sys
import random
import hashlib
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding

# --- Fonctions mathématiques ---

def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

def mod_inverse(a, m):
    gcd, x, y = extended_gcd(a % m, m)
    if gcd != 1:
        raise ValueError("Pas d'inverse")
    return x % m

# --- Courbe elliptique ---

class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y

class Courbe:
    def __init__(self):
        self.a = 35
        self.b = 3
        self.p = 101
        self.P = Point(2, 9)
    
    def addition(self, P, Q):
        # Point à l'infini
        if P.x is None:
            return Q
        if Q.x is None:
            return P
        
        # Points opposés
        if P.x == Q.x and P.y != Q.y:
            return Point(None, None)
        
        # Calcul de la pente
        if P.x == Q.x and P.y == Q.y:
            # Doublement de point
            if P.y == 0:
                return Point(None, None)
            try:
                l = (3 * P.x * P.x + self.a) * mod_inverse(2 * P.y, self.p) % self.p
            except:
                return Point(None, None)
        else:
            try:
                l = (Q.y - P.y) * mod_inverse(Q.x - P.x, self.p) % self.p
            except:
                return Point(None, None)
        
        # Nouveau point
        x3 = (l * l - P.x - Q.x) % self.p
        y3 = (l * (P.x - x3) - P.y) % self.p
        return Point(x3, y3)
    
    def multiplication(self, k, P):
        resultat = Point(None, None)
        ajout = P
        while k > 0:
            if k & 1:
                resultat = self.addition(resultat, ajout)
            ajout = self.addition(ajout, ajout)
            k >>= 1
        return resultat

# --- Génération de clés ---

def keygen(filename="monECC", size=1000):
    courbe = Courbe()
    # Générer une clé valide (qui ne donne pas un point à l'infini)
    while True:
        k = random.randint(1, size)
        Q = courbe.multiplication(k, courbe.P)
        if Q.x is not None:
            break
    
    # Clé privée
    with open(f"{filename}.priv", "w") as f:
        f.write("---begin monECC private key---\n")
        f.write(base64.b64encode(str(k).encode()).decode() + "\n")
        f.write("---end monECC key---\n")
    
    # Clé publique
    with open(f"{filename}.pub", "w") as f:
        f.write("---begin monECC public key---\n")
        coords = f"{Q.x};{Q.y}"
        f.write(base64.b64encode(coords.encode()).decode() + "\n")
        f.write("---end monECC key---\n")
    
    print(f"Clés générées : {filename}.priv et {filename}.pub")

# --- Chiffrement ---

def crypt(key_file, texte, input_file=None, output_file=None):
    courbe = Courbe()
    
    # Lire la clé publique
    with open(key_file, "r") as f:
        lines = f.readlines()
    if not lines[0].strip() == "---begin monECC public key---":
        print("Erreur : pas une clé publique")
        return
    
    coords = base64.b64decode(lines[1].strip()).decode().split(";")
    Qb = Point(int(coords[0]), int(coords[1]))
    
    # Lire le texte
    if input_file:
        with open(input_file, "r") as f:
            texte = f.read()
    
    # Calculer le secret partagé S = Qb (on utilise directement Qb)
    secret = str(Qb.x).encode() + str(Qb.y).encode()
    hash_secret = hashlib.sha256(secret).digest()
    
    key = hash_secret[:16]
    iv = hash_secret[16:32]
    
    # Chiffrer
    padder = padding.PKCS7(128).padder()
    padded = padder.update(texte.encode()) + padder.finalize()
    
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    
    resultat = base64.b64encode(ciphertext).decode()
    
    if output_file:
        with open(output_file, "w") as f:
            f.write(resultat)
        print(f"Texte chiffré dans {output_file}")
    else:
        print(resultat)

# --- Déchiffrement ---

def decrypt(key_file, texte, input_file=None, output_file=None):
    courbe = Courbe()
    
    # Lire la clé privée
    with open(key_file, "r") as f:
        lines = f.readlines()
    if not lines[0].strip() == "---begin monECC private key---":
        print("Erreur : pas une clé privée")
        return
    
    k = int(base64.b64decode(lines[1].strip()).decode())
    
    # Lire le texte chiffré
    if input_file:
        with open(input_file, "r") as f:
            texte = f.read().strip()
    
    # Recalculer Q pour avoir le même secret
    Q = courbe.multiplication(k, courbe.P)
    secret = str(Q.x).encode() + str(Q.y).encode()
    hash_secret = hashlib.sha256(secret).digest()
    
    key = hash_secret[:16]
    iv = hash_secret[16:32]
    
    # Déchiffrer
    ciphertext = base64.b64decode(texte)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    
    resultat = plaintext.decode()
    
    if output_file:
        with open(output_file, "w") as f:
            f.write(resultat)
        print(f"Texte déchiffré dans {output_file}")
    else:
        print(resultat)

# --- Aide ---

def print_help():
    print("Script monECC")
    print("Syntaxe :")
    print("monECC <commande> [<clé>] [<texte>] [switchs]")
    print("\nCommande :")
    print("  keygen : Génère une paire de clé")
    print("  crypt  : Chiffre <texte> pour la clé publique <clé>")
    print("  decrypt: Déchiffre <texte> pour la clé privée <clé>")
    print("  help   : Affiche ce manuel")
    print("\nSwitchs :")
    print("  -f <file> : Nom des clés générées")
    print("  -s <size> : Plage aléa (défaut 1000)")
    print("  -i <file> : Lire depuis un fichier")
    print("  -o <file> : Écrire dans un fichier")

# --- Main ---

def main():
    if len(sys.argv) == 1 or sys.argv[1] == "help":
        print_help()
        return
    
    cmd = sys.argv[1]
    
    # Parser les switchs
    args = {"f": "monECC", "s": 1000, "i": None, "o": None}
    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == "-f" and i + 1 < len(sys.argv):
            args["f"] = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == "-s" and i + 1 < len(sys.argv):
            args["s"] = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == "-i" and i + 1 < len(sys.argv):
            args["i"] = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == "-o" and i + 1 < len(sys.argv):
            args["o"] = sys.argv[i + 1]
            i += 2
        else:
            i += 1
    
    if cmd == "keygen":
        keygen(args["f"], args["s"])
    
    elif cmd == "crypt":
        if len(sys.argv) < 4 and not args["i"]:
            print("Erreur : arguments manquants")
            return
        key_file = sys.argv[2]
        texte = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3][0] != "-" else ""
        crypt(key_file, texte, args["i"], args["o"])
    
    elif cmd == "decrypt":
        if len(sys.argv) < 4 and not args["i"]:
            print("Erreur : arguments manquants")
            return
        key_file = sys.argv[2]
        texte = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3][0] != "-" else ""
        decrypt(key_file, texte, args["i"], args["o"])
    
    else:
        print("Commande inconnue")
        print_help()

if __name__ == "__main__":
    main()