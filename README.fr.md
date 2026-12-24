# NetScope

*[English version](README.md)*

Voir en direct ce que fait le réseau de sa machine Linux, et le filtrer avec eBPF.

```
cargo build --release
sudo scripts/install.sh
netscope
```

`install.sh` copie deux programmes dans `/usr/local/bin` et installe le service `netscoped`,
lancé au démarrage de la machine. Aucun filtre n'est actif. Vous seul, et root, pouvez le
commander. Relancez ces commandes pour mettre à jour ; `sudo scripts/uninstall.sh` retire tout,
y compris la liste des filtres, les options et l'historique.

| Commande | Effet |
|---|---|
| `netscope` | écran interactif |
| `netscope secours` | **désactiver tous les filtres** |
| `sudo pkill -KILL -x netscoped` | même effet, si le service ne répond plus : il revient sans filtre actif |

`?` affiche toutes les touches. La souris marche aussi : cliquer sur un onglet ou une ligne,
molette pour défiler ; `Maj` enfoncée pour sélectionner du texte.

- Page Programmes : `b` bloque le programme choisi. « Sans programme connu » : du trafic
  passe par la carte sans qu'aucun programme ne l'explique.
  `p` montre les ports ouverts : quel programme attend des connexions, et depuis où on peut
  le joindre. `b` y bloque le port choisi, sur la carte choisie dans Accueil.
- Page Filtres : `n` nouveau, `Entrée` garder, `espace` activer ou désactiver, `Suppr`
  supprimer, `x` tout désactiver.

Un filtre bloque une adresse, un réseau, un port ou un protocole, en entrée ou en sortie, ou
tout le réseau d'un programme. Activé, il s'annule après 15 s si on ne le garde pas.

Les filtres gardés restent dans la liste, mais sont **désactivés** à chaque démarrage.

## Paramètres

Touche `o`. On y choisit aussi la langue (celle du système au départ), le thème et le dossier où
enregistrer les trames. Les options sont toutes éteintes après l'installation.

- **Historique des programmes** : 30 jours, sur cette machine seulement. Pour chaque programme,
  son fichier et ses octets par heure et par jour, jamais les adresses ni le contenu. Dans la page
  Programmes, `p` change de période, « nouveau » signale un programme vu pour la première fois
  depuis moins de 24 h, et `e`, deux fois, efface tout. Éteindre l'option efface aussi tout.
- **Trames** : une page de plus, qui montre chaque trame de la carte choisie dans Accueil.
  `espace` commence et arrête, `s` enregistre ce qui est affiché dans `netscope-N.pcap`, à
  ouvrir avec Wireshark. Ce fichier contient tout ce qui n'est pas chiffré : relisez-le avant de
  le partager. `/` filtre avec les mots de Wireshark (`ip.addr == 10.0.0.1 and not dns`) ; `h`
  donne les filtres possibles et comment les assembler.
- **Noms des sites** : `www.exemple.fr` à côté de l'adresse, dans Programmes et Trames. Les noms
  sont lus dans ce qui passe : rien n'est demandé à Internet, rien n'est écrit sur le disque.
  Une connexion ouverte avant d'allumer l'option peut rester sans nom.
- **IP publique** : dans la page Réseau.

Sans installation, `./target/release/netscope` suffit pour les pages Accueil, Réseau et
Diagnostic.

Tant qu'elle est affichée, la page Diagnostic contacte toutes les 10 s Cloudflare (1.1.1.1),
Quad9 (9.9.9.9) et votre serveur DNS. Avec l'option IP publique, la page Réseau la demande à
Cloudflare, une fois par minute. Rien d'autre dans NetScope ne contacte Internet.

Il faut Linux 6.6 ou plus récent, sur x86-64, avec systemd ; seul Fedora 44 a été essayé.
Compiler demande Rust 1.99, `clang`, `make`, un compilateur C et les en-têtes de libelf et de zlib. Tests : `cargo test`, sans root.
Fonctionnement, sécurité et limites : [docs/architecture.md](docs/architecture.md), en anglais. Licence : [MIT](LICENSE).
