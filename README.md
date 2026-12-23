# NetScope

Voir en direct ce que fait le réseau de sa machine Linux, et le filtrer avec eBPF.

```
cargo build --release
sudo scripts/install.sh
netscope
```

`install.sh` copie deux programmes dans `/usr/local/bin` et installe le service `netscoped`,
lancé au démarrage de la machine. Aucun filtre n'est actif. Vous seul, et root, pouvez le
commander. Relancez ces commandes pour mettre à jour ; `sudo scripts/uninstall.sh` retire tout,
y compris la liste des filtres.

| Commande | Effet |
|---|---|
| `netscope` | écran interactif |
| `netscope secours` | **désactiver tous les filtres** |
| `sudo pkill -KILL -x netscoped` | même effet, si le service ne répond plus : il revient sans filtre actif |

Touches : `↑↓` choisir, `u` octets ou bits, `←→` ou `1` à `5` page, `q` quitter.

- Page Réseau : `↑↓` défiler. Page Diagnostic : `r` refaire l'essai.
- Page Programmes : `b` bloque le programme choisi. « Sans programme connu » : du trafic
  passe par la carte sans qu'aucun programme ne l'explique.
- Page Filtres : `n` nouveau, `b` choisir un programme, `Entrée` garder, `espace` activer ou désactiver, `Suppr`
  supprimer, `x` tout désactiver.

Un filtre bloque une adresse, un réseau, un port ou un protocole, en entrée ou en sortie, ou
tout le réseau d'un programme. Activé, il s'annule après 15 s si on ne le garde pas.

Les filtres gardés restent dans la liste, mais sont **désactivés** à chaque démarrage.

Sans installation, `./target/release/netscope` suffit pour les pages Débit, Réseau et
Diagnostic.

Tant qu'elle est affichée, la page Diagnostic contacte toutes les 10 s Cloudflare (1.1.1.1),
Quad9 (9.9.9.9) et votre serveur DNS. Rien d'autre dans NetScope ne contacte Internet.

Compiler demande `clang` et les en-têtes de libelf et de zlib. Tests : `cargo test`, sans
root ; `scripts/test-diagnosis.sh` pour les pannes ; `scripts/test-in-vm.sh` pour le vrai
service ; `scripts/test-install.sh` pour l'installation. Voir `docs/architecture.md`.
