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

`?` affiche toutes les touches. La souris marche aussi : cliquer sur un onglet ou une ligne,
molette pour défiler ; `Maj` enfoncée pour sélectionner du texte.

- Page Programmes : `b` bloque le programme choisi. « Sans programme connu » : du trafic
  passe par la carte sans qu'aucun programme ne l'explique.
  `p` change de période : maintenant, 24 heures, 7 ou 30 jours. « nouveau » : vu pour la
  première fois depuis moins de 24 h. `e`, deux fois, efface l'historique.
- Page Filtres : `n` nouveau, `Entrée` garder, `espace` activer ou désactiver, `Suppr`
  supprimer, `x` tout désactiver.

Un filtre bloque une adresse, un réseau, un port ou un protocole, en entrée ou en sortie, ou
tout le réseau d'un programme. Activé, il s'annule après 15 s si on ne le garde pas.

Les filtres gardés restent dans la liste, mais sont **désactivés** à chaque démarrage.

Le service garde 30 jours d'historique, sur cette machine seulement : pour chaque programme, son
fichier et ses octets par heure et par jour, jamais les adresses ni le contenu. Pour ne rien
garder, retirez `--historique …` de `/etc/systemd/system/netscoped.service`, puis
`sudo systemctl daemon-reload && sudo systemctl restart netscoped`.

Sans installation, `./target/release/netscope` suffit pour les pages Accueil, Réseau et
Diagnostic.

Tant qu'elle est affichée, la page Diagnostic contacte toutes les 10 s Cloudflare (1.1.1.1),
Quad9 (9.9.9.9) et votre serveur DNS. La page Réseau demande votre adresse publique à Cloudflare,
une fois par minute. Rien d'autre dans NetScope ne contacte Internet.

Compiler demande `clang` et les en-têtes de libelf et de zlib. Tests : `cargo test`, sans root.
Fonctionnement, sécurité et limites : `docs/architecture.md`.
