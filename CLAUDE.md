# NetScope : règles durables

Outil de terminal en Rust qui montre le réseau de la machine et le filtre avec eBPF.
Prototype de référence, à ne jamais modifier : `~/Dev/C/NetScope`.

## Travailler avec l'utilisateur
- Parler français, simplement et brièvement. Code, commentaires et commits en anglais ;
  textes affichés par le programme en français.
- Une étape à la fois : montrer le résultat, dire comment l'essayer et ce qui n'est pas
  vérifié, puis attendre son avis. Étapes : 1 débit, 2 un filtre XDP, 3 programmes,
  4 filtres complets, 5 réseau et diagnostic, 6 installation.
- Une question seulement si la réponse change le produit.

## Interdits
- Jamais `sudo` ni installation de paquet : donner la commande exacte et l'expliquer.
- Jamais de filtre sur la vraie connexion : espace de noms réseau et `veth` seulement.
- Git : commits locaux, fichiers ajoutés un par un. Ni push, ni dépôt distant, ni
  réécriture de l'historique.
- Ne pas contourner un test qui échoue. « Ça compile » n'est pas « ça marche ».

## Filtres
- Tout est désactivé après l'installation, et à chaque démarrage du service : les filtres
  confirmés restent seulement dans la liste.
- Un nouveau filtre s'annule après 15 s sans confirmation. Le service décide, pas
  l'interface.
- Une commande de secours retire tout d'un coup.
- Ne jamais remplacer un programme XDP ou tc d'un autre logiciel, ni toucher à `firewalld`.

## Architecture
- `netscope`, l'interface, n'a aucun privilège. `netscoped`, le service, garde le minimum
  de capacités, reçoit des demandes précises par socket Unix et vérifie leur auteur.
- Tout passe par l'écran interactif : pas de commandes sans écran ni de `--json`, sauf
  `secours`.
- Sans le service, Débit, Réseau et Diagnostic marchent ; les autres pages expliquent.
- eBPF en C avec CO-RE, chargé par `libbpf-rs`. Entrée : XDP. Observation des
  programmes : fexit. Sortie : tcx. Blocage d'un programme : BPF LSM, par le chemin du
  fichier exécuté. `r8169` (`eno1`) n'a pas de XDP natif : mode générique.
- Peu de dépendances, version et documentation vérifiées avant usage. `unsafe` refusé par
  défaut, expliqué s'il est nécessaire.

## Pièges
- Toute donnée du noyau, du réseau ou d'un nom est hostile : contrôler les tailles, et
  échapper (`text::escape`) dès le décodage.
- Débit : temps réellement écoulé, horloge monotone. Compteur qui recule ou carte
  recréée : l'historique repart de zéro.
- Compteurs lus chaque seconde quelle que soit la page : rien ne doit bloquer la boucle.
- Requête des liens : toujours avec `IFLA_EXT_MASK`.
- Un résultat partiel ou périmé doit se voir.
- Toute liste et toute table eBPF a une taille maximale ; pas de recherche linéaire répétée.
- Un programme peut se cacher hors de TCP et UDP : toute nouvelle façon d'envoyer va dans
  `scripts/hidden.c`. Comparer aux cartes : des octets lus au même instant, jamais des débits.
- Une passerelle qui ignore les pings n'est pas une panne si Internet répond.

## Vérifier
`cargo fmt --check`, `cargo clippy --all-targets` sans avertissement, `cargo test`,
`shellcheck` s'il est présent, et `scripts/test-in-vm.sh` dès que le service ou l'eBPF change
(vrai noyau, sans root), et `scripts/test-diagnosis.sh` dès que le diagnostic change, et
`scripts/test-install.sh` dès que l'unité systemd, l'installation ou la liste gardée change.
Couleurs et cadres : seulement ceux de `ui/theme.rs`.
