# NetScope : règles durables

Outil de terminal en Rust qui montre le réseau de la machine et le filtre avec eBPF.
Prototype de référence, à ne jamais modifier : `~/Dev/C/NetScope`.

## Travailler avec l'utilisateur
- Parler français, simplement et brièvement. Code, commentaires et commits en anglais ;
  textes affichés en français et en anglais, côte à côte avec `tr` (`lang.rs`).
- `README.md` et `docs/architecture.md` sont en anglais, pour GitHub ; les `.fr.md` disent la même
  chose en français. Changer les deux ensemble.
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
- Tout est désactivé après l'installation, options comprises (touche `o`), et à chaque démarrage du service : les filtres
  confirmés restent seulement dans la liste.
- Un nouveau filtre s'annule après 15 s sans confirmation. Le service décide, pas
  l'interface.
- Une commande de secours retire tout d'un coup.
- Une capture n'est écrite sur le disque qu'à la demande (`s`), par l'interface.
- Les noms des sites restent en mémoire : ni disque, ni question posée au réseau.
- L'historique ne garde ni adresse ni contenu, 30 jours au plus, et reste effaçable.
- Ne jamais remplacer un programme XDP ou tc d'un autre logiciel, ni toucher à `firewalld`.

## Architecture
- `netscope`, l'interface, n'a aucun privilège. `netscoped`, le service, garde le minimum
  de capacités, reçoit des demandes précises par socket Unix et vérifie leur auteur.
- Tout passe par l'écran interactif : pas de commandes sans écran ni de `--json`, sauf
  `secours`, ou `rescue` en anglais.
- Sans le service, Accueil (débits), Réseau et Diagnostic marchent ; les autres pages expliquent.
- eBPF en C avec CO-RE, chargé par `libbpf-rs`. Entrée : XDP. Observation des
  programmes : fexit. Sortie et capture : tcx. Noms : cgroup_skb. Blocage d'un programme : BPF LSM, par le chemin du
  fichier exécuté. `r8169` (`eno1`) n'a pas de XDP natif : mode générique.
- Préférences d'affichage : l'interface, dans `~/.config/netscope`. Options : le service.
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
- Un programme peut se cacher hors de TCP et UDP (ping, MPTCP, kTLS, trames). Comparer aux cartes : des octets lus au même instant, jamais des débits.
- Une passerelle qui ignore les pings n'est pas une panne si Internet répond.

## Écran
- Gris (`DIM`) : noms de lignes, touches, axes, zéros et petites précisions. Une information utile
  est en texte normal ; une inutile n'est pas affichée.
- Couleurs, cadres et listes : seulement ceux de `ui/theme.rs` ; toute nouvelle couleur entre
  dans `COLOURS`, pour les autres thèmes. Rien de coupé sans le dire ;
  utilisable en 80×24, deux colonnes à partir de `WIDE`.
- Toute action à la souris existe aussi au clavier ; toute touche est dans l'aide (`?`).

## Vérifier
`cargo fmt --check`, `cargo clippy --all-targets` sans avertissement, `cargo test`, puis
regarder l'écran. Les tests ne chargent pas l'eBPF. Avant de changer l'eBPF, le service,
l'installation ou le diagnostic, reprendre les bancs d'essai retirés du projet (machine
virtuelle, sans root) : `git show 58aedba:scripts/test-in-vm.sh`, et de même
`test-service.sh`, `test-install.sh`, `test-diagnosis.sh` et `hidden.c`. `test-service.sh` utilise
`--socket`, retiré depuis du service : à adapter, avec `--donnees` pour chaque service.
`ip netns exec` cache `/sys/fs/cgroup` : l'y remonter pour essayer les noms.
