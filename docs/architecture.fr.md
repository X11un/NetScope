# Architecture et sécurité

*[English version](architecture.md)*

## Deux programmes

```
netscope (interface, aucun privilège) ──socket Unix──► netscoped (service)
   │ rtnetlink : cartes et compteurs                       │ libbpf
   ▼                                                       ▼
 noyau                                             XDP, tcx, LSM (filtres), fexit (programmes)
```

- `crates/netscope` : écran, en français ou en anglais (`lang.rs`), et commande de secours.
  Marche sans le service pour le débit. Le journal du service, lui, reste en français.
- `crates/netscoped` : `engine` contient les règles (essai, confirmation, annulation) sans
  entrée-sortie ; `kernel` place les filtres, avec `traffic` (cartes), `tables` et `deny` (programmes) ;
  `observer` compte par programme ; `server` tient le socket ;
  `history` tient l'historique ; `capture` copie les trames ;
  `names` apprend les noms des sites ; `ports` dit qui tient un port ouvert ;
  `store` écrit les fichiers ; `privileges` abandonne les droits.
- `crates/netscope-proto` : les messages. Une connexion, une demande, une réponse, en JSON. Seule
  exception : après la réponse à une demande de capture, les trames suivent sur la connexion.

Les options (historique, trames, noms des sites, IP publique) sont gardées par le service, dans
`/var/lib/netscope/options.json`, et éteintes au départ. Une installation plus ancienne, qui avait
déjà un historique, le garde allumé.

libbpf-rs plutôt qu'Aya : l'eBPF est écrit en C, dont libbpf est la référence, et la crate
contient ses sources.

## Les filtres

| Ce qui est bloqué | Où |
|---|---|
| ce qui arrive sur une carte | XDP |
| ce qui part d'une carte | tcx, à côté des programmes des autres logiciels |
| tout le réseau d'un programme | BPF LSM : connexion, envoi et réception refusés |

Pour une carte et un sens, un seul programme eBPF porte tous les filtres, un bit chacun. Un
paquet demande deux recherches, quel que soit leur nombre (32 au plus). Ajouter un filtre
charge un nouveau programme, qui remplace l'ancien d'un coup. En désactiver un change
seulement un nombre dans une table : cela ne dépend d'aucun chargement.

1. Un filtre activé est à l'essai 15 s. Sans confirmation, le service le retire. L'eBPF
   vérifie aussi l'heure : même si le service est figé, le filtre cesse d'agir.
2. Confirmé, il reste jusqu'à ce qu'on le désactive ou que le service s'arrête.

Rien n'est épinglé dans le noyau : si le service meurt, le noyau retire tout. Les filtres
confirmés sont écrits dans `/var/lib/netscope/filtres.json` ; au démarrage ils reviennent dans
la liste, désactivés. Redémarrer est donc toujours un moyen de s'en sortir.

Le port d'un filtre est celui de destination : un port de cette machine en entrée, de l'autre
en sortie. Bloquer le ping ne bloque pas le reste d'ICMP, dont le réseau a besoin.

**Secours :** `netscope secours`. Si le service ne répond plus :
`sudo pkill -KILL -x netscoped`.

### Reconnaître un programme

Par le chemin du fichier exécuté. Le blocage tient après une mise à jour du fichier et coupe
aussi les connexions déjà ouvertes. Ce n'est pas une prison :

- une copie du fichier, ailleurs, n'est pas bloquée ;
- bloquer un script bloque son interprète, donc tous les scripts de `python3`, par exemple ;
- un autre programme lancé par le programme bloqué garde le réseau ;
- la boucle locale reste permise : les noms sont encore résolus par `systemd-resolved`, et un
  serveur mandataire local reste joignable ;
- Flatpak et les conteneurs ont leurs propres chemins : `/app/bin/x` peut désigner deux
  applications ;
- seuls connexion, envoi et réception passent par ces contrôles : un chemin du noyau qui les
  évite, comme `splice` en réception, n'a pas été essayé.

## Qui utilise le réseau

Des programmes eBPF se placent à la sortie des fonctions réseau du noyau, appelées par le
programme qui communique : c'est ce qui l'identifie, même si la connexion est plus ancienne que
NetScope. Ils comptent des octets et ne lisent aucun contenu. Avec l'historique, ils
restent chargés ; sans lui, ils le sont à la première demande et retirés après 10 s sans demande.

- Le total est inférieur à celui de la carte : sans les en-têtes ni les renvois.
- Non comptés : la boucle locale, et ce que le noyau transmet lui-même (routage, machines
  virtuelles, WireGuard).
- Un programme choisit son nom ; le fichier exécuté est affiché s'il est différent.
- Le port affiché est le plus petit des deux, presque toujours celui du service.
- 8192 échanges suivis et 1024 envoyés au plus. Au-delà, la liste est dite incomplète.

### Historique

Toutes les 10 s, le service ajoute les nouveaux octets au total de l'heure (24 gardées) et du
jour (30 gardés, en heure UTC) de chaque programme. Un programme, c'est un nom, un fichier et
un type d'utilisateur. Ni adresse ni contenu. `/var/lib/netscope/historique.json` est écrit
toutes les 5 minutes et à l'arrêt : une coupure de courant perd ces 5 minutes au plus.

- 512 programmes au plus ; les suivants sont additionnés à part, et la page le dit. Un
  programme qui change sans cesse de nom ne peut donc pas chasser les autres.
- « nouveau » : premier usage depuis moins de 24 h. Rien n'est signalé le premier jour. Une
  mise à jour qui change le chemin du fichier donne un nouveau programme.
- Une horloge très en avance efface ce qui paraît alors trop vieux.

Coût mesuré dans une machine virtuelle, entre deux réseaux virtuels : environ 0,7 µs de plus
par envoi TCP de 1000 octets, et une différence proche du bruit par envoi de 64 Ko.

### Ports ouverts

L'interface lit la liste dans `/proc/net`, sans privilège. Le service ajoute les programmes, avec
un itérateur eBPF qui parcourt les fichiers ouverts : il ne tourne que pendant la lecture,
toutes les 2 s, quand cette vue est affichée.

- « toutes les cartes » veut dire que le programme accepte tout le monde. Un pare-feu peut
  l'empêcher : NetScope ne lit pas les règles de `firewalld`.
- « programme inconnu » : service absent, port tenu par le noyau, ou programme déjà parti.
- Le chemin complet n'est connu que pour les programmes de l'utilisateur ; sinon, le nom du
  fichier.
- Les conteneurs ont leurs propres ports, qui n'apparaissent pas.
- 2048 ports au plus, et autant de réponses du service ; au-delà, la page le dit.

### Un programme qui se cache

Dix façons discrètes d'envoyer des données ont été essayées ; chacune est vue, à l'octet
près, et bloquée : faux nom, fichier effacé, `io_uring`, `sendfile`,
processus éclair, MPTCP, kTLS, données dans des pings, protocole inconnu, trames directes.

Pour le reste, la page compare les octets des cartes à ceux des programmes. « Sans programme
connu » signale un écart qui dure : machine virtuelle, partage de connexion, noyau, ou
programme caché. Un écart de moins de 80 ko/s environ n'est pas signalé.

Restent invisibles, ou attribués à un autre :

- un programme qui passe par un autre : le DNS par `systemd-resolved`, un navigateur piloté, un
  serveur mandataire local. C'est l'autre qui apparaît ;
- du code injecté dans un programme légitime : il porte son nom et son fichier ;
- un module noyau malveillant ou root, qui peut tromper tout outil de la machine. Seule une
  mesure faite ailleurs, sur la box par exemple, le montrerait.

## Trames

Deux programmes tcx, un par sens, copient chaque trame vers le service sans la modifier. Ils sont
chargés au début de la capture et retirés à la fin : touche `espace`, option éteinte, ou
interface fermée, même brutalement. Aucun droit de plus pour le service. L'interface décode les
trames et écrit le fichier, lisible par l'utilisateur seul.

- Une capture à la fois, sur une carte. 1536 octets gardés par trame ; la vraie taille est notée.
- 50 000 trames ou 64 Mo en mémoire ; les plus anciennes sont oubliées, et la page le dit.
- À grande vitesse, des trames sont manquées ; elles sont comptées et affichées. Pour une
  capture complète à plusieurs Gbit/s, `tcpdump` écrit directement sur le disque.
- Le noyau regroupe et découpe les gros envois : une trame affichée peut être plus grande que
  celles qui passent sur le câble.
- Ce qu'un filtre de NetScope bloque, dans un sens ou dans l'autre, n'apparaît pas.

Les filtres d'affichage suivent la syntaxe de Wireshark, pour les champs les plus utiles. Un mot
inconnu est refusé avec une explication. `tls` et `http` reconnaissent le début d'un message : la
suite, dans les trames suivantes, est seulement `tcp`. `quic` désigne UDP 443.

## Noms des sites

Deux programmes eBPF, sur le groupe de contrôle racine, copient vers le service deux sortes de
paquets : les réponses DNS, et le début d'une connexion chiffrée (TCP 443), où le nom du site
est encore lisible. Ils laissent tout passer, et s'ajoutent à ceux des autres logiciels.
Une recherche inverse aurait donné le nom de l'hébergeur, et prévenu le serveur DNS.

- 2048 adresses, 3 noms chacune ; les plus anciennes sont oubliées. En mémoire seulement.
- « (+1) » : cette adresse a porté un autre nom. Beaucoup de sites partagent une adresse, et le
  nom affiché est le dernier vu : c'est une indication, pas une preuve.
- Un nom qui contient autre chose que lettres, chiffres, `-`, `_` et `.` est refusé.
- Pas de nom si le DNS est chiffré ou passe par TCP, et que la connexion cache aussi le sien (ECH)
  ou n'utilise pas TCP (QUIC) ; ni pour une connexion plus ancienne que l'option.

Coût mesuré dans une machine virtuelle : moins de 0,1 µs par paquet.

## Diagnostic

Il suit la chaîne et nomme le premier maillon cassé : carte, passerelle, Internet, DNS.

- La route est celle que le noyau prendrait vraiment, demandée pour cette adresse : juste
  aussi avec un VPN.
- Internet : ping et connexion TCP (443) vers deux opérateurs. Une seule réponse suffit.
- Passerelle : ping et connexion TCP (80), même refusée. Sinon, la table des voisins, mais
  seulement pour une preuve obtenue pendant l'essai : le noyau croit encore présente une box
  qui vient de disparaître.
- DNS : un nom inventé à chaque essai, pour qu'aucune mémoire ne réponde à la place du
  réseau. « Ce nom n'existe pas » est la bonne réponse.

Limites : un portail d'hôtel qui répond à la place d'Internet n'est pas reconnu ; un réseau
qui n'autorise que son serveur mandataire est dit en panne ; un filtre de NetScope peut
fausser l'essai, et la page le signale.

## Protections

| Risque | Protection |
|---|---|
| Demande d'un autre utilisateur | identité donnée par le noyau ; root et l'uid de `--uid` seulement |
| Demande mal formée ou trop longue | JSON strict, 4096 octets, refus sans détail |
| Client lent ou muet | 2 s chacun, 16 au plus, attente non bloquante |
| Confirmer un autre filtre que celui affiché | la confirmation porte son numéro |
| Faille dans le service | seulement `CAP_BPF`, `CAP_NET_ADMIN` et `CAP_PERFMON`, sans retour possible |
| Programme XDP d'un autre logiciel | refus ; l'accroche utilisée ne peut pas le remplacer |
| Programme tcx d'un autre logiciel | il reste en place ; celui de NetScope s'ajoute avant lui |
| Service détourné | utilisateur propre au service (`DynamicUser`), sans accès à `/home` ni à Internet, appels système limités (`systemd/netscoped.service`) |
| Liste gardée abîmée | mise de côté ; le service démarre avec une liste vide |
| Paquet mal formé | il passe : le filtre ne coupe que ce qui est demandé |

## Limites

- Tout programme de l'utilisateur autorisé peut commander le service, et voir les échanges de
  tous les utilisateurs.
- L'option Trames montre à l'utilisateur autorisé, donc à tous ses programmes, le contenu non
  chiffré des échanges de toute la machine. N'importe lequel d'entre eux peut aussi l'allumer.
- L'option Noms des sites lui montre les sites visités par tous les utilisateurs, tant que le
  service tourne.
- L'historique montre à l'utilisateur autorisé l'activité réseau de tous les programmes de la
  machine, pendant 30 jours. Le fichier n'est lisible que par le service et root.
- `CAP_PERFMON`, nécessaire pour les programmes, permet de lire la mémoire du noyau. C'est le
  droit le plus fort du service.
- Une adresse source se falsifie : bloquer une adresse n'authentifie personne.
- Une adresse vue à travers un tunnel (VPN, PPPoE) n'est pas reconnue, et la carte d'un VPN
  n'est pas filtrable : Ethernet et Wi-Fi seulement.
- Les fragments d'un paquet, après le premier, n'ont pas de port : un filtre de port les laisse
  passer.
- XDP générique, pour les pilotes sans mode natif comme `r8169` : le paquet est refusé après le
  pilote. Même résultat, plus de processeur par paquet ; ce coût n'a pas été mesuré.
