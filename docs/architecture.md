# Architecture et sécurité

## Deux programmes

```
netscope (interface, aucun privilège) ──socket Unix──► netscoped (service)
   │ rtnetlink : cartes et compteurs                       │ libbpf
   ▼                                                       ▼
 noyau                                             programme XDP + 2 tables
```

- `crates/netscope` : écran et commandes. Marche sans le service pour le débit.
- `crates/netscoped` : `engine` contient les règles (essai, confirmation, annulation) sans
  entrée-sortie ; `kernel` parle à libbpf ; `server` tient le socket ; `privileges`
  abandonne les droits.
- `crates/netscope-proto` : les messages. Une connexion, une demande, une réponse, en JSON.

libbpf-rs plutôt qu'Aya : l'eBPF est écrit en C, dont libbpf est la référence, et la crate
contient ses sources.

## Vie d'un filtre

1. Le service écrit l'adresse et la fin de l'essai (15 s) dans une table, puis accroche le
   programme à la carte.
2. Sans confirmation, le service le retire. Le programme eBPF vérifie aussi l'heure : même
   si le service est figé, le filtre cesse d'agir.
3. Confirmé, il reste jusqu'à ce qu'on le désactive ou que le service s'arrête.

Rien n'est épinglé dans le noyau : si le service meurt, le noyau retire le filtre. Un filtre
confirmé ne survit donc pas à un redémarrage du service.

**Secours :** `netscope secours`. Si le service ne répond plus :
`sudo pkill -KILL -x netscoped`.

## Protections

| Risque | Protection |
|---|---|
| Demande d'un autre utilisateur | identité donnée par le noyau ; root et l'uid de `--uid` seulement |
| Demande mal formée ou trop longue | JSON strict, 4096 octets, refus sans détail |
| Client lent ou muet | 2 s chacun, 16 au plus, attente non bloquante |
| Confirmer un autre filtre que celui affiché | la confirmation porte son numéro |
| Faille dans le service | seulement `CAP_BPF` et `CAP_NET_ADMIN`, sans retour possible |
| Programme XDP d'un autre logiciel | refus ; l'accroche utilisée ne peut pas le remplacer |
| Paquet mal formé | il passe : le filtre ne coupe que ce qui est demandé |

## Limites

- Tout programme de l'utilisateur autorisé peut commander le service.
- Le service garde l'uid 0 : il ne peut plus ignorer les droits des fichiers, mais ceux de
  root lui restent ouverts. À traiter avec l'unité systemd.
- Une adresse source se falsifie : bloquer une adresse n'authentifie personne.
- Une adresse vue à travers un tunnel (VPN, PPPoE) n'est pas reconnue.
- XDP générique (`eno1`) : le paquet est refusé après le pilote. Même résultat, plus de
  processeur par paquet ; le coût sur `eno1` n'a pas été mesuré.

## Essayer

`scripts/test-in-vm.sh` essaie le vrai filtre dans une machine virtuelle, sans root.
`sudo scripts/test-filter.sh` fait les mêmes essais sur le noyau en cours, dans des réseaux
virtuels isolés.
