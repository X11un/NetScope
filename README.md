# NetScope

Voir en direct ce que fait le réseau de sa machine Linux, et le filtrer avec eBPF.

```
cargo build --release
./target/release/netscope
```

| Commande | Effet |
|---|---|
| `netscope` | écran interactif |
| `netscope secours` | **désactiver tous les filtres** |

Si le service ne répond plus : `sudo pkill -KILL -x netscoped` retire aussi tous les filtres.

Touches : `↑↓` choisir, `u` octets ou bits, `←→` ou `1` à `5` page, `q` quitter.

- Page Programmes : `b` bloque le programme choisi.
- Page Filtres : `n` nouveau, `Entrée` garder, `espace` activer ou désactiver, `Suppr`
  supprimer, `x` tout désactiver.

Un filtre bloque une adresse, un réseau, un port ou un protocole, en entrée ou en sortie, ou
tout le réseau d'un programme. Activé, il s'annule après 15 s si on ne le garde pas.

**État :** la page Débit fonctionne sans aucun privilège. Les pages Programmes et Filtres
demandent le service `netscoped`, pas encore installable :
`sudo ./target/release/netscoped --uid $(id -u)`. Les filtres sont oubliés quand il s'arrête. Les
pages Réseau et Diagnostic ne sont pas encore écrites.

Compiler demande `clang` et les en-têtes de libelf et de zlib. Tests : `cargo test`, sans
root ; `scripts/test-in-vm.sh` pour le vrai service. Voir `docs/architecture.md`.
