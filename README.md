# NetScope

Voir en direct ce que fait le réseau de sa machine Linux et, bientôt, le filtrer avec eBPF.

```
cargo build --release
./target/release/netscope
```

| Commande | Effet |
|---|---|
| `netscope` | écran interactif |
| `netscope debit [--json]` | débit de chaque carte, mesuré pendant une seconde |
| `netscope programmes [--json]` | qui utilise le réseau, mesuré pendant une seconde |
| `netscope filtre [--json]` | état du filtre |
| `netscope bloquer ADRESSE CARTE` | ne plus recevoir de cette adresse, à l'essai 15 s |
| `netscope confirmer` | garder le filtre à l'essai |
| `netscope secours` | **retirer tous les filtres** |

Si le service ne répond plus : `sudo pkill -KILL -x netscoped` retire aussi tous les filtres.

Touches : `↑↓` carte ou programme, `u` octets ou bits, `←→` ou `1` à `5` page, `q` quitter ; page Filtres :
`Entrée` confirmer, `espace` activer ou désactiver.

**État :** la page Débit fonctionne sans aucun privilège. Les pages Programmes et Filtres
demandent le service `netscoped`, pas encore installable ; un seul filtre est possible, sur une
adresse. Les pages Réseau et Diagnostic ne sont pas encore écrites.

Compiler demande `clang` et les en-têtes de libelf et de zlib. Tests : `cargo test`, sans
root ; `scripts/test-in-vm.sh` pour le vrai service. Voir `docs/architecture.md`.
