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

Touches : `↑↓` carte, `u` octets ou bits, `←→` ou `1` à `5` page, `q` quitter.

**État :** la page Débit fonctionne, sans aucun privilège. Les pages Programmes, Filtres,
Réseau et Diagnostic ne sont pas encore écrites.

Tests : `cargo test`. Ils ne demandent pas root et ne touchent pas au réseau.
