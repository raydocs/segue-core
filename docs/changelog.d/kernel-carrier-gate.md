Engine / Kernel:
- Gate unused proxy protocols and heavy runtime/inbound modules in `segue-engine` behind `full-protocols` while introducing a `carrier-minimal` feature profile covering only VLESS (+ REALITY/Vision/XHTTP/XUDP), Hysteria 2, and Freedom.
- Configure `segue-kernel` to depend on `segue-engine` with `default-features = false, features = ["carrier-minimal"]`, dropping `segue-wireguard` (`gotatun`) from the kernel build graph.
