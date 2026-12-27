#!/usr/bin/env bash
# Installazione di un servizio separato e reversibile per NAT-B (E1.03b).
# Uso: sudo bash setup_e103_portmapping.sh <IPv4-WAN-NAT-A>
set -euo pipefail

fail() { printf 'ERRORE: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "Eseguire con sudo."
[[ $# -eq 1 ]] || fail "Uso: sudo bash $0 <IPv4-WAN-NAT-A>"

for bin in ip nft python3 systemctl miniupnpd pgrep; do
    command -v "$bin" >/dev/null || fail "Comando mancante: $bin"
done

# Controlli per evitare l'esecuzione accidentale su un'altra VM.
ip -o -4 addr show dev eth1 | grep -q '10\.10\.2\.1/24' ||
    fail "L'interfaccia eth1 non ha l'IP di NAT-B (10.10.2.1/24)."
A_WAN=$1
B_WAN=$(ip -o -4 addr show dev eth0 scope global | awk 'NR==1 {sub(/\/.*/, "", $4); print $4}')
python3 - "$A_WAN" "$B_WAN" <<'PY'
import ipaddress, sys
try:
    a, b = map(ipaddress.IPv4Address, sys.argv[1:])
    net = ipaddress.IPv4Network("192.168.1.0/24")
    assert a in net and b in net and a != b
    assert a not in (net.network_address, net.broadcast_address)
    assert b not in (net.network_address, net.broadcast_address)
except (ValueError, AssertionError):
    sys.exit("ERRORE: gli indirizzi WAN devono essere distinti e appartenere a 192.168.1.0/24.")
PY

cfg=/etc/miniupnpd/e103-lab.conf
[[ -f $cfg ]] || fail "Manca $cfg; serve la configurazione testata."
for entry in 'ext_ifname=eth0' 'listening_ip=eth1' 'ext_allow_private_ipv4=yes' \
             'enable_upnp=no' 'upnp_table_name=e103_pmp' 'upnp_nat_table_name=e103_pmp' \
             'upnp_forward_chain=miniupnpd' 'upnp_nat_chain=prerouting_miniupnpd' \
             'upnp_nat_postrouting_chain=postrouting_miniupnpd' \
             'allow 1024-65535 10.10.2.10/32 41641' \
             'deny 0-65535 0.0.0.0/0 0-65535'; do
    grep -Fxq "$entry" "$cfg" || fail "Configurazione non attesa: manca $entry"
done
grep -Eq '^enable_(pcp_pmp|natpmp)=yes$' "$cfg" || fail "NAT-PMP/PCP non abilitato."
nft list chain inet filter forward >/dev/null || fail "Manca la catena forward originale."
if systemctl is-active --quiet e103-portmapping.service ||
   systemctl is-active --quiet miniupnpd.service ||
   pgrep -x miniupnpd >/dev/null; then
    fail "miniupnpd è in esecuzione. Interrompere il processo manuale con Ctrl+C o arrestare il servizio attivo, poi riprovare."
fi

DAEMON=$(command -v miniupnpd)
install -d -m 0755 /usr/local/libexec
printf 'NAT_A_WAN=%s\n' "$A_WAN" > /etc/default/e103-portmapping
chmod 0644 /etc/default/e103-portmapping

cat > /usr/local/libexec/e103-pmp-firewall <<'HELPER'
#!/usr/bin/env bash
set -euo pipefail

# Rimuove esclusivamente gli oggetti creati per E1.03b.
cleanup() {
    local listing handle
    if listing=$(nft -a list chain inet filter forward 2>/dev/null); then
        while IFS= read -r handle; do
            if [[ $handle =~ ^[0-9]+$ ]]; then
                nft delete rule inet filter forward handle "$handle"
            fi
        done < <(awk '/comment "e103-pmp"/ && /# handle [0-9]+$/ {print $NF}' <<< "$listing")
    fi
    if nft list table inet e103_pmp >/dev/null 2>&1; then
        nft delete table inet e103_pmp
    fi
}

case "${1:-}" in
    stop)
        cleanup
        ;;
    start)
        source /etc/default/e103-portmapping
        A_WAN=${NAT_A_WAN:?Specificare NAT_A_WAN in /etc/default/e103-portmapping}
        B_WAN=$(ip -o -4 addr show dev eth0 scope global | awk 'NR==1 {sub(/\/.*/, "", $4); print $4}')
        ip -o -4 addr show dev eth1 | grep -q '10\.10\.2\.1/24'
        python3 - "$A_WAN" "$B_WAN" <<'PY'
import ipaddress, sys
a, b = map(ipaddress.IPv4Address, sys.argv[1:])
n = ipaddress.IPv4Network("192.168.1.0/24")
if not (a in n and b in n and a != b and
        a not in (n.network_address,n.broadcast_address) and
        b not in (n.network_address,n.broadcast_address)):
    sys.exit("Indirizzi WAN non validi per E1.03b.")
PY
        nft list chain inet filter forward >/dev/null
        cleanup
        tmp=$(mktemp)
        trap 'rm -f "$tmp"' EXIT
        cat > "$tmp" <<NFT
table inet e103_pmp {
    chain forward {
        type filter hook forward priority 0;
        policy accept;
        jump miniupnpd
    }
    chain miniupnpd {
    }
    chain prerouting {
        type nat hook prerouting priority -100;
        policy accept;
        iifname "eth0" ip saddr $A_WAN ip daddr $B_WAN jump prerouting_miniupnpd
    }
    chain prerouting_miniupnpd {
    }
    chain postrouting {
        type nat hook postrouting priority 100;
        policy accept;
        jump postrouting_miniupnpd
    }
    chain postrouting_miniupnpd {
    }
}
add rule inet filter forward iifname "eth0" oifname "eth1" ip saddr $A_WAN ip daddr 10.10.2.10 udp dport 41641 ct status dnat counter accept comment "e103-pmp"
NFT
        nft -c -f "$tmp"
        nft -f "$tmp"
        printf 'E1.03b: WAN NAT-A %s, WAN NAT-B %s\n' "$A_WAN" "$B_WAN"
        ;;
    *)
        printf 'Uso: %s start|stop\n' "$0" >&2
        exit 2
        ;;
esac
HELPER
chmod 0755 /usr/local/libexec/e103-pmp-firewall

cat > /etc/systemd/system/e103-portmapping.service <<UNIT
[Unit]
Description=Tailscale E1.03b - port mapping sperimentale su NAT-B
Wants=network-online.target
After=network-online.target nftables.service
ConditionPathExists=/etc/miniupnpd/e103-lab.conf

[Service]
Type=simple
ExecStartPre=/usr/local/libexec/e103-pmp-firewall start
ExecStart=$DAEMON -d -f /etc/miniupnpd/e103-lab.conf
ExecStopPost=/usr/local/libexec/e103-pmp-firewall stop

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/e103-portmapping.service

systemctl daemon-reload

printf '\nServizio dedicato installato (non avviato e non abilitato automaticamente).\n'
printf 'Avvia: sudo systemctl start e103-portmapping\n'
printf 'Controlla: sudo systemctl status e103-portmapping --no-pager\n'
printf 'Ferma: sudo systemctl stop e103-portmapping\n'
printf 'Se cambia l\x27IP WAN di NAT-A, aggiorna /etc/default/e103-portmapping.\n'
