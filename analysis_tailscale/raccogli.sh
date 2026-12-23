set -euo pipefail # esce se un comando fallisce o se una variabile non è definita;
                  # in una pipeline conta l'errore di qualunque comando, non solo dell'ultimo

export LC_ALL=C # imposta la lingua in inglese per avere output prevedibili

umask 077 # imposta i permessi dei file creati a 600

# controlla argomenti e prerequisiti.
# Scenario e ripetizione: lettere, cifre, "_", "-" e "." (es. E1.01_same_local_network test_01).
# Il primo carattere dev'essere una lettera o una cifra, così non si possono usare "." o "..".
if [[ $# != 3 || ! $1 =~ ^[[:alnum:]][[:alnum:]._-]*$ || ! $2 =~ ^[[:alnum:]][[:alnum:]._-]*$ ||
      ! $3 =~ ^100\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    echo "Uso: bash raccogli.sh SCENARIO RIPETIZIONE IP_TAILSCALE_B" >&2
    echo "Esempio: bash raccogli.sh E1.01_same_local_network test_01 100.90.10.2" >&2
    exit 2
fi

# controlla che l'IP sia nel range
if (( 10#${BASH_REMATCH[1]} < 64 || 10#${BASH_REMATCH[1]} > 127 ||
      10#${BASH_REMATCH[2]} > 255 || 10#${BASH_REMATCH[3]} > 255 )); then
    echo "Inserisci l'IPv4 Tailscale del peer B (100.64.0.0/10)." >&2
    exit 2
fi

# controlla che i comandi richiesti siano disponibili
for tool in tailscale ping iperf3 timeout; do
    command -v "$tool" >/dev/null || { echo "Manca $tool" >&2; exit 1; }
done
B="$3"

# controlla che l'IP non sia quello del peer A
if [[ $(tailscale ip -4) == "$B" ]]; then
    echo "Hai indicato l'indirizzo di A. Serve quello di B." >&2
    exit 2
fi

# crea la cartella di destinazione e entra in peer_A
root="$HOME/experiments/$1/$2"
mkdir -p "$root"

if ! mkdir "$root/peer_A"; then
    echo "La prova $1/$2 esiste già. Per ripetere usa un nuovo nome, es. test_02." >&2
    exit 1
fi

cd "$root/peer_A" # entra nella cartella di destinazione

echo "Salvataggio in $PWD" # stampa la cartella di destinazione

echo "destinazione=$B" > prova.log # salva l'IP di destinazione in prova.log

tailscale version >> prova.log # salva la versione di Tailscale in prova.log

iperf3 --version >> prova.log # salva la versione di iperf3 in prova.log

# stato di Tailscale all'inizio: per ogni peer indica percorso (CurAddr, Relay, PeerRelay)
tailscale status --json > status_inizio.json 2>> errori.log || true

# monitor in background: ogni secondo salva "tailscale status" preceduto dall'orario epoch.
# Serve a sapere su quale percorso (direct, relay, peer-relay) sono stati fatti ping e iperf3.
mkdir -p "$root/supporto_A"
monitor() {
    while :; do
        t=$(date +%s.%N)
        tailscale status 2>/dev/null | sed "s/^/$t /" || true
        sleep 1
    done
}
monitor > "$root/supporto_A/percorso.txt" &
monitor_pid=$!
trap 'kill "$monitor_pid" 2>/dev/null || true' EXIT # ferma il monitor anche se lo script si interrompe

# aggiunge l'orario epoch (come ping -D) davanti a ogni riga letta
stamp() {
    while IFS= read -r line; do
        printf '[%s] %s\n' "$(date +%s.%N)" "$line"
    done
}

# sonde DISCO con orario: la prima riga segna l'avvio, così si misura dopo quanto arriva il primo pong diretto
disco() {
    printf '[%s] avvio tailscale ping\n' "$(date +%s.%N)"
    timeout 45 tailscale ping --c=10 --until-direct=false --timeout=2s "$B" 2>&1 | stamp
}

# registra l'output di un comando in un file e logga in prova.log
record() {
    local label="$1" code=0
    shift
    echo "Avvio $label"
    printf '%s inizio %s\n' "$(date -u +%FT%T.%3NZ)" "$label" >> prova.log
    # I file .json contengono solo stdout di iperf3.
    if [[ "$label" == *.json ]]; then
        "$@" > "$label" 2>> errori.log || code=$?
    else
        "$@" > "$label" 2>&1 || code=$?
    fi
    printf '%s fine %s codice=%s\n' "$(date -u +%FT%T.%3NZ)" "$label" "$code" >> prova.log
    if ((code != 0)); then
        echo "Controlla $label e i log, codice di uscita $code" >&2
    fi
}

# registra i comandi richiesti
record netcheck.txt timeout 30 tailscale netcheck # tipo di NAT visto da A (UDP, mapping, port mapping)
record tailscale_ping.txt disco
record ping.txt timeout 50 ping -n -D -c 30 "$B"
record iperf_tcp.json timeout 60 iperf3 -c "$B" -t 30 -J
record iperf_udp.json timeout 60 iperf3 -c "$B" -u -b 10M -t 30 -J

# stato di Tailscale alla fine, per confrontarlo con quello iniziale
tailscale status --json > status_fine.json 2>> errori.log || true

# mostra  cosa devi fare dopo aver raccolto i dati
echo "Fine. Copia $root in dati/$1/ sul PC prima di ripristinare il checkpoint."
