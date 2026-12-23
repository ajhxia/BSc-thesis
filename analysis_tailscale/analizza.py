"""
analizza.py - Dai file grezzi delle prove Tailscale a una tabella CSV e ai grafici.

Struttura attesa delle cartelle (una cartella per ogni ripetizione di uno scenario):

    dati/<scenario>/<run>/peer_A/   ping.txt, iperf_tcp.json, iperf_udp.json, tailscale_ping.txt
    dati/<scenario>/<run>/          (va bene anche senza la sottocartella peer_A)

Se presenti (raccogli.sh aggiornato), legge anche:
    peer_A/netcheck.txt                    tipo di NAT visto da A (tailscale netcheck)
    peer_A/status_inizio.json, status_fine.json   percorso verso B all'inizio e alla fine
    peer_A/prova.log + supporto_A/percorso.txt    percorso durante ping, TCP e UDP

Il programma, per ogni prova:
  1. legge i file e ne estrae le metriche (read_ping, read_iperf, read_disco, ...);
  2. riunisce le metriche in una riga della tabella (collect);
  3. alla fine salva la tabella in risultati.csv e disegna un grafico per metrica (plot_metric).

Uso:
    python analizza.py           analizza la cartella "dati"
    python analizza.py --demo    analizza la cartella "esempio" (dati simulati)
"""

import argparse
import ipaddress
import json
import math
import re
from datetime import datetime
from pathlib import Path
from statistics import median
from textwrap import fill

import matplotlib
matplotlib.use("Agg")  # disegna su file, senza aprire finestre
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
import pandas as pd

# Cartella che contiene questo script: dati e risultati vengono cercati qui.
BASE = Path(__file__).resolve().parent

# I file da leggere in ciascuna prova (prodotti da raccogli.sh).
FILES = ("ping.txt", "iperf_tcp.json", "iperf_udp.json", "tailscale_ping.txt")

# Fasi della prova di cui si ricostruisce il percorso: nome in prova.log -> suffisso della colonna.
PHASES = {"ping.txt": "icmp", "iperf_tcp.json": "tcp", "iperf_udp.json": "udp"}

# Metriche mostrate nei grafici: nome colonna -> (titolo, unità di misura, colore).
# Queste colonne compaiono anche per prime nel CSV.
METRICS = {
    "rtt_avg_ms": ("Mean round-trip time", "ms", "#006D77"),
    "tcp_rx_mbps": ("TCP throughput at receiver", "Mbit/s", "#245494"),
    "udp_rx_mbps": ("UDP throughput at receiver", "Mbit/s", "#245494"),
    "udp_jitter_ms": ("UDP jitter", "ms", "#006D77"),
    "icmp_loss_pct": ("ICMP packet loss", "%", "#A74A22"),
    "udp_loss_pct": ("UDP packet loss", "%", "#A74A22"),
}

# Percorso osservato dal monitor durante ogni fase: colonne mostrate subito dopo percorsi_disco.
PATH_COLUMNS = ["percorso_icmp", "percorso_tcp", "percorso_udp"]

# Espressione regolare per un numero decimale positivo, con "." o "," come separatore.
NUM = r"(\d+(?:[.,]\d+)?)"


def number(value):
    """Converte un testo o un numero in float, accettando la virgola decimale.
    Rifiuta valori negativi, infiniti o NaN, che indicherebbero un file corrotto."""
    x = float(str(value).replace(",", "."))
    if not math.isfinite(x) or x < 0:
        raise ValueError("valore fuori intervallo")
    return x


# ---------------------------------------------------------------------------
# Lettura dei file grezzi.
# Ogni funzione riceve il testo del file e la lista "issues", in cui aggiunge
# un avviso per ogni dato mancante. Restituisce un dizionario {colonna: valore}.
# ---------------------------------------------------------------------------

def read_ping(text, issues):
    """Legge il riepilogo finale del ping di Linux, ad esempio:
        30 packets transmitted, 30 received, 0% packet loss, time 29047ms
        rtt min/avg/max/mdev = 48.064/48.685/49.749/0.412 ms
    """
    data = {}

    # Percentuale di pacchetti persi.
    loss = re.search(NUM + r"%\s*packet loss", text)
    if loss:
        data["icmp_loss_pct"] = number(loss.group(1))
    else:
        issues.append("ping: manca la percentuale di perdita")

    # I quattro valori min/avg/max/mdev in ms (macOS scrive "round-trip" invece di "rtt").
    stats = re.search(r"(?:rtt|round-trip)[^=\n]*=\s*" + "/".join([NUM] * 4) + r"\s*ms", text)
    if stats:
        for name, value in zip(("min", "avg", "max", "mdev"), stats.groups()):
            data[f"rtt_{name}_ms"] = number(value)
    elif data.get("icmp_loss_pct") == 100:
        issues.append("ping: nessuna risposta, RTT non disponibile")
    else:
        issues.append("ping: riepilogo RTT assente o incompleto")
    return data


def read_iperf(text, protocol, issues):
    """Legge l'output JSON del client iperf3 (opzione -J). protocol è "tcp" o "udp".

    Il throughput utile è quello misurato dal ricevitore (end.sum_received),
    non il bitrate inviato o richiesto. Nota: in iperf3 il campo "sender" dei
    riepiloghi indica se l'host locale era il mittente del test, non se quel
    riepilogo è del mittente, quindi non serve a scartare sum_received.
    """
    obj = json.loads(text)
    if obj.get("error"):  # iperf3 non è riuscito a fare il test
        raise ValueError(str(obj["error"])[:180])

    # Parametri del test, scritti da iperf3 all'inizio del JSON.
    meta = obj.get("start", {}).get("test_start", {})
    if str(meta.get("protocol", protocol)).lower() != protocol:
        raise ValueError("protocollo diverso dal nome del file")

    data = {}
    if "reverse" in meta:  # con -R il server (B) invia e il client (A) riceve
        data[f"{protocol}_direzione"] = "B-A" if meta["reverse"] else "A-B"
    if meta.get("duration") is not None:
        data[f"{protocol}_durata_s"] = number(meta["duration"])
    if protocol == "udp" and meta.get("target_bitrate") is not None:
        data["udp_offerto_mbps"] = number(meta["target_bitrate"]) / 1e6

    # Riepilogo del ricevitore. Alcune versioni vecchie, in UDP, scrivono solo
    # end.sum: lo usiamo come ricevitore solo se dichiara esplicitamente sender=false.
    end = obj["end"]
    legacy = end.get("sum") or {}
    rx = end.get("sum_received") or {}
    if protocol == "udp" and not rx and legacy.get("sender") is False:
        rx = legacy
    measured = bool(rx) and rx.get("seconds") != 0  # una durata zero non è una misura

    if measured and rx.get("bits_per_second") is not None:
        data[f"{protocol}_rx_mbps"] = number(rx["bits_per_second"]) / 1e6  # bit/s -> Mbit/s
    else:
        issues.append(f"{protocol}: throughput del ricevitore non disponibile")

    if protocol == "udp":
        # Jitter e perdita: preferiamo il riepilogo del ricevitore, altrimenti end.sum.
        for field, column in (("jitter_ms", "udp_jitter_ms"), ("lost_percent", "udp_loss_pct")):
            source = rx if measured and rx.get(field) is not None else legacy
            if source.get(field) is None or source.get("packets") == 0:
                issues.append(f"udp: {field} non disponibile")
            elif field == "jitter_ms" and source.get("lost_percent") == 100:
                # Se non è arrivato nessun datagramma il jitter non ha senso.
                issues.append("udp: nessun datagramma ricevuto, jitter non disponibile")
            else:
                data[column] = number(source[field])
    return data


def classify_endpoint(endpoint):
    """Dice che tipo di percorso indica l'endpoint di un pong di tailscale ping."""
    if endpoint.startswith("derp("):  # es. DERP(fra): relay di Tailscale
        return "DERP"
    if endpoint.startswith("peer-relay("):  # relay tramite un altro nodo della tailnet
        return "Peer Relay"
    # Altrimenti ci aspettiamo IP:porta (IPv6 tra parentesi quadre): connessione diretta.
    host, _, port = endpoint.rpartition(":")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return "?"
    return "Direct" if port.isdigit() else "?"


def read_disco(text, issues):
    """Riassume i percorsi visti da tailscale ping, ad esempio "DERP > Direct".
    Le ripetizioni consecutive dello stesso percorso vengono contate una volta sola.

    Con raccogli.sh aggiornato ogni riga inizia con l'orario epoch, ad esempio
        [1797793354.415827] avvio tailscale ping
        [1797793355.026602] pong from peer-b (100.71.152.96) via 192.168.1.5:41641 in 3ms
    e allora calcola anche dopo quanti secondi dall'avvio arriva il primo pong diretto."""
    paths = []
    start = first_direct = None
    pongs = 0
    for line in text.splitlines():
        stamp = re.match(r"\[(\d+(?:\.\d+)?)\]", line)
        t = float(stamp.group(1)) if stamp else None
        if start is None and t is not None and "avvio" in line:
            start = t
        match = re.search(r"pong from .*? via (\S+) in ", line, re.I)
        if not match:
            continue
        pongs += 1
        kind = classify_endpoint(match.group(1).lower())
        if kind == "Direct" and first_direct is None:
            first_direct = t
        if not paths or paths[-1] != kind:
            paths.append(kind)
    if not paths or "?" in paths:
        issues.append("DISCO: risposte assenti o percorso non riconosciuto")
    data = {"percorsi_disco": " > ".join(paths), "disco_pong": pongs}
    if start is not None and first_direct is not None:
        data["disco_primo_direct_s"] = round(first_direct - start, 3)
    return data


def read_netcheck(text, issues):
    """Legge le righe principali di tailscale netcheck, ad esempio
        * UDP: true
        * MappingVariesByDestIP: true      (true = NAT con mapping dipendente dalla destinazione)
        * PortMapping: UPnP, NAT-PMP       (vuoto = nessun port mapping disponibile)
        * Nearest DERP: Frankfurt
    """
    fields = dict(re.findall(r"^\s*\*\s*([^:\n]+):[ \t]*(.*)$", text, re.M))
    columns = {"UDP": "nat_udp", "MappingVariesByDestIP": "nat_mapping_varia",
               "PortMapping": "nat_port_mapping", "Nearest DERP": "derp_vicino"}
    data = {col: fields[key].strip() for key, col in columns.items() if key in fields}
    if "UDP" not in fields:
        issues.append("netcheck: report non riconosciuto")
    return data


def read_status(text, target):
    """Da tailscale status --json ricava il percorso verso il peer con IP target.
    Stessa regola del comando tailscale status: CurAddr = diretto, PeerRelay = peer relay,
    altrimenti Relay = DERP. Restituisce None se il peer non è nella tailnet."""
    for peer in (json.loads(text).get("Peer") or {}).values():
        if target in (peer.get("TailscaleIPs") or []):
            if peer.get("CurAddr"):
                return "Direct"
            if peer.get("PeerRelay"):
                return "Peer Relay"
            return "DERP" if peer.get("Relay") else "nessuno"
    return None


def read_log(text):
    """Da prova.log ricava l'IP di B e gli orari (epoch) di inizio e fine di ogni fase."""
    target = re.search(r"^destinazione=(\S+)", text, re.M)
    windows = {}
    for name in PHASES:
        times = {}
        for stamp, step in re.findall(r"^(\S+)\s+(inizio|fine)\s+" + re.escape(name) + r"\b", text, re.M):
            times[step] = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
        if len(times) == 2:
            windows[name] = (times["inizio"], times["fine"])
    return (target.group(1) if target else None), windows


def read_timeline(text, target, windows, issues):
    """Dal monitor supporto_A/percorso.txt (righe "epoch IP nome utente OS stato") ricava il
    percorso verso B durante ogni fase. Se nella stessa fase compaiono percorsi diversi
    il risultato è "Misto (...)": quella misura non va attribuita a un solo percorso."""
    labels = {"relay": "DERP", "direct": "Direct", "peer-relay": "Peer Relay"}
    samples = []
    for line in text.splitlines():
        items = line.split(maxsplit=2)
        if len(items) != 3 or items[1] != target or not re.search(r"\bactive\b", items[2]):
            continue
        match = re.search(r"(?:^|[;\s])(peer-relay|relay|direct)\b", items[2])
        if match:
            samples.append((float(items[0]), labels[match.group(1)]))
    data = {}
    for name, phase in PHASES.items():
        if name not in windows:
            continue
        start, stop = windows[name]
        seen = list(dict.fromkeys(p for t, p in sorted(samples) if start <= t <= stop))
        if not seen:
            issues.append(f"percorso {phase}: nessun campione nel monitor")
        elif len(seen) == 1:
            data["percorso_" + phase] = seen[0]
        else:
            data["percorso_" + phase] = "Misto (" + ", ".join(seen) + ")"
            issues.append(f"percorso {phase}: cambiato durante la misura")
    return data


def read_extras(folder, trial, row, issues):
    """Legge i file aggiunti nella nuova versione di raccogli.sh. Sono facoltativi:
    se mancano (prove raccolte prima) non viene segnalato nulla."""
    def text(path):
        return path.read_text(encoding="utf-8-sig", errors="replace") if path.is_file() else None

    netcheck = text(folder / "netcheck.txt")
    if netcheck is not None:
        row.update(read_netcheck(netcheck, issues))

    log = text(folder / "prova.log")
    if log is None:
        return
    target, windows = read_log(log)
    if target is None:
        return
    for moment in ("inizio", "fine"):
        status = text(folder / f"status_{moment}.json")
        if status is not None:
            row[f"percorso_status_{moment}"] = read_status(status, target)
    timeline = text(trial / "supporto_A" / "percorso.txt")
    if timeline is not None:
        row.update(read_timeline(timeline, target, windows, issues))


# ---------------------------------------------------------------------------
# Raccolta dei dati di una prova
# ---------------------------------------------------------------------------

def collect(folder, trial, scenario, run, demo):
    """Legge tutti i file di una prova e restituisce una riga della tabella.
    folder è la cartella con i file di misura, trial la cartella della run."""
    row = {"origine": "SIMULATI" if demo else "misure", "scenario": scenario, "run": run}
    issues = []
    for filename in FILES:
        path = folder / filename
        if not path.is_file():
            issues.append("manca " + filename)
            continue
        try:
            # utf-8-sig ignora l'eventuale BOM che alcuni editor di Windows aggiungono.
            text = path.read_text(encoding="utf-8-sig", errors="replace")
            # Protezione: i JSON della demo non devono finire tra i dati veri.
            if not demo and filename.endswith(".json") and re.search(r'"simulated"\s*:\s*true', text):
                raise SystemExit(f"Trovato un JSON della demo in {path}. Separalo dai dati reali.")
            if filename == "ping.txt":
                row.update(read_ping(text, issues))
            elif filename == "tailscale_ping.txt":
                row.update(read_disco(text, issues))
            else:
                row.update(read_iperf(text, "tcp" if "tcp" in filename else "udp", issues))
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            # Un file illeggibile non blocca l'analisi: diventa un avviso nel CSV.
            issues.append(f"{filename}: {exc}")
    try:
        read_extras(folder, trial, row, issues)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        issues.append(f"file aggiuntivi: {exc}")

    # Le colonne principali esistono sempre, anche vuote, così il CSV ha sempre la stessa forma.
    for key in ["percorsi_disco", *PATH_COLUMNS, "rtt_min_ms", "rtt_max_ms", "rtt_mdev_ms", *METRICS]:
        row.setdefault(key, None)
    row["avvisi"] = " | ".join(issues)
    return row


def find_trials(root, demo):
    """Restituisce (cartella con i file, cartella della run, scenario, run) per ogni prova
    in root/<scenario>/<run>."""
    trials = []
    for trial in sorted(root.glob("*/*")):
        if not trial.is_dir():
            continue
        # I file possono stare in <run>/peer_A oppure direttamente in <run>, ma non in entrambe.
        folders = [p for p in (trial, trial / "peer_A") if any((p / f).exists() for f in FILES)]
        if len(folders) > 1:
            raise SystemExit(f"Due serie nella stessa prova: {trial}. Tienine una sola.")
        if not folders:
            print(f"Nessun file riconosciuto in {trial}")
            continue
        if not demo and (folders[0] / "SIMULATI.txt").exists():
            raise SystemExit("Trovati esempi simulati nei dati reali. Spostali prima di proseguire.")
        trials.append((folders[0], trial, trial.parent.name, trial.name))
    return trials


# ---------------------------------------------------------------------------
# Grafici
# ---------------------------------------------------------------------------

def plot_metric(df, key, dest, demo):
    """Un grafico a punti per una metrica: sull'asse x gli scenari, ogni punto è
    una ripetizione (run) e il trattino orizzontale è la mediana dello scenario.
    Salva lo stesso grafico in PNG (anteprima) e PDF (per LaTeX)."""
    title, unit, color = METRICS[key]
    valid = df[key].dropna()
    if valid.empty:  # nessun valore: niente grafico
        return
    groups = list(df.groupby("scenario", sort=True))

    # Limite superiore dell'asse y: 17% sopra il massimo, mai oltre 100 per le percentuali.
    limit = valid.max() * 1.17
    if unit == "%":
        limit = min(100, limit)
    limit = float(limit) or 1  # se tutti i valori sono 0 evita un asse di altezza zero

    # Figura più larga se ci sono tanti scenari; titolo e sottotitolo in alto a sinistra.
    fig, ax = plt.subplots(figsize=(max(5.5, 1.4 * len(groups) + 1.4), 3.38))
    fig.subplots_adjust(left=.14, right=.97, top=.78, bottom=.26)
    fig.text(.055, .92, title, size=14, fontweight="bold", color="#152F46", va="center")
    fig.text(.055, .83, "Dots show individual runs. The horizontal line marks the median.",
             size=9, color="#39546A")

    # Stile minimale: solo griglia orizzontale e asse x.
    ax.set_axisbelow(True)
    ax.grid(axis="y", color="#DCE5EC", linewidth=.7)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color("#A3B4C0")
    ax.tick_params(length=0, pad=6, labelsize=9, colors="#243F52")

    labels = []
    for x, (scenario, subset) in enumerate(groups):
        y = subset[key].dropna().astype(float).tolist()
        n = len(y)
        # Etichetta: nome dello scenario (a capo ogni 16 caratteri) e quante run hanno il valore.
        labels.append(fill(scenario.replace("_", " "), 16) + f"\n{n}/{len(subset)} valid")
        if n == 0:
            ax.text(x, .45 * limit, "No data", ha="center", size=9)
            continue
        # Distribuisce i punti in orizzontale attorno a x, così non si sovrappongono.
        xs = [x + .42 * (i / (n - 1) - .5) for i in range(n)] if n > 1 else [x]
        ax.hlines(median(y), x - .31, x + .31, lw=2.3, color="#132F46", zorder=2)
        ax.scatter(xs, y, color=color, s=42, edgecolor="white", linewidth=.8, zorder=3)

    ax.set_xticks(range(len(labels)), labels)
    ax.set_xlim(-.58, len(groups) - .42)
    ax.set_ylim(-.045 * limit, limit * 1.055)
    ax.yaxis.set_major_locator(MaxNLocator(nbins=5, steps=[1, 2, 2.5, 5, 10]))
    ax.set_ylabel(unit, rotation=0, labelpad=19, color="#243F52", size=10)
    if demo:
        fig.text(.5, .033, "SIMULATED DATA   /   EXAMPLE ONLY", ha="center", color="#9B421C",
                 size=8, fontweight="bold")

    for ext in ("png", "pdf"):
        fig.savefig(dest / f"{key}.{ext}", dpi=240, bbox_inches="tight", pad_inches=.12)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Programma principale
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Estrai le metriche da ping, iperf3 e Tailscale.")
    parser.add_argument("--demo", action="store_true", help="Usa solo gli esempi simulati.")
    demo = parser.parse_args().demo

    # 1. Legge ogni prova e ne ricava una riga della tabella.
    root = BASE / ("esempio" if demo else "dati")
    root.mkdir(exist_ok=True)
    records = []
    for folder, trial, scenario, run in find_trials(root, demo):
        row = collect(folder, trial, scenario, run, demo)
        if row["avvisi"]:
            print(f"{scenario}/{run}: {row['avvisi']}")
        records.append(row)
    if not records:
        raise SystemExit(f"Nessuna prova. Inserisci i file in {root}/E03/run_01/peer_A/ oppure usa --demo.")

    # 2. Crea una nuova cartella con data e ora, così i risultati precedenti non vengono sovrascritti.
    out = BASE / ("risultati_demo" if demo else "risultati") / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    charts = out / "grafici"
    charts.mkdir(parents=True)

    # 3. Costruisce la tabella: prima le colonne principali, poi le altre in ordine alfabetico,
    #    infine gli avvisi.
    df = pd.DataFrame(records)
    df[list(METRICS)] = df[list(METRICS)].apply(pd.to_numeric, errors="coerce")
    first = ["origine", "scenario", "run", "percorsi_disco", *PATH_COLUMNS, *METRICS]
    extra = sorted(set(df.columns) - set(first) - {"avvisi"})
    df = df[first + extra + ["avvisi"]]

    # CSV in formato italiano (";" tra i campi, "," per i decimali), leggibile da Excel.
    df.to_csv(out / "risultati.csv", sep=";", decimal=",", index=False,
              encoding="utf-8-sig", float_format="%.8g")

    # 4. Un grafico per ogni metrica.
    for key in METRICS:
        plot_metric(df, key, charts, demo)

    print("DATI SIMULATI" if demo else "ANALISI DELLA CARTELLA DATI")
    print(f"{len(df)} prove. File salvati in {out}")


if __name__ == "__main__":
    main()
