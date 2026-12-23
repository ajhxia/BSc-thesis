#!/usr/bin/env python3
"""Controlli locali per Analisi Tailscale. Python 3.9+, solo libreria standard.

Copia questo file accanto ad analizza.py, poi esegui da PowerShell
    py verifica.py --demo
    py verifica.py
    py verifica.py --scenario E1.01_same_local_network --run test_01 --completa

Legge dati/<scenario>/<run>/peer_A (o i file direttamente nella run).
Scrive report HTML e CSV separati per dati reali e demo. Non avvia test,
non cambia i dati originali e non esclude prove da analizza.py.
Codici di uscita: 0 controlli superati, 1 dubbi, 2 errori o input assente.
"""
import argparse
import csv
import ipaddress
import json
import math
import re
import struct
import sys
from dataclasses import dataclass, field
from datetime import datetime
from html import escape
from pathlib import Path

BASE = Path(__file__).resolve().parent
FILES = ("tailscale_ping.txt", "ping.txt", "iperf_tcp.json", "iperf_udp.json")
LEVEL = ("VERDE", "GIALLO", "ROSSO")
TITLES = ("Controlli superati", "Da verificare", "Dati mancanti o incoerenti")
NUM = r"(\d+(?:[.,]\d+)?)"


@dataclass
class Run:
    folder: Path
    values: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    windows: dict = field(default_factory=dict)
    targets: dict = field(default_factory=dict)

    @property
    def level(self):
        return max((level for level, _ in self.issues), default=0)

    @property
    def name(self):
        return f"{self.folder.parent.name}/{self.folder.name}"

    def warn(self, message):
        self.issues.append((1, message))

    def error(self, message):
        self.issues.append((2, message))

    def read(self, path, *, required=2, empty=False):
        name = path.relative_to(self.folder).as_posix()
        if not path.is_file():
            if required:
                self.issues.append((required, f"Manca {name}. Verifica la copia dalla VM."))
            return None
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            self.error(f"Impossibile leggere {name}. Verifica i permessi.")
            return None
        if not empty and not text.strip():
            self.issues.append((required or 1, f"{name} è vuoto. Controlla la raccolta sulla VM."))
            return None
        return text

    def target(self, source, address):
        try:
            addr = ipaddress.ip_address(address)
        except (ValueError, TypeError):
            return
        self.targets[source] = str(addr)


def numeric(value):
    if isinstance(value, bool):
        return None
    try:
        x = float(str(value).replace(",", "."))
    except (ValueError, TypeError, OverflowError):
        return None
    return x if math.isfinite(x) and x >= 0 else None


def inspect_log(run, folder):
    log = run.read(folder / "prova.log", required=1)
    errors = run.read(folder / "errori.log", required=1, empty=True)
    if errors and errors.strip():
        run.warn("errori.log contiene messaggi di iperf3. Leggili prima di usare i dati.")
    if not log:
        return
    target = re.search(r"^destinazione=(\S+)", log, re.M)
    if target:
        run.target("prova.log", target[1])
    if "prova.log" not in run.targets:
        run.warn("prova.log senza un indirizzo di destinazione valido. Verifica l’IP di B.")
    for name in FILES:
        ending = re.findall(r"\bfine\s+" + re.escape(name) + r"\s+codice=(\d+)\b", log)
        if not ending:
            run.warn(f"prova.log senza fine per {name}. Controlla se lo script è stato interrotto.")
            continue
        if len(ending) > 1:
            run.error(f"Più esecuzioni per {name} in prova.log. Separa le ripetizioni.")
            continue
        code = ending[0]
        if code != "0":
            why = "timeout" if code == "124" else "esito da interpretare"
            run.warn(f"{name} ha restituito codice {code} ({why}). Confronta il file con lo scenario.")
        times = {}
        for stamp, step in re.findall(r"^(\S+)\s+(inizio|fine)\s+" + re.escape(name) + r"\b", log, re.M):
            try:
                dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                if dt.tzinfo:
                    times[step] = dt.timestamp()
            except (ValueError, OverflowError, OSError):
                pass
        if len(times) != 2 or times["fine"] < times["inizio"]:
            run.warn(f"Orari UTC assenti o incoerenti per {name} in prova.log.")
        else:
            run.windows[name] = (times["inizio"], times["fine"])


def path_type(token):
    token = token.lower()
    if token.startswith("derp("):
        return "DERP"
    if token.startswith("peer-relay("):
        return "Peer Relay"
    try:
        host, port = token.rsplit(":", 1)
        ipaddress.ip_address(host.strip("[]"))
        if port.isdigit() and 0 < int(port) <= 65535:
            return "Direct"
    except ValueError:
        pass
    return "?"


def inspect_disco(run, text):
    paths = []
    matches = re.findall(r"pong from (.*?) via (\S+) in ", text, re.I)
    for peer, endpoint in matches:
        ip = re.search(r"\(([\d.]+)\)", peer)
        if ip:
            run.target("tailscale_ping.txt", ip[1])
        kind = path_type(endpoint)
        if not paths or paths[-1] != kind:
            paths.append(kind)
    addresses = set(re.findall(r"pong from .*?\(([0-9.]+)\) via ", text, re.I))
    if len(addresses) > 1:
        run.error("Più peer di destinazione in tailscale_ping.txt. Separa i risultati delle diverse prove.")
    run.values["pong"] = len(matches)
    run.values["percorsi_disco"] = " > ".join(paths)
    if not paths:
        run.warn("Nessun pong DISCO riconosciuto. Leggi tailscale_ping.txt per distinguere timeout ed errori.")
    elif "?" in paths:
        run.warn("Percorso DISCO non riconosciuto. Verifica il formato di tailscale_ping.txt.")


def inspect_ping(run, text):
    header = re.search(r"^PING\s+([\d.]+)", text, re.M)
    if header:
        run.target("ping.txt", header[1])
    stats = re.search(r"(\d+) packets transmitted,\s*(\d+) (?:packets )?received,.*?"
                      + NUM + r"%\s*packet loss", text)
    if not stats:
        run.error("ping.txt senza riepilogo ICMP in inglese. Verifica la fine del file e l’uso di raccogli.sh.")
        return
    tx, rx = int(stats[1]), int(stats[2])
    loss = numeric(stats[3])
    if tx == 0 or rx > tx or loss is None or loss > 100 or abs(100*(tx-rx)/tx-loss) > 0.51:
        run.error("ping.txt riporta conteggi o percentuale di perdita incoerenti.")
        return
    run.values.update(icmp_inviati=tx, icmp_ricevuti=rx, icmp_loss_pct=loss)
    if tx != 30:
        run.warn(f"ping.txt riporta {tx} invii. Il profilo standard ne prevede 30.")
    if rx == 0:
        run.warn("Perdita ICMP del 100%. Conserva la perdita misurata e lascia vuoto l’RTT.")
        return
    rtt = re.search(r"(?:rtt|round-trip)[^=\n]*=\s*" + "/".join([NUM]*4) + r"\s*ms", text)
    if not rtt:
        run.warn("Risposte ICMP presenti ma riepilogo RTT mancante in ping.txt.")
        return
    lo, mean, hi, dev = map(numeric, rtt.groups())
    if None in (lo, mean, hi, dev) or not lo <= mean <= hi:
        run.error("Riepilogo RTT incoerente in ping.txt. Verifica il file originale.")
    else:
        run.values["rtt_avg_ms"] = mean


def inspect_iperf(run, text, proto, demo):
    name = "iperf_" + proto + ".json"
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        run.error(f"{name} contiene JSON illeggibile. Controlla se il test o la copia si sono interrotti.")
        return
    if not isinstance(obj, dict):
        run.error(f"{name} non contiene un oggetto iperf3.")
        return
    if not demo and (obj.get("simulated") is True or re.search(r'"simulated"\s*:\s*true', text)):
        run.error(f"{name} contiene dati simulati. Separa gli esempi dalle misure reali.")
        return
    if obj.get("error"):
        run.error(f"{name} segnala «{str(obj['error'])[:160]}». Verifica iperf3 su B e la connettività.")
        return
    start, end = obj.get("start", {}), obj.get("end")
    if not isinstance(start, dict) or not isinstance(end, dict) or not end:
        run.error(f"{name} senza riepilogo finale valido. Controlla il server e il log.")
        return
    conn = start.get("connecting_to")
    if isinstance(conn, dict) and isinstance(conn.get("host"), str):
        run.target(name, conn["host"])
    meta = start.get("test_start", {})
    if not isinstance(meta, dict):
        run.error(f"{name} ha metadati test_start non validi.")
        return
    if not meta.get("protocol"):
        run.warn(f"Protocollo non indicato in {name}. Controlla il nome del file.")
    elif str(meta["protocol"]).lower() != proto:
        run.error(f"Protocollo errato in {name}. Verifica se i file TCP e UDP sono stati scambiati.")
        return
    if meta.get("reverse") in (1, True, "1"):
        run.warn(f"{name} è in direzione inversa. Separa questa prova da quelle A verso B.")
    duration = numeric(meta.get("duration"))
    if duration is not None and duration != 30:
        run.warn(f"{name} richiede {duration:g} s. Confronta solo prove di durata omogenea.")
    if proto == "udp" and meta.get("target_bitrate") is not None:
        offered = numeric(meta["target_bitrate"])
        if offered != 10_000_000:
            run.warn("Carico UDP diverso da 10 Mbit/s o non valido. Verifica il profilo scelto.")
    rx, legacy = end.get("sum_received") or {}, end.get("sum") or {}
    if not isinstance(rx, dict) or (proto == "udp" and not isinstance(legacy, dict)):
        run.error(f"Struttura del riepilogo non valida in {name}.")
        return
    # In iperf3 "sender" indica il ruolo dell'host locale, non chi ha misurato
    # sum_received: per questo non lo si usa per scartare il riepilogo del ricevitore.
    if proto == "udp" and not rx and legacy.get("sender") is False:
        rx = legacy
    if not rx and (proto == "tcp" or not legacy):
        run.error(f"{name} senza riepilogo utilizzabile. Controlla la versione di iperf3 e il file originale.")
        return
    seconds, rate = numeric(rx.get("seconds")), numeric(rx.get("bits_per_second"))
    if rx and "seconds" in rx and (seconds is None or seconds == 0):
        run.warn(f"Durata del ricevitore nulla o non valida in {name}. Verifica la misura.")
        rx, rate = {}, None
    elif seconds is not None and duration and seconds < duration - 1:
        run.warn(f"{name} riporta {seconds:g} s ricevuti su {duration:g} s richiesti. Verifica eventuali interruzioni.")
    if rate is None:
        run.warn(f"Throughput del ricevitore non disponibile in {name}. Controlla end.sum_received.")
    else:
        run.values[proto + "_rx_mbps"] = rate / 1e6
    if proto == "tcp":
        return
    # In vecchie versioni di iperf3, solo end.sum riporta perdita e jitter.
    quality = rx if rx.get("lost_percent") is not None else legacy
    loss = numeric(quality.get("lost_percent"))
    packets = numeric(quality.get("packets"))
    if packets == 0:
        run.warn("Nessun datagramma conteggiato nel riepilogo UDP. Perdita e jitter non disponibili.")
        return
    if loss is None:
        run.warn("Perdita UDP assente o illeggibile. Verifica iperf_udp.json.")
    elif loss > 100:
        run.error("Percentuale di perdita UDP superiore al 100%. Controlla il JSON originale.")
        return
    else:
        run.values["udp_loss_pct"] = loss
        lost = numeric(quality.get("lost_packets"))
        if packets and lost is not None and (lost > packets or abs(100 * lost / packets - loss) > 0.51):
            run.error("Conteggi e percentuale di perdita UDP incoerenti. Verifica iperf_udp.json.")
    if loss == 100:
        run.warn("Perdita UDP del 100%. Conserva la perdita e lascia vuoto il jitter.")
        return
    source = rx if rx.get("jitter_ms") is not None else legacy
    jitter = numeric(source.get("jitter_ms"))
    if jitter is None or numeric(source.get("packets")) == 0:
        run.warn("Jitter UDP non disponibile. Controlla iperf_udp.json.")
    else:
        run.values["udp_jitter_ms"] = jitter


def inspect_timeline(run, full):
    """Classifica solo i campioni attivi di B entro gli orari UTC dello script."""
    timeline = run.folder / "supporto_A" / "percorso.txt"
    if not full and not timeline.is_file():
        return
    text = run.read(timeline, required=1)
    if not text:
        return
    target = run.targets.get("prova.log")
    if not target:
        run.warn("Senza la destinazione in prova.log non si possono attribuire i campioni di percorso.txt.")
        return
    samples = []
    for line in text.splitlines():
        # Il monitor della guida salva: epoch IP nome utente OS stato ...
        items = line.split(maxsplit=2)
        if len(items) != 3 or items[1] != target:
            continue
        t = numeric(items[0])
        if t is None or not re.search(r"\bactive\b", items[2]):
            continue
        match = re.search(r"(?:^|[;\s])(peer-relay|relay|direct)\b", items[2])
        if match:
            samples.append((t, {"relay":"DERP", "direct":"Direct", "peer-relay":"Peer Relay"}[match[1]]))
    for name, phase in zip(FILES[1:], ("icmp", "tcp", "udp")):
        if name not in run.windows:
            continue
        start, stop = run.windows[name]
        data = sorted((t, p) for t, p in samples if start <= t <= stop)
        if not data:
            run.warn(f"Nessun campione attivo di B nella fase {phase.upper()}. Controlla percorso.txt e gli orari.")
            continue
        times = [start] + [t for t, _ in data] + [stop]
        seen = list(dict.fromkeys(p for _, p in data))
        path = seen[0] if len(seen) == 1 else "Misto (" + ", ".join(seen) + ")"
        if len(seen) > 1:
            run.warn(f"Percorso misto in {phase.upper()}. Tienilo distinto dalle fasi con un solo percorso.")
        if any(b - a > 3 for a, b in zip(times, times[1:])):
            path += " (parziale)"
            run.warn(f"Intervallo oltre 3 s senza campioni attivi in {phase.upper()}. Verifica la cronologia.")
        run.values["percorso_" + phase] = path


def inspect_capture(run, path):
    """Controllo leggero: legge la prima intestazione, senza decodificare il traffico."""
    short = path.relative_to(run.folder).as_posix()
    if not path.is_file():
        run.warn(f"Manca {short}. Verifica che la cattura fosse prevista e trasferita.")
        return
    try:
        size = path.stat().st_size
        with path.open("rb") as file:
            header = file.read(40)
    except OSError:
        run.warn(f"Impossibile leggere {short}. Verifica i permessi.")
        return
    endian = {bytes.fromhex(m): order for m, order in (
        ("d4c3b2a1", "<"), ("a1b2c3d4", ">"), ("4d3cb2a1", "<"), ("a1b23c4d", ">"))}
    if len(header) < 24:
        run.warn(f"{short} vuoto o troncato. Verifica la copia e il log di tcpdump.")
    elif header[:4] not in endian:
        run.warn(f"{short} non è un PCAP classico riconosciuto. Verificalo in Wireshark.")
    elif len(header) < 40:
        run.warn(f"{short} senza un primo record completo. Controlla il filtro e il blocco previsto.")
    else:
        length = struct.unpack_from(endian[header[:4]] + "I", header, 32)[0]
        if length == 0 or size < 40 + length:
            run.warn(f"Primo pacchetto di {short} vuoto o troncato. Controlla la copia.")


def expected_routers(scenario):
    """NAT di cui ci si aspettano le catture, in base al nome della cartella dello scenario.
    Regola per parole chiave (nomi nuovi, es. E1.01_same_local_network):
      same_local_network / same_lan  -> nessun NAT
      single_nat / nat_a_only        -> solo nat_A
    Per i nomi vecchi vale ancora E01 = nessun NAT, E02 = solo nat_A.
    In tutti gli altri casi: nat_A e nat_B."""
    name = scenario.lower()
    if "same_local_network" in name or "same_lan" in name:
        return ()
    if "single_nat" in name or "nat_a_only" in name:
        return ("nat_A",)
    code = re.split(r"[_-]", name.upper())[0]
    return {"E01": (), "E02": ("nat_A",)}.get(code, ("nat_A", "nat_B"))


def inspect_support(run):
    server = run.read(run.folder / "peer_B" / "server_iperf.txt", required=1)
    if server and re.search(r"address already in use|unable to start listener|iperf3: error", server, re.I):
        run.warn("Il log di B segnala un errore iperf3. Verifica quale server ha ricevuto i test.")
    for router in expected_routers(run.folder.parent.name):
        folder = run.folder / router
        if not folder.is_dir():
            run.warn(f"Manca {router}. Controlla se era previsto nello scenario e se hai copiato i file.")
            continue
        for side in ("lan", "wan"):
            inspect_capture(run, folder / (side + ".pcap"))
            log = run.read(folder / (side + ".log"), required=1)
            if log:
                dropped = re.search(r"(\d+) packets? dropped by kernel", log)
                if dropped and int(dropped[1]):
                    run.warn(f"{router}/{side}.log indica perdite locali di cattura. Non contarle come perdita di rete.")
                elif not dropped:
                    run.warn(f"Controlla la fine della cattura in {router}/{side}.log.")
        events = run.read(folder / "eventi_udp.txt", required=1, empty=True)
        if events is not None and not events.strip():
            run.warn(f"{router} senza eventi UDP. Confronta conntrack_prima.txt e conntrack_dopo.txt.")
        err = run.read(folder / "eventi_errori.log", required=0, empty=True)
        if err and re.search(r"error|failed|denied|no buffer|permission|not permitted", err, re.I):
            run.warn(f"Verifica la diagnostica conntrack in {router}/eventi_errori.log.")


def inspect(folder, demo=False, full=False):
    run = Run(folder)
    nested = folder / "peer_A"
    places = [p for p in (folder, nested) if any((p / f).is_file() for f in FILES)]
    if len(places) > 1:
        run.error("File di misura sia nella run sia in peer_A. Conserva una sola serie per ripetizione.")
        return run
    if not places:
        run.error("Nessuna misura riconosciuta. Verifica la cartella peer_A e i nomi dei file.")
        return run
    data = places[0]
    if not demo and any((p / "SIMULATI.txt").exists() for p in (folder, nested)):
        run.error("Trovato SIMULATI.txt. Sposta la prova di esempio fuori da dati prima di analizzare.")
        return run
    if not demo:
        inspect_log(run, data)
    for name in FILES:
        text = run.read(data / name)
        if text is None:
            continue
        try:
            if name == FILES[0]:
                inspect_disco(run, text)
            elif name == FILES[1]:
                inspect_ping(run, text)
            else:
                inspect_iperf(run, text, "tcp" if name == FILES[2] else "udp", demo)
        except (ValueError, OverflowError, TypeError):
            run.error(f"Valori illeggibili in {name}. Verifica il file prodotto dal comando.")
    if len(set(run.targets.values())) > 1:
        run.error("Indirizzi di destinazione diversi fra i file. Controlla di aver raccolto una sola prova verso B.")
    elif run.targets and ipaddress.ip_address(next(iter(run.targets.values()))) not in ipaddress.ip_network("100.64.0.0/10"):
        run.warn("Destinazione fuori dall’intervallo IPv4 previsto da raccogli.sh. Ricontrolla l’IP Tailscale di B.")
    if not demo:
        inspect_timeline(run, full)
        if full:
            inspect_support(run)
    return run


def discover(root, scenarios, runs):
    if not root.is_dir():
        raise ValueError(f"Cartella assente: {root}. Metti verifica.py accanto ad analizza.py.")
    def children(parent, wanted):
        folders = {p.name: p for p in sorted(parent.iterdir()) if p.is_dir()}
        if wanted:
            absent = sorted(set(wanted) - set(folders))
            if absent:
                raise ValueError(f"In {parent.name} manca: {', '.join(absent)}. Usa il nome esatto della cartella.")
            return [p for name, p in folders.items() if name in wanted]
        return list(folders.values())
    result = []
    for scenario in children(root, scenarios):
        trials = children(scenario, runs)
        if not trials and not any((scenario / name).is_file() for name in FILES):
            print(f"Scenario vuoto ignorato: {scenario.name}. Nessuna ripetizione copiata.")
            continue
        if any((scenario / name).is_file() for name in FILES):
            raise ValueError(f"Controlla la struttura di {scenario.name}. Esempio: {root.name}/E1.01_same_local_network/test_01/peer_A/ping.txt")
        for trial in trials:
            if trial.name == "peer_A" and any((trial / f).is_file() for f in FILES):
                raise ValueError(f"Manca il livello della ripetizione in {scenario.name}. Usa {scenario.name}/test_01/peer_A/.")
            result.append(trial)
    if not result:
        raise ValueError("Nessuna prova. Copia i file in dati/<scenario>/<ripetizione>/peer_A/ oppure esegui py verifica.py --demo.")
    return result


def display(value):
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.8g}".replace(".", ",")
    return str(value)


def safe_cell(value):
    # Le celle di testo provenienti da file o cartelle devono rimanere testo in Excel.
    s = display(value)
    return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\r", "\n", "\t")) else s


def write_csv(dest, runs, mode):
    fields = ("percorsi_disco", "pong", "percorso_icmp", "percorso_tcp", "percorso_udp",
              "icmp_inviati", "icmp_ricevuti", "icmp_loss_pct", "rtt_avg_ms",
              "tcp_rx_mbps", "udp_rx_mbps", "udp_loss_pct", "udp_jitter_ms")
    with (dest / "verifica.csv").open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out, delimiter=";")
        writer.writerow(["controllo", "scenario", "run", "esito", *fields, "errori", "avvisi"])
        for run in runs:
            row = [mode, run.folder.parent.name, run.folder.name, LEVEL[run.level]]
            row.extend(run.values.get(k) for k in fields)
            row.extend(" | ".join(s for n, s in run.issues if n == level) for level in (2, 1))
            writer.writerow(map(safe_cell, row))


STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f4f6f7;color:#182f42;font:16px/1.53 "Segoe UI",Arial,sans-serif}
main{width:min(1120px,94%);margin:38px auto 60px}header{border-top:5px solid #006d77;padding:20px 0 0}
h1,h2,p{margin:0 0 10px}h1{font-size:clamp(28px,4vw,40px);letter-spacing:-.03em;line-height:1.16}
h2{font-size:21px;margin-top:27px}.tag,th{font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase}
.tag{color:#006570;margin-bottom:12px}time{font-weight:400;letter-spacing:0;color:#475f6d}
small,.note{font-size:14px;color:#425967}.counts{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:22px 0}
.s0{--tone:#126348;--paper:#e2f4eb}.s1{--tone:#835304;--paper:#fff1cb}.s2{--tone:#a33330;--paper:#fce8e7}
.counts div{background:white;border-top:4px solid var(--tone);padding:14px 20px;font-size:15px}
.counts strong{display:block;color:var(--tone);font-size:30px;line-height:1.2}
b{display:inline-block;font-size:12px;letter-spacing:.03em;background:var(--paper);color:var(--tone);padding:3px 9px;border-radius:4px}
.panel,article{background:white;border:1px solid #d6e0e5;border-radius:7px}.panel{overflow:auto}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums;font-size:14px}
th,td{text-align:right;white-space:nowrap;padding:12px 14px;border-bottom:1px solid #e1e9ec}
th{background:#e8eef1;color:#415969}tr:last-child td{border-bottom:0}td:nth-child(-n+3),th:nth-child(-n+3){text-align:left}
article{border-left:4px solid var(--tone);padding:16px 19px;margin:10px 0;overflow-wrap:anywhere;break-inside:avoid}
ul{padding:0 0 0 22px;margin:9px 0 0}li{margin:4px 0}a{color:#125d70;text-underline-offset:2px}
.note{margin:12px 0}code{color:#095964}footer{margin-top:24px;padding-top:15px;border-top:1px solid #c8d6dd}
@media(max-width:650px){.counts{grid-template-columns:1fr;gap:6px}.counts strong{display:inline-block;font-size:20px;min-width:40px}
.counts div{padding:8px 12px;border-top:0;border-left:4px solid var(--tone)}main{margin-top:18px}}
@media print{body{background:white}main{width:100%;margin:0}.panel{overflow:visible}th,td{font-size:10px;padding:5px;white-space:normal}}
"""


def write_html(dest, runs, mode, description, now, counts):
    headline = "Verifica delle prove" if "SIMULATI" not in mode else "Verifica dei dati simulati"
    parts = ['<!doctype html><html lang="it"><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width,initial-scale=1">',
             '<title>' + headline + ' · Tailscale</title><style>' + STYLE + '</style><body><main>',
             f'<header><p class="tag">Tailscale &nbsp; / &nbsp; {mode} &nbsp; · &nbsp; '
             f'<time>{now:%d/%m/%Y · %H:%M:%S}</time></p><h1>{headline}</h1>',
             f'<p>{escape(description)}</p></header><section class="counts">']
    for i, count in enumerate(counts):
        parts.append(f'<div class="s{i}"><strong>{count}</strong>{TITLES[i]}</div>')
    parts.append('</section>')
    has_path = any("percorso_" in key for run in runs for key in run.values)
    if counts[1] or counts[2]:
        parts.append('<p><a href="#azioni">Vai alle prove da controllare</a></p>')
    parts.append('<h2>Misure per ripetizione</h2><div class="panel"><table><thead><tr>'
                 '<th>Prova</th><th>Esito</th><th>Sonde DISCO</th><th>RTT · ms</th>'
                 '<th>ICMP persi · %</th><th>TCP · Mbit/s</th><th>UDP · Mbit/s</th><th>UDP persi · %</th>'
                 '</tr></thead><tbody>')
    for i, run in enumerate(runs):
        label = escape(run.name)
        if run.level or has_path:
            label = f'<a href="#r{i}">{label}</a>'
        parts.append(f'<tr><td>{label}</td><td><b class="s{run.level}">{LEVEL[run.level]}</b></td>')
        for key in ("percorsi_disco", "rtt_avg_ms", "icmp_loss_pct", "tcp_rx_mbps", "udp_rx_mbps", "udp_loss_pct"):
            value = display(run.values.get(key)).replace(" > ", " → ")
            parts.append('<td>' + escape(value or "—") + '</td>')
        parts.append("</tr>")
    parts.append('</tbody></table></div><p class="note">Il trattino indica una misura assente. '
                 'Le sonde DISCO descrivono il percorso iniziale. TCP e UDP riportano il throughput al ricevitore.</p>')
    if has_path or counts[1] or counts[2]:
        parts.append('<h2 id="azioni">Dettagli delle prove</h2>')
        for i, run in sorted(enumerate(runs), key=lambda x: -x[1].level):
            if not run.level and not has_path:
                continue
            parts.append(f'<article class="s{run.level}" id="r{i}"><strong>{escape(run.name)}</strong> '
                         f' &nbsp; <b>{LEVEL[run.level]}</b>')
            if has_path:
                phases = [k.upper() + " · " + run.values.get("percorso_" + k, "n.d.") for k in ("icmp", "tcp", "udp")]
                parts.append('<p class="note">Percorsi campionati &nbsp; ' + escape("   /   ".join(phases)) + "</p>")
            if run.issues:
                parts.append("<ul>")
                for level, msg in sorted(run.issues, key=lambda x: -x[0]):
                    parts.append(f'<li><b class="s{level}">{LEVEL[level]}</b> {escape(msg)}</li>')
                parts.append("</ul>")
            parts.append("</article>")
    parts.append('<footer><p><strong>Prima di analizzare</strong></p>'
                 '<p>Il verde riguarda la raccolta. Un relay o una perdita di pacchetti possono essere risultati validi. '
                 'Confronta il percorso con le condizioni impostate e conserva anche le prove negative.</p>'
                 '<p class="note">Gli avvisi servono per la revisione manuale. '
                 '<code>analizza.py</code> continua a leggere tutte le prove presenti nella sua cartella di input. '
                 'Il CSV di verifica contiene anche jitter e conteggi ICMP.</p></footer></main></body></html>')
    (dest / "verifica.html").write_text("\n".join(parts), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Controlla i file di raccogli.sh prima di analizza.py.")
    parser.add_argument("--demo", action="store_true", help="Controlla solo le misure simulate in esempio.")
    parser.add_argument("--scenario", nargs="+", metavar="NOME", help="Uno o più nomi esatti, ad es. E1.01_same_local_network.")
    parser.add_argument("--run", nargs="+", metavar="NOME", help="Limita alle ripetizioni indicate, ad es. test_01.")
    parser.add_argument("--completa", action="store_true", help="Controlla anche supporto_A, peer_B e i NAT della guida.")
    parser.add_argument("--apri", action="store_true", help="Apri anche il report HTML nel browser locale.")
    args = parser.parse_args()
    if args.demo and args.completa:
        parser.error("La demo non contiene log delle VM o catture. Usa --demo da solo.")
    if args.demo:
        mode = "DATI SIMULATI"
        description = "Esempi didattici dello ZIP. Controllo dei quattro file di misura, senza log o catture. Escludili dalla tesi."
    elif args.completa:
        mode = "CONTROLLO COMPLETO"
        description = ("Misure e log di A, campioni del percorso, log del server, file dei NAT previsti. "
                       "Per i PCAP si verifica solo il primo record. Conferma la topologia e le traduzioni in Wireshark.")
    else:
        mode = "CONTROLLO STANDARD"
        description = ("Misure e log del Peer A. Se disponibile, la cronologia integra i risultati. "
                       "Usa --completa per controllare anche la raccolta su B e sui NAT.")
    root = BASE / ("esempio" if args.demo else "dati")
    trials = discover(root, args.scenario, args.run)
    runs = [inspect(p, args.demo, args.completa) for p in trials]
    counts = [sum(run.level == n for run in runs) for n in range(3)]
    now = datetime.now()
    dest = BASE / ("verifiche_demo" if args.demo else "verifiche") / now.strftime("%Y%m%d_%H%M%S_%f")
    dest.mkdir(parents=True, exist_ok=False)
    write_csv(dest, runs, mode)
    write_html(dest, runs, mode, description, now, counts)
    print(f"\n{mode} | {root.name} | Prove: {len(runs)}")
    for run in runs:
        print(f"[{LEVEL[run.level]}] {run.name}")
        for level, msg in run.issues:
            print(f"  {LEVEL[level]} - {msg}")
    print(f"\nVerdi: {counts[0]} | Gialle: {counts[1]} | Rosse: {counts[2]}")
    print(f"Report: {dest / 'verifica.html'}\nCSV:    {dest / 'verifica.csv'}")
    if args.apri:
        import webbrowser
        try:
            if not webbrowser.open((dest / "verifica.html").as_uri()):
                print("Apri verifica.html nella cartella indicata.")
        except (OSError, webbrowser.Error):
            print("Apri verifica.html nella cartella indicata.")
    return max(run.level for run in runs)


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f"Verifica interrotta. {exc}", file=sys.stderr)
        sys.exit(2)
