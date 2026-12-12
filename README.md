# SyslogRadar

Vendor-neutral Linux syslog traffic discovery and packet metadata monitoring using Python and tcpdump.

## Architecture & workflow

```mermaid
flowchart LR
 A["Network<br/>UDP / TCP"] --> B["Capture<br/>tcpdump / BPF"] --> C["Packet summaries<br/>IPv4 / IPv6"] --> D["Analytics<br/>IP / PPS / Status"] --> E["Reporting<br/>CLI / TXT / CSV / JSON"]
 classDef input fill:#1e3a5f,stroke:#60a5fa,color:#fff;
 classDef engine fill:#134e4a,stroke:#2dd4bf,color:#fff;
 classDef output fill:#433878,stroke:#a78bfa,color:#fff;
 class A,B input;
 class C,D engine;
 class E output;
```

## Terminal preview

![Illustrative terminal output](docs/terminal-preview.svg)

Synthetic data, abbreviated for readability; not a captured execution.

## Requirements & usage

Linux, Python 3, tcpdump, and authorized packet capture privileges. No third-party Python dependencies.

```bash
git clone https://github.com/atilladuran/syslogradar.git
cd syslogradar
sudo python3 syslogradar.py --duration 120
sudo python3 syslogradar.py --interface eth0 --port 5514 --refresh 5 --idle 60 --output-dir /tmp
python3 syslogradar.py --help
```

Default interface: any. Default destination port: 514. Duration zero runs until interrupted. Ctrl+C stops capture and exports reports to a private unique directory.

The tool parses tcpdump textual packet summaries, not raw PCAP. IPv4 and IPv6 address parsing is supported for recognized summaries. Unrecognized lines and sources exceeding the configurable limit are counted separately. The live display shows up to 50 sources; reports contain all retained sources. Last-seen timestamps reflect processing time. Average PPS is retained recognized packets divided by elapsed time. TCP ACKs and retransmissions can be counted; packet counts are not log counts. Kernel drops, fragmentation, unsupported summary formats and capture direction support may affect accuracy.

No payload samples or PCAP files are exported. tcpdump still captures packet bytes internally with a limited snap length. Reports contain source IPs; review before sharing. Use only on authorized networks. No services or firewall rules are changed.

## Status

Version 1.0.0; runtime validation pending. Payload sampling is intentionally omitted in this version. No license selected.

## Related projects

- [SyslogPulse](https://github.com/atilladuran/syslogpulse): file freshness and growth diagnostics.
- [ArchiveLens](https://github.com/atilladuran/archivelens): storage analytics.
