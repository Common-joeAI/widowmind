# ArachnoCore — WidowMind Security Hub

Central AI event bus, threat scoring, and behavioral intelligence hub for the WidowMind Security Suite.

## Quick Start

```bash
docker run -d --name widowmind-arachnocore \
  -p 9001:9001 \
  -v /mnt/user/widowmind/data:/data \
  -e AC_API_KEY=your-secret-key \
  widowmind/arachnocore:latest
```

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | / | System info |
| GET | /health | Health + stats |
| GET | /dashboard | Full dashboard |
| POST | /hosts/register | Register a module host |
| GET | /hosts | List all hosts + trust scores |
| GET | /hosts/{hostname} | Host detail + recent events |
| POST | /events | Ingest threat event |
| GET | /events | Query events (filter by host/module/severity) |
| POST | /events/{id}/resolve | Resolve an event |
| GET | /intel/summary | Intelligence summary |
| GET | /intel/trust/{hostname} | WebTrust score for host |
| GET | /intel/lessons | Learned behavioral patterns |
| POST | /heartbeat | Module heartbeat |

## Authentication
All requests require `X-Api-Key: <your-key>` header.

## Modules that feed ArachnoCore
- **LongLegs** — Linux kernel/filesystem integrity events
- **Trapdoor** — macOS heuristic detections
- **Huntsman** — Windows endpoint events
- **Recluse** — Active malware neutralization events
- **CamelGate** — Network edge anomalies
- **SunSpider** — File/media scan findings
- **BananaShield** — Android security events

## Scoring
Events are scored 0-100 based on type × severity × tags.
Host trust scores (0-100) decay on threats, recover on resolutions.
