# TUTK/P2P Verification

For devices using ThroughTek's TUTK P2P platform (identified by DNS queries containing `tutk`, `iotc`, `kalay`, or `p2p`).

## Common TUTK Domains

| Domain | Role |
|--------|------|
| `gm.iotcplatform.com` | Global P2P master server |
| `cm.kalay.net.cn` | China/Kalay P2P master |
| `m*.iotcplatform.com` | Regional masters (m1, m2, etc.) |

## Verification Commands

```bash
# DNS queries for TUTK infrastructure
tshark -r <file> \
  -Y 'dns.qry.name contains "tutk" or dns.qry.name contains "iotc" or dns.qry.name contains "kalay" or dns.qry.name contains "p2p"' \
  -T fields -e dns.qry.name | sort -u

# TUTK master server connections (UDP 10240)
tshark -r <file> \
  -Y "udp.dstport==10240 and ip.src==<device_ip>" \
  -T fields -e ip.dst | sort -u

# STUN/TURN NAT traversal (UDP 3478)
tshark -r <file> \
  -Y "udp.dstport==3478 and ip.src==<device_ip>" \
  -T fields -e ip.dst | sort -u
```

## What to check

1. **Are TUTK domains being queried at all?** If not, the P2P module may not be initializing — check boot timeline for what's blocking it.
2. **Do TUTK DNS queries resolve?** SERVFAIL on `gm.iotcplatform.com` is a common cause of total P2P failure.
3. **Are master server connections attempted (UDP 10240)?** If DNS resolves but no UDP 10240 traffic follows, the firmware may be failing between DNS resolution and socket creation.
4. **Is STUN/TURN working (UDP 3478)?** NAT traversal requires STUN. If the device reaches the master but never attempts STUN, the master handshake may be failing.
