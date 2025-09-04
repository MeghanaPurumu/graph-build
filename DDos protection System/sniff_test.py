from scapy.all import sniff, IP
import json
from collections import defaultdict

# Dictionary to store traffic info
traffic = defaultdict(lambda: {"packets": 0, "bytes": 0, "protocols": set()})

def packet_callback(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        proto = packet[IP].proto  # protocol number
        size = len(packet)

        # Normalize link (undirected)
        link = tuple(sorted([src, dst]))

        traffic[link]["packets"] += 1
        traffic[link]["bytes"] += size

        # Protocol mapping
        if proto == 6:
            traffic[link]["protocols"].add("TCP")
        elif proto == 17:
            traffic[link]["protocols"].add("UDP")
        else:
            traffic[link]["protocols"].add(str(proto))  # fallback

# Capture 50 packets
print("Sniffing packets... please wait.")
sniff(prn=packet_callback, count=50)

# Build JSON graph
graph_data = {"directed": False, "multigraph": False, "graph": {}, "nodes": [], "links": []}

# Collect unique nodes
nodes = set()
for (src, dst), data in traffic.items():
    nodes.add(src)
    nodes.add(dst)

for n in nodes:
    graph_data["nodes"].append({"id": n})

for (src, dst), data in traffic.items():
    graph_data["links"].append({
        "source": src,
        "target": dst,
        "packets": data["packets"],
        "bytes": data["bytes"],
        "protocols": list(data["protocols"])
    })

with open("graph.json", "w") as f:
    json.dump(graph_data, f, indent=4)

print("graph.json created with", len(graph_data["nodes"]), "nodes and", len(graph_data["links"]), "links")


