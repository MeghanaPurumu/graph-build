import json
from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict

# Graph structure to hold traffic data
graph = {
    "directed": False,
    "multigraph": False,
    "graph": {},
    "nodes": [],
    "links": []
}

# Helper structures
node_set = set()
link_data = defaultdict(lambda: {"packets": 0, "bytes": 0, "protocols": set()})


def process_packet(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        proto = "OTHER"

        if TCP in packet:
            proto = "TCP"
        elif UDP in packet:
            proto = "UDP"

        # Track nodes
        if src not in node_set:
            graph["nodes"].append({"id": src})
            node_set.add(src)
        if dst not in node_set:
            graph["nodes"].append({"id": dst})
            node_set.add(dst)

        # Track links
        key = tuple(sorted([src, dst]))
        link_data[key]["packets"] += 1
        link_data[key]["bytes"] += len(packet)
        link_data[key]["protocols"].add(proto)


def stop_filter(packet):
    # Capture ~50 packets for testing, adjust as needed
    total = sum(v["packets"] for v in link_data.values())
    return total >= 50


print("Capturing packets... (Press Ctrl+C to stop early)")

# Start sniffing
sniff(prn=process_packet, filter="ip", stop_filter=stop_filter, store=False)

# Build links for JSON
for (src, dst), data in link_data.items():
    graph["links"].append({
        "source": src,
        "target": dst,
        "packets": data["packets"],
        "bytes": data["bytes"],
        "protocols": list(data["protocols"])
    })

# Save to JSON file
with open("graph.json", "w") as f:
    json.dump(graph, f, indent=4)

print("Traffic graph saved to graph.json ")
