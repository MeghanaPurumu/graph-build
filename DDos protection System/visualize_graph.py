import json
import networkx as nx
import matplotlib.pyplot as plt

# Load the JSON graph
with open("graph.json", "r") as f:
    graph_data = json.load(f)

G = nx.Graph()

# Add nodes
for node in graph_data["nodes"]:
    G.add_node(node["id"])

# Add edges with attributes
for link in graph_data["links"]:
    G.add_edge(
        link["source"], 
        link["target"], 
        weight=link["packets"], 
        bytes=link["bytes"], 
        protocols=link["protocols"]
    )

# Layout
pos = nx.spring_layout(G, seed=42)

# Colors for protocols
def get_color(protocols):
    if "TCP" in protocols:
        return "blue"
    elif "UDP" in protocols:
        return "green"
    else:
        return "red"

# Draw nodes
nx.draw_networkx_nodes(G, pos, node_color="skyblue", node_size=1500)

# Draw edges with width based on packet count and color based on protocol
for (u, v, data) in G.edges(data=True):
    nx.draw_networkx_edges(
        G, pos,
        edgelist=[(u, v)],
        width=max(1, data["weight"] / 2),  # scale width
        edge_color=get_color(data["protocols"])
    )

# Labels
nx.draw_networkx_labels(G, pos, font_size=8, font_weight="bold")

# Edge labels (packets + bytes)
edge_labels = {(u, v): f'{d["weight"]} pkts\n{d["bytes"]} B' for u, v, d in G.edges(data=True)}
nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, font_size=7)

plt.title("Network Traffic Graph (Packets / Bytes / Protocols)")
plt.axis("off")
plt.show()
