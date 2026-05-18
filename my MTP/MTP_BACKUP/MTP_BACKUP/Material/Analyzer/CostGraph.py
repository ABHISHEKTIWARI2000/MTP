import matplotlib.pyplot as plt

# Scheme names
schemes = [
    "Esfahaniv et al.",
    "Lara et al.",
    "Rana et al.",
    "Shuo Yang et al.",
    "Proposed Scheme"
]

# Data values
comm_costs = [2592, 3008, 2400, 2496, 1184]  # bits
comp_costs = [0.1850, 0.1800, 0.4390, 0.1670, 0.0718]  # milliseconds

# Unique hatch patterns for each scheme
hatches = ['///', 'xxx', '---', '...', '+++']

# ============================
# Plot 1: Communication Cost
# ============================
plt.figure(figsize=(10, 6))
for i in range(len(schemes)):
    plt.bar(schemes[i], comm_costs[i], hatch=hatches[i],
            color='white', edgecolor='black')

plt.ylabel("Communication Cost (bits)")
plt.title("Communication Cost Comparison")
plt.xticks(rotation=15)
plt.grid(axis='y', linestyle='--', alpha=0.6)
plt.tight_layout()
plt.show()

# ============================
# Plot 2: Computational Cost
# ============================
plt.figure(figsize=(10, 6))
for i in range(len(schemes)):
    plt.bar(schemes[i], comp_costs[i], hatch=hatches[i],
            color='white', edgecolor='black')

plt.ylabel("Computational Cost (ms)")
plt.title("Computational Cost Comparison")
plt.xticks(rotation=15)
plt.grid(axis='y', linestyle='--', alpha=0.6)
plt.tight_layout()
plt.show()

