import matplotlib.pyplot as plt

# Data
node_counts = [5, 15, 55]
our_scheme_energy = [1068.475, 1191.421, 2288.4934]
iba_scheme_energy = [1249.55, 1427.45, 4252.741]

# Plot config
bar_width = 0.35
x = range(len(node_counts))

# Create figure
plt.figure(figsize=(10, 6))

# Plot bars with high-density hatch patterns
plt.bar([i - bar_width/2 for i in x], our_scheme_energy, width=bar_width,
        label='Proposed Scheme', edgecolor='black', color='white', hatch='//')

plt.bar([i + bar_width/2 for i in x], iba_scheme_energy, width=bar_width,
        label='IBA Scheme', edgecolor='black', color='white', hatch='\\\\')

# Labels and titles
plt.xlabel('Number of Nodes', fontsize=15)
plt.ylabel('Total CPU Time (ms)', fontsize=15)
# plt.title('CPU Time Comparison: Proposed Scheme vs IBA Scheme', fontsize=15)
plt.xticks(ticks=x, labels=node_counts, fontsize=15)
plt.yticks(fontsize=15)
plt.legend(fontsize=15, loc='upper left')
plt.grid(axis='y', linestyle='--', alpha=0.6)

# Increase y-axis height
max_val = max(iba_scheme_energy)
plt.ylim(0, max_val + 1000)

# Annotate bars with values
for i, val in enumerate(our_scheme_energy):
    plt.text(i - bar_width/2, val + 5, f'{val:.1f}', ha='center', fontsize=15)

for i, val in enumerate(iba_scheme_energy):
    plt.text(i + bar_width/2, val + 5, f'{val:.1f}', ha='center', fontsize=15)

# Display
plt.tight_layout()
plt.show()
