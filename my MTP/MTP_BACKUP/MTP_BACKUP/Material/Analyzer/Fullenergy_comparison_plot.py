import matplotlib.pyplot as plt

# Calculate averages
our_avg = 3.288
iba_avg = 3.687

# Bar chart setup
plt.figure(figsize=(4.6, 6))
schemes = ['Proposed Scheme', 'IBA Scheme']
averages = [our_avg, iba_avg]
patterns = ['//', '\\\\']
bars = []

# Plot each bar and collect handles for legend
for i in range(len(schemes)):
    bar = plt.bar(schemes[i], averages[i], color='white', edgecolor='black', hatch=patterns[i])
    bars.append(bar[0])

# Annotate bar heights
for bar in bars:
    height = bar.get_height()
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        height + 0.05,
        f'{height:.1f}',
        ha='center',
        va='bottom',
        fontsize=15
    )

# Add legend in upper-left corner
plt.legend(bars, schemes, fontsize=15, loc='upper left')

# Set smaller y-axis range to make bars look shorter
plt.ylim(0, 4.6)

# Axis labels and ticks
plt.ylabel('Total Energy Consumption (J)', fontsize=15)
plt.xticks(fontsize=15)
plt.yticks(fontsize=15)

# Final layout
plt.grid(axis='y')
plt.tight_layout()
plt.show()
