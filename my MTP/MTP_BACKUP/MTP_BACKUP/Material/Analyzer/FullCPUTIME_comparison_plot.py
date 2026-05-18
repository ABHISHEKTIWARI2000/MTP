import matplotlib.pyplot as plt
import numpy as np

# CPU times in seconds
proposed_cpu_sec = 53.2127
iba_cpu_sec = 59.6741

# Setup
schemes = ['Proposed Scheme', 'IBA Scheme']
cpu_times = [proposed_cpu_sec, iba_cpu_sec]
patterns = ['//', '\\\\']
bar_width = 0.35
spacing = 0.15  # Smaller spacing for tighter bars

# Compute x positions and center them
x = np.array([0, 1]) * (bar_width + spacing)
center_shift = (x[-1] - x[0]) / 2
x = x - center_shift

# Plot
plt.figure(figsize=(4.5, 6))
bars = []

for i in range(len(schemes)):
    bar = plt.bar(x[i], cpu_times[i], width=bar_width,
                  color='white', edgecolor='black', hatch=patterns[i])
    bars.append(bar[0])

# Annotate bars
for bar in bars:
    height = bar.get_height()
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        height + 0.5,
        f'{height:.2f}',
        ha='center',
        va='bottom',
        fontsize=15
    )

# Axis formatting
plt.xticks(x, schemes, fontsize=15)
plt.yticks(fontsize=15)
plt.ylabel('Total CPU Time (seconds)', fontsize=15)
plt.ylim(0, 75)
plt.grid(axis='y')
plt.legend(bars, schemes, fontsize=15, loc='upper left')
plt.tight_layout()
plt.show()
