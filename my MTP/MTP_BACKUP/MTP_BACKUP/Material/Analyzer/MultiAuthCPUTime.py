
import matplotlib.pyplot as plt
import numpy as np

# X-axis categories (excluding the initial zero point)
labels = ['1', '5', '10', '15']
x = np.arange(len(labels))  # the label locations
width = 0.35  # width of the bars

# CPU Time (s) values for each scheme
# our_cpu = [0.0, 15.25837, 35.63254, 56.25028]
# iba_cpu = [0.0, 23.016966, 48.853475, 76.70604]

# CPU time values
our_cpu = [2.2, 3.05, 3.56, 3.75]
iba_cpu = [4.2, 4.6, 4.8, 5.11]

# Create the plot
fig, ax = plt.subplots()
bars1 = ax.bar(x - width/2, our_cpu, width, label='Proposed Scheme', edgecolor='black', color='white', hatch='//')
bars2 = ax.bar(x + width/2, iba_cpu, width, label='IBA Scheme', edgecolor='black', color='white', hatch='\\\\')


for bar in bars1:
    height = bar.get_height()
    ax.annotate(f'{height:.2f}',
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 3),  # 3 points vertical offset
                textcoords='offset points',
                ha='center', va='bottom', fontsize=11)

for bar in bars2:
    height = bar.get_height()
    ax.annotate(f'{height:.2f}',
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 3),
                textcoords='offset points',
                ha='center', va='bottom', fontsize=11)

# Labels and formatting
ax.set_xlabel('Number of Mutual Authentications', fontsize=14)
ax.set_ylabel('CPU Time (s)', fontsize=14)
ax.set_xticks(x)
ax.set_xticklabels(labels, fontsize=14)
ax.set_ylim(0, max(iba_cpu) * 1.2)  # slightly lower headroom
ax.legend(fontsize=13.5, loc='upper left')
ax.grid(True, axis='y')

# Adjust layout and display
plt.tight_layout()
plt.show()
