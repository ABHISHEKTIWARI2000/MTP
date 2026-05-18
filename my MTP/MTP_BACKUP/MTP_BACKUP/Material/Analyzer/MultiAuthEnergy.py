# our_scheme = [0.0, 910.223, 2022.542, 3475.010]
# iba_scheme = [0.0, 1345.803, 3018.4171, 4738.977]


# our_scheme = [0.0, 6.74,7.48, 8.5]
# iba_scheme = [0.0, 9.96, 11.17, 11.84 ]

# our_scheme = [0.0, 182.04,202.25, 231.66]
# iba_scheme = [0.0, 269.16, 301.8, 315.93]


import matplotlib.pyplot as plt
import numpy as np

# Labels for the x-axis (exclude the 0 point for clarity in bar chart)
labels = ['1','5', '10', '15']
x = np.arange(len(labels))  # the label locations
width = 0.35  # width of each bar

# Energy consumption values (excluding the 0 point)
our_scheme = [141.4,182.04, 202.25, 231.66]
iba_scheme = [267.2, 269.16, 301.8, 315.93]


# Create the plot
fig, ax = plt.subplots()
bars1 = ax.bar(x - width/2, our_scheme, width, label='Proposed Scheme',
               edgecolor='black', color='white', hatch='//')
bars2 = ax.bar(x + width/2, iba_scheme, width, label='IBA Scheme',
               edgecolor='black', color='white', hatch='\\\\')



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
ax.set_ylabel('Total Energy Consumption (mJ)', fontsize=14)
ax.set_xticks(x)
ax.set_xticklabels(labels, fontsize=14)
ax.set_ylim(0, max(iba_scheme) * 1.15)  # slight headroom to avoid overlap
ax.legend(fontsize=13.5, loc='upper left')
ax.grid(True, axis='y')

# Adjust layout and display
plt.tight_layout()
plt.show()
