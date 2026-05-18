import matplotlib.pyplot as plt

# Define the data
mutual_cpu_static = 2288.5
mutual_cpu_adaptive = 2328.555

mutual_energy_static = 141.4
mutual_energy_adaptive = 143.858

full_cpu_static = 53210
full_cpu_adaptive = 45979.444

full_energy_static = 3288
full_energy_adaptive = 2841.164

# Unified plotting function with new format
def plot_comparison_new(static_value, adaptive_value, ylabel, title, filename, ylim_max=None):
    schemes = ['Static Scheme', 'Adaptive Scheme']
    values = [static_value, adaptive_value]
    patterns = ['//', '\\\\']
    
    plt.figure(figsize=(4.5, 6))
    bars = []

    for i in range(len(schemes)):
        bar = plt.bar(schemes[i], values[i], color='white', edgecolor='black', hatch=patterns[i])
        bars.append(bar[0])

    for bar in bars:
        height = bar.get_height()
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            height + (0.01 * max(values)),
            f'{height:.2f}',
            ha='center',
            va='bottom',
            fontsize=15
        )

    plt.legend(bars, schemes, fontsize=15, loc='upper left')
  
    plt.ylim(0, max(values) * 1.3)

    plt.ylabel(ylabel, fontsize=15)
    plt.xticks(fontsize=13)
    plt.yticks(fontsize=15)
    plt.grid(axis='y')
    plt.tight_layout()
    plt.savefig(filename, dpi=300)
    plt.show()

# Plot each graph using the updated format
plot_comparison_new(mutual_cpu_static, mutual_cpu_adaptive,
                    'CPU Time (ms)', 'Mutual Authentication CPU Time Comparison', 'MutualAuth_CPU_Comparison.png')

plot_comparison_new(mutual_energy_static, mutual_energy_adaptive,
                    'Total Energy (mJ)', 'Mutual Authentication Energy Comparison', 'MutualAuth_Energy_Comparison.png')

plot_comparison_new(full_cpu_static, full_cpu_adaptive,
                    'CPU Time (ms)', 'Full Scheme CPU Time Comparison', 'FullScheme_CPU_Comparison.png')

plot_comparison_new(full_energy_static, full_energy_adaptive,
                    'Total Energy (mJ)', 'Full Scheme Energy Comparison', 'FullScheme_Energy_Comparison.png')
