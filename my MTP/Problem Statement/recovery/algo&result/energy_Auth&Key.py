import matplotlib.pyplot as plt
import numpy as np


def plot_energy_by_scheme(
    motes,
    energy_by_scheme,
    title="Energy vs Number of Motes for Authentication and key exchange schemes",
    xlabel="Number of Motes",
    ylabel="Energy in Joules",
    y_major_step=0.2,
    y_minor_step=0.05,
    y_min=0,
    y_max=None,
):
    """Plot energy consumption for multiple schemes on the same x-axis."""
    schemes = list(energy_by_scheme.keys())
    n_schemes = len(schemes)
    x = np.arange(len(motes))
    bar_width = 0.8 / max(n_schemes, 1)

    fig, ax = plt.subplots()
    for idx, scheme in enumerate(schemes):
        values = energy_by_scheme[scheme]
        if len(values) != len(motes):
            raise ValueError(f"Scheme '{scheme}' must have {len(motes)} values, got {len(values)}")
        ax.bar(x + idx * bar_width, values, width=bar_width, label=scheme)

    ax.set_title(title)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.set_xticks(x + bar_width * (n_schemes - 1) / 2)
    ax.set_xticklabels(motes)

    if y_min is not None or y_max is not None:
        ax.set_ylim(y_min, y_max)

    ax.yaxis.set_major_locator(plt.MultipleLocator(y_major_step))
    ax.yaxis.set_minor_locator(plt.MultipleLocator(y_minor_step))
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: f"{val:.2f}"))
    ax.tick_params(axis='y', which='minor', length=4, color='gray')

    ax.legend()
    ax.grid(True, linestyle='--', alpha=0.4, axis='y')
    plt.tight_layout()
    plt.show()


if __name__ == "__main__":
    motes = [20, 40, 60, 80, 100]
    energy_by_scheme = {
        "baseScheme": [2.08, 2.20, 2.28, 2.34, 2.53],
        "proposedWithNoRecovery": [2.09, 2.20, 2.38, 2.41, 2.78],
        "proposedWithRecovery": [2.19, 2.31, 2.43, 2.63, 2.87],
    }

    plot_energy_by_scheme(motes, energy_by_scheme)
