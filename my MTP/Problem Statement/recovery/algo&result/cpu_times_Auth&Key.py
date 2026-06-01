import matplotlib.pyplot as plt
import numpy as np


def plot_cpu_time_by_scheme(
    motes,
    cpu_times_by_scheme,
    title="CPU Time vs Number of Motes for Authentication and key exchange schemes",
    xlabel="Number of Motes",
    ylabel="CPU Time",
    y_major_step=0.01,
    y_minor_step=0.002,
    y_min=0,
    y_max=None,
):
    """Plot CPU time for multiple schemes on the same x-axis."""
    schemes = list(cpu_times_by_scheme.keys())
    n_schemes = len(schemes)
    x = np.arange(len(motes))
    bar_width = 0.8 / max(n_schemes, 1)

    fig, ax = plt.subplots()
    for idx, scheme in enumerate(schemes):
        values = cpu_times_by_scheme[scheme]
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
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: f"{val:.4f}"))
    ax.tick_params(axis='y', which='minor', length=4, color='gray')

    ax.legend()
    ax.grid(True, linestyle='--', alpha=0.4, axis='y')
    plt.tight_layout()
    plt.show()


if __name__ == "__main__":
    motes = [20, 40, 60, 80, 100]
    cpu_times_by_scheme = {
        "baseScheme": [0.1785, 0.2578, 0.2915, 0.3325, 0.4154],
        "proposedWithNoRecovery": [0.2456, 0.2803, 0.3016, 0.3443, 0.4207],
        "proposedWithRecovery": [0.3080, 0.3471, 0.3521, 0.3868, 0.4515],
    }

    plot_cpu_time_by_scheme(motes, cpu_times_by_scheme)
