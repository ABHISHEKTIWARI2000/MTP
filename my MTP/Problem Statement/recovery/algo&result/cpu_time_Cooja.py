import matplotlib.pyplot as plt
import numpy as np


def plot_cpu_time_by_scheme(
    motes,
    cpu_times_by_scheme,
    title="CPU Time vs Number of Motes",
    xlabel="Number of Motes",
    ylabel="CPU Time",
    y_major_step=0.005,
    y_minor_step=0.001,
    y_min=28,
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
    # Data for the plot
    motes = [20, 40, 60, 80, 100]
    cpu_times_by_scheme = {
        "baseScheme": [0.0109, 0.0159, 0.0183, 0.0213, 0.0250],
        "proposedWithNoRecovery": [0.0151, 0.0172, 0.0197, 0.0227, 0.0259],
        "proposedWithRecovery": [0.0178, 0.0202, 0.0226, 0.0258, 0.0291],
    }

    # compute a sensible y-range from the data (small margin)
    all_vals = [v for vals in cpu_times_by_scheme.values() for v in vals]
    min_val = min(all_vals)
    max_val = max(all_vals)
    margin = (max_val - min_val) * 0.1 if max_val > min_val else 0.01
    y_min = max(0.0, min_val - margin)
    y_max = max_val + margin

    title = "CPU Time vs Number of Motes"

    plot_cpu_time_by_scheme(motes, cpu_times_by_scheme, title=title, y_min=y_min, y_max=y_max)
