import matplotlib.pyplot as plt
import numpy as np


def plot_stacked_time_by_paper(
    paper_types,
    enrollment_times,
    authentication_times,
    key_exchange_times,
    title="Time Breakdown by Paper Type",
    xlabel="Paper Type",
    ylabel="Time (ms)",
    y_major_step=None,
    y_minor_step=None,
):
    """Plot stacked bar chart showing Enrollment, Authentication, and Key Exchange times."""
    x = np.arange(len(paper_types))
    bar_width = 0.3

    fig, ax = plt.subplots(figsize=(10, 6))
    
    # Create stacked bars
    bars1 = ax.bar(x, enrollment_times, bar_width, label="Enrollment", color="#1f77b4")
    bars2 = ax.bar(x, authentication_times, bar_width, bottom=enrollment_times, 
                   label="Authentication", color="#ff7f0e")
    
    # Calculate bottom for key exchange (enrollment + authentication)
    bottom = np.array(enrollment_times) + np.array(authentication_times)
    bars3 = ax.bar(x, key_exchange_times, bar_width, bottom=bottom,
                   label="Key Exchange", color="#2ca02c")

    ax.set_title(title, fontsize=12, fontweight='bold')
    ax.set_xlabel(xlabel, fontsize=11)
    ax.set_ylabel(ylabel, fontsize=11)
    ax.set_xticks(x)
    ax.set_xticklabels(paper_types, rotation=45, ha='right')

    # Format y-axis to 3 decimal places
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: f"{val:.3f}"))
    
    if y_major_step is not None:
        ax.yaxis.set_major_locator(plt.MultipleLocator(y_major_step))
    if y_minor_step is not None:
        ax.yaxis.set_minor_locator(plt.MultipleLocator(y_minor_step))

    ax.legend(loc='upper center', ncol=3, bbox_to_anchor=(0.5, 1))
    ax.grid(True, linestyle='--', alpha=0.4, axis='y')
    plt.tight_layout()
    plt.show()


if __name__ == "__main__":
    # Example data: replace with actual measurements
    paper_types = ["BaseScheme", "proposedWithNoRecovery", "proposedWithRecovery"]
    enrollment = [3.96,4.10,4.10]
    authentication= [2.78,3.08,4.01]
    key_exchange= [2.36,2.36,2.36]

    plot_stacked_time_by_paper(
        paper_types,
        enrollment,
        authentication,
        key_exchange,
        title="Energy Consumption Breakdown by Paper Type",
        xlabel="Paper Type",
        ylabel="Energy Consumption (mJ)",
        y_major_step=4,
        y_minor_step=1,
    )
