import re

def calculate_average_metrics(log_file_path):
    """
    Calculates the average Total Energy Consumed and Time CPU from log entries
    related to 'Scheme2 MUTUAL AUTHENTICATION PHASE - ENERGY METRICS'.

    Args:
        log_file_path (str): The path to the log file.

    Returns:
        tuple: (average_energy, average_cpu_time) or (None, None) if no data found.
    """
    total_energies = []
    total_cpu_times = []

    # Regex to find the start of the relevant metrics block
    # and then capture the specific lines.
    # This approach is a bit more robust than trying to match everything at once.

    # Pattern to capture Total Energy Consumed
    energy_pattern = re.compile(r"\[INFO: Client-Node\]\s+Total Energy Consumed:\s+([\d.]+)\s+mJ")
    # Pattern to capture Time CPU (only the CPU part)
    cpu_time_pattern = re.compile(r"\[INFO: Client-Node\]\s+Time CPU:\s+(\d+)\s+ms,")

    try:
        with open(log_file_path, 'r') as f:
            # We will look for the "Scheme2 MUTUAL AUTHENTICATION PHASE" line
            # as a trigger, then expect the data lines shortly after.
            # However, the data lines themselves are quite specific.
            # Let's directly search for the data lines as they are unique enough.

            for line in f:
                energy_match = energy_pattern.search(line)
                if energy_match:
                    try:
                        energy = float(energy_match.group(1))
                        total_energies.append(energy)
                    except ValueError:
                        print(f"Warning: Could not parse energy from line: {line.strip()}")
                        continue # Skip to next line if parsing fails

                cpu_match = cpu_time_pattern.search(line)
                if cpu_match:
                    try:
                        cpu_time = int(cpu_match.group(1))
                        total_cpu_times.append(cpu_time)
                    except ValueError:
                        print(f"Warning: Could not parse CPU time from line: {line.strip()}")
                        continue # Skip to next line

    except FileNotFoundError:
        print(f"Error: File not found at {log_file_path}")
        return None, None
    except Exception as e:
        print(f"An error occurred: {e}")
        return None, None

    avg_energy = None
    avg_cpu_time = None

    if total_energies:
        avg_energy = sum(total_energies) / len(total_energies)
        print(f"\nFound {len(total_energies)} energy data points.")
        print(f"Individual Energies (mJ): {total_energies}")
    else:
        print("No 'Total Energy Consumed' data points found.")

    if total_cpu_times:
        avg_cpu_time = sum(total_cpu_times) / len(total_cpu_times)
        print(f"\nFound {len(total_cpu_times)} CPU time data points.")
        print(f"Individual CPU Times (ms): {total_cpu_times}")
    else:
        print("No 'Time CPU' data points found.")

    return avg_energy, avg_cpu_time

if __name__ == "__main__":
    log_file = "1.txt"  # Make sure '1.txt' is in the same directory or provide full path
    
    print(f"Processing log file: {log_file}")
    avg_energy, avg_cpu_time = calculate_average_metrics(log_file)

    if avg_energy is not None:
        print(f"\nAverage Total Energy Consumed: {avg_energy:.3f} mJ")
    if avg_cpu_time is not None:
        print(f"Average Time CPU: {avg_cpu_time:.3f} ms")

    if avg_energy is None and avg_cpu_time is None:
        print("No relevant metrics found to calculate averages.")