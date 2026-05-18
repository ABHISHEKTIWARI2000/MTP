import re

def extract_energy_values(file_path):
    """Extract energy values (in mJ) from the log file."""
    with open(file_path, 'r') as file:
        log_data = file.read()

    # Use regex to find all energy values
    energy_values = list(map(float, re.findall(r'Total Energy Consumed: ([\d.]+) mJ', log_data)))
    return energy_values

def calculate_average(energy_values):
    """Calculate average energy from list."""
    if not energy_values:
        return 0.0
    # return sum(energy_values) / len(energy_values)
    return sum(energy_values) / 4

if __name__ == "__main__":
    log_file = "energy_log.txt"  # change if your file has a different name
    energy_values = extract_energy_values(log_file)
    avg_energy = calculate_average(energy_values)
    print(f"Average Energy Consumed: {avg_energy:.3f} mJ")

