import re

def extract_values(file_path):
    with open(file_path, 'r') as file:
        log_data = file.read()

    # Extract Energy CPU values (in mJ)
    energy_values = list(map(float, re.findall(r'Energy CPU: ([\d.]+) mJ', log_data)))

    # Extract Time CPU values (in ms)
    time_values = list(map(int, re.findall(r'Time CPU: (\d+) ms', log_data)))

    return energy_values, time_values

def calculate_average(values):
    return sum(values) / 4 if values else 0.0

if __name__ == "__main__":
    log_file = "CPUlog.txt"  # replace with your actual file name if different

    energy_values, time_values = extract_values(log_file)

    avg_energy = calculate_average(energy_values)
    avg_time = calculate_average(time_values)

    print(f"Total Energy CPU: {sum(energy_values):.3f} mJ")
    print(f"Average Energy CPU: {avg_energy:.3f} mJ")
    print(f"Total Time CPU: {sum(time_values)} ms")
    print(f"Average Time CPU: {avg_time:.2f} ms")

