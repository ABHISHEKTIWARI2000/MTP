import re
from collections import defaultdict
import os # For checking if files exist

def parse_simulation_log(filepath):
    """
    Parses a single simulation log file to extract CPU and energy metrics per node.
    """
    node_metrics = defaultdict(lambda: defaultdict(list))
    regex_patterns = {
        "mutual_cpu_time": re.compile(r"Mutual Time CPU:\s*(\d+\.?\d*)\s*ms"),
        "mutual_total_energy": re.compile(r"Mutual Total Energy Consumed:\s*(\d+\.?\d*)\s*mJ"),
        "full_cpu_time": re.compile(r"Full Time CPU:\s*(\d+\.?\d*)\s*ms"),
        "full_total_energy": re.compile(r"Full Total Energy Consumed:\s*(\d+\.?\d*)\s*mJ"),
        "witness_cpu_time": re.compile(r"Witness Update Phase Time CPU:\s*(\d+\.?\d*)\s*ms"),
        "witness_total_energy": re.compile(r"Witness Update Phase Total Energy Consumed:\s*(\d+\.?\d*)\s*mJ"),
    }
    id_pattern = re.compile(r"\bID:(\d+)\b")

    with open(filepath, 'r') as f:
        for line_number, line in enumerate(f, 1):
            id_match = id_pattern.search(line)
            if not id_match:
                continue
            current_node_id = id_match.group(1)

            if "[INFO: Client-Node]" in line:
                for metric_key, pattern in regex_patterns.items():
                    match = pattern.search(line)
                    if match:
                        try:
                            value = float(match.group(1))
                            node_metrics[current_node_id][metric_key].append(value)
                        except ValueError:
                            print(f"Warning (File: {filepath}, Line: {line_number}): Could not convert value for {metric_key} in line: {line.strip()}")
    return node_metrics

def calculate_averages_for_file(node_metrics):
    """
    Calculates per-node averages and then overall averages for a single file's metrics.
    Returns only the overall averages for the file.
    """
    per_node_averages = defaultdict(dict)
    metric_keys = [
        "mutual_cpu_time", "mutual_total_energy",
        "full_cpu_time", "full_total_energy",
        "witness_cpu_time", "witness_total_energy",
    ]

    for node_id, metrics_data in node_metrics.items():
        for key in metric_keys:
            values = metrics_data.get(key, [])
            if values:
                per_node_averages[node_id][key] = sum(values) / len(values)

    file_overall_sums = defaultdict(float)
    file_overall_counts = defaultdict(int)

    for node_id in per_node_averages:
        for key in metric_keys:
            if key in per_node_averages[node_id]:
                file_overall_sums[key] += per_node_averages[node_id][key]
                file_overall_counts[key] += 1
    
    file_overall_averages = {}
    for key in metric_keys:
        if file_overall_counts[key] > 0:
            file_overall_averages[key] = file_overall_sums[key] / file_overall_counts[key]
        else:
            file_overall_averages[key] = None # Use None for missing data in a file
    return file_overall_averages


if __name__ == "__main__":
    num_files = 10
    all_files_overall_averages = [] # List to store overall_avg dict from each file

    metric_display_names = {
        "mutual_cpu_time": "Mutual Time CPU",
        "mutual_total_energy": "Mutual Total Energy Consumed",
        "full_cpu_time": "Full Time CPU",
        "full_total_energy": "Full Total Energy Consumed",
        "witness_cpu_time": "Witness Update Phase Time CPU",
        "witness_total_energy": "Witness Update Phase Total Energy Consumed",
    }
    metric_keys = list(metric_display_names.keys())


    for i in range(1, num_files + 1):
        log_filepath = f"{i}.txt"
        print(f"\n--- Processing File: {log_filepath} ---")

        if not os.path.exists(log_filepath):
            print(f"Error: File {log_filepath} not found. Skipping.")
            # Add a placeholder (None for all metrics) so grand average calculation isn't skewed
            # if we only want to average over files that *were* processed.
            # Or, we can skip adding anything and the grand average will be over fewer files.
            # For simplicity here, if a file is missing, we'll record None for its metrics.
            missing_file_metrics = {key: None for key in metric_keys}
            all_files_overall_averages.append(missing_file_metrics)
            continue

        try:
            extracted_metrics = parse_simulation_log(log_filepath)
            
            if not extracted_metrics:
                print(f"No metrics found in {log_filepath}. Adding N/A for this file's averages.")
                # Add a placeholder if no metrics are extracted from a file that exists
                na_file_metrics = {key: None for key in metric_keys}
                all_files_overall_averages.append(na_file_metrics)
                continue

            file_overall_avg = calculate_averages_for_file(extracted_metrics)
            all_files_overall_averages.append(file_overall_avg)

            print(f"Overall Averages for {log_filepath}:")
            for key, display_name in metric_display_names.items():
                avg_value = file_overall_avg.get(key)
                unit = "ms" if "time" in key else "mJ"
                if avg_value is not None:
                    print(f"  {display_name}: {avg_value:.3f} {unit}")
                else:
                    print(f"  {display_name}: N/A")
        
        except Exception as e:
            print(f"An error occurred while processing {log_filepath}: {e}")
            # Add a placeholder for this file as well in case of other errors
            error_file_metrics = {key: None for key in metric_keys}
            all_files_overall_averages.append(error_file_metrics)


    # --- Calculate Grand Average across all files ---
    if not all_files_overall_averages:
        print("\n\nNo data processed from any files. Cannot calculate grand averages.")
    else:
        grand_average_sums = defaultdict(float)
        grand_average_counts = defaultdict(int)

        for file_avg_data in all_files_overall_averages:
            for key in metric_keys:
                value = file_avg_data.get(key) # Use .get() in case a key is missing
                if isinstance(value, (int, float)): # Only sum up actual numbers
                    grand_average_sums[key] += value
                    grand_average_counts[key] += 1
        
        final_grand_averages = {}
        for key in metric_keys:
            if grand_average_counts[key] > 0:
                final_grand_averages[key] = grand_average_sums[key] / grand_average_counts[key]
            else:
                final_grand_averages[key] = "N/A"

        print("\n\n--- Grand Averages (Average of Overall Averages from Processed Files) ---")
        for key, display_name in metric_display_names.items():
            avg_value = final_grand_averages.get(key, "N/A")
            unit = "ms" if "time" in key else "mJ"
            if isinstance(avg_value, (int, float)):
                print(f"{display_name}: {avg_value:.3f} {unit}")
            else:
                print(f"{display_name}: {avg_value}")
        
        print(f"\n(Calculated based on {sum(1 for f_avg in all_files_overall_averages if any(f_avg.get(k) is not None for k in metric_keys))} files that yielded data)")