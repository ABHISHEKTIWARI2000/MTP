import re
import os
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, numbers

def parse_metrics_from_file(log_file_path):
    """
    Parses 'Total Energy Consumed' and 'Time CPU' from a single log file
    for IBA MUTUAL AUTHENTICATION PHASE.

    Args:
        log_file_path (str): The path to the log file.

    Returns:
        tuple: (list_of_energies, list_of_cpu_times)
    """
    energies = []
    cpu_times = []

    # Updated regex patterns for "IBA-Node"
    energy_pattern = re.compile(r"\[INFO: IBA-Node\s+\]\s+Total Energy Consumed:\s+([\d.]+)\s+mJ")
    cpu_time_pattern = re.compile(r"\[INFO: IBA-Node\s+\]\s+Time CPU:\s+(\d+)\s+ms,")
    # Pattern to identify the start of the relevant metric block
    # This helps to ensure we are parsing metrics from the correct phase.
    # We look for the line that signifies the start of IBA MUTUAL AUTHENTICATION PHASE metrics.
    # However, the actual data lines are more specific, so we'll use the specific patterns above.

    try:
        with open(log_file_path, 'r') as f:
            # We'll iterate and directly look for the energy and CPU time lines
            # as they are distinct enough with the "IBA-Node" prefix.
            for line in f:
                energy_match = energy_pattern.search(line)
                if energy_match:
                    try:
                        energies.append(float(energy_match.group(1)))
                    except ValueError:
                        print(f"Warning (in {log_file_path}): Could not parse energy: {line.strip()}")
                        continue

                cpu_match = cpu_time_pattern.search(line)
                if cpu_match:
                    try:
                        cpu_times.append(int(cpu_match.group(1)))
                    except ValueError:
                        print(f"Warning (in {log_file_path}): Could not parse CPU time: {line.strip()}")
                        continue
    except FileNotFoundError:
        # This will be handled by the main loop's print statement
        pass
    except Exception as e:
        print(f"An error occurred while processing {log_file_path}: {e}")
    
    return energies, cpu_times

if __name__ == "__main__":
    log_file_base_name = "{}.txt"
    num_simulations = 10
    output_excel_file = "simulation_results_iba.xlsx" # Changed filename slightly

    # --- Initialize Excel Workbook and Sheet ---
    wb = Workbook()
    ws = wb.active
    ws.title = "IBA Simulation Results" # Updated title

    # --- Set Headers ---
    headers = ["55 Nodes", "Number of Simulation", "Total Energy (mJ)", "CPU Time (ms)"]
    ws.append(headers)

    # Style for headers
    header_font = Font(bold=True)
    for col_idx, header_text in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center")
    
    ws.column_dimensions['A'].width = 15
    ws.column_dimensions['B'].width = 22
    ws.column_dimensions['C'].width = 22
    ws.column_dimensions['D'].width = 20

    # --- Data Processing and Excel Writing ---
    grand_total_energy_sum = 0.0
    grand_total_energy_points = 0
    grand_total_cpu_time_sum = 0
    grand_total_cpu_points = 0
    
    current_excel_row = 2 

    print("--- Individual File Results (IBA Scheme) ---")
    for i in range(1, num_simulations + 1):
        log_file = log_file_base_name.format(i)
        
        sim_avg_energy = None
        sim_avg_cpu = None
        
        print(f"\nProcessing log file: {log_file}...")
        
        if not os.path.exists(log_file):
            print(f"  File not found: {log_file}")
            ws.cell(row=current_excel_row, column=1, value="")
            ws.cell(row=current_excel_row, column=2, value=i)
            ws.cell(row=current_excel_row, column=3, value="N/A (File Missing)")
            ws.cell(row=current_excel_row, column=4, value="N/A (File Missing)")
            current_excel_row += 1
            continue

        energies_for_file, cpu_times_for_file = parse_metrics_from_file(log_file)

        if energies_for_file:
            sim_total_energy = sum(energies_for_file)
            sim_avg_energy = sim_total_energy / len(energies_for_file)
            grand_total_energy_sum += sim_total_energy
            grand_total_energy_points += len(energies_for_file)
            print(f"  Found {len(energies_for_file)} energy data points. Average: {sim_avg_energy:.3f} mJ")
        else:
            print(f"  No 'Total Energy Consumed' data points found for IBA MUTUAL AUTHENTICATION PHASE in {log_file}.")
        
        if cpu_times_for_file:
            sim_total_cpu = sum(cpu_times_for_file)
            sim_avg_cpu = sim_total_cpu / len(cpu_times_for_file)
            grand_total_cpu_time_sum += sim_total_cpu
            grand_total_cpu_points += len(cpu_times_for_file)
            print(f"  Found {len(cpu_times_for_file)} CPU time data points. Average: {sim_avg_cpu:.3f} ms")
        else:
            print(f"  No 'Time CPU' data points found for IBA MUTUAL AUTHENTICATION PHASE in {log_file}.")

        # Write data to Excel
        ws.cell(row=current_excel_row, column=1, value="")
        ws.cell(row=current_excel_row, column=2, value=i)
        
        energy_cell = ws.cell(row=current_excel_row, column=3)
        if sim_avg_energy is not None:
            energy_cell.value = sim_avg_energy
            energy_cell.number_format = '0.000'
        else:
            energy_cell.value = "N/A"
            
        cpu_cell = ws.cell(row=current_excel_row, column=4)
        if sim_avg_cpu is not None:
            cpu_cell.value = sim_avg_cpu
            cpu_cell.number_format = '0.000'
        else:
            cpu_cell.value = "N/A"
            
        current_excel_row += 1

    # --- Write TOTAL AVG row ---
    ws.cell(row=current_excel_row, column=1, value="")
    total_avg_label_cell = ws.cell(row=current_excel_row, column=2, value="TOTAL AVG")
    total_avg_label_cell.font = Font(bold=True)
    total_avg_label_cell.alignment = Alignment(horizontal="right")

    overall_avg_energy_cell = ws.cell(row=current_excel_row, column=3)
    if grand_total_energy_points > 0:
        overall_avg_energy = grand_total_energy_sum / grand_total_energy_points
        overall_avg_energy_cell.value = overall_avg_energy
        overall_avg_energy_cell.number_format = '0.000'
        overall_avg_energy_cell.font = Font(bold=True)
    else:
        overall_avg_energy_cell.value = "N/A"
        overall_avg_energy_cell.font = Font(bold=True)

    overall_avg_cpu_cell = ws.cell(row=current_excel_row, column=4)
    if grand_total_cpu_points > 0:
        overall_avg_cpu = grand_total_cpu_time_sum / grand_total_cpu_points
        overall_avg_cpu_cell.value = overall_avg_cpu
        overall_avg_cpu_cell.number_format = '0.000'
        overall_avg_cpu_cell.font = Font(bold=True)
    else:
        overall_avg_cpu_cell.value = "N/A"
        overall_avg_cpu_cell.font = Font(bold=True)

    # --- Save the Excel file ---
    try:
        wb.save(output_excel_file)
        print(f"\nResults successfully written to {output_excel_file}")
    except Exception as e:
        print(f"Error saving Excel file: {e}")