import re
import os
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, numbers

def parse_metrics_from_file(log_file_path):
    """
    Parses 'Full Total Energy Consumed', 'Time CPU' (Full Scheme),
    'Mutual Total Energy Consumed', and 'Mutual Time CPU' (Mutual Auth) from a single log file.
    """
    full_scheme_energies = []
    full_scheme_cpu_times = []  # From "Time CPU:" in FULL_SCHEME block
    mutual_auth_energies = []
    mutual_auth_cpu_times = []  # From "Mutual Time CPU:" or fallback "Time CPU:" in MUTUAL_AUTH block

    # Regex patterns for block headers
    full_scheme_header_pattern = re.compile(r"FULL SCHEME \(Registration \+ MA\) - ENERGY METRICS")
    mutual_auth_header_pattern = re.compile(r"Scheme2 MUTUAL AUTHENTICATION PHASE - ENERGY METRICS")
    
    # Energy patterns
    full_energy_pattern = re.compile(r"\[INFO: Client-Node\]\s+Full Total Energy Consumed:\s+([\d.]+)\s+mJ")
    mutual_energy_pattern = re.compile(r"\[INFO: Client-Node\]\s+Mutual Total Energy Consumed:\s+([\d.]+)\s+mJ")
    
    # CPU Time pattern for FULL SCHEME block (specifically "   Time CPU:")
    # Matches lines like: "[INFO: Client-Node]   Time CPU: 34078 ms,"
    full_scheme_cpu_pattern = re.compile(r"\[INFO: Client-Node\]\s+Time CPU:\s+(\d+)\s+ms,")
    
    # Specific CPU Time pattern for MUTUAL AUTH block (specifically "  Mutual Time CPU:")
    # Matches lines like: "[INFO: Client-Node]  Mutual Time CPU: 139 ms" (note: no comma at the end in user example)
    mutual_auth_specific_cpu_pattern = re.compile(r"\[INFO: Client-Node\]\s+Mutual Time CPU:\s+(\d+)\s+ms")
    # Generic "Time CPU:" pattern is the same as full_scheme_cpu_pattern, used as fallback for mutual auth.

    current_block = None  # None, "FULL_SCHEME", "MUTUAL_AUTH"

    try:
        with open(log_file_path, 'r') as f:
            for line in f:
                if full_scheme_header_pattern.search(line):
                    current_block = "FULL_SCHEME"
                    continue 
                elif mutual_auth_header_pattern.search(line):
                    current_block = "MUTUAL_AUTH"
                    continue

                if current_block == "FULL_SCHEME":
                    energy_match = full_energy_pattern.search(line)
                    if energy_match:
                        try:
                            full_scheme_energies.append(float(energy_match.group(1)))
                        except ValueError:
                            print(f"Warning (in {log_file_path} FS): Could not parse Full Scheme Energy: {line.strip()}")
                        # continue # Allow checking for CPU on the same line if format allows, though unlikely for these specific lines

                    # Full Scheme "Time CPU"
                    # This pattern should only match if it's NOT a "Mutual Time CPU" line.
                    # The block context handles this primarily.
                    cpu_match_fs = full_scheme_cpu_pattern.search(line)
                    if cpu_match_fs:
                        # Extra check to avoid mis-capturing a "Mutual Time CPU" line if it somehow appeared here
                        # and had a comma (which the specific mutual pattern doesn't expect based on user example).
                        # This is mostly a safeguard; block context is primary.
                        if "Mutual Time CPU:" not in line:
                            try:
                                full_scheme_cpu_times.append(int(cpu_match_fs.group(1)))
                            except ValueError:
                                print(f"Warning (in {log_file_path} FS): Could not parse Full Scheme CPU: {line.strip()}")
                        
                elif current_block == "MUTUAL_AUTH":
                    energy_match = mutual_energy_pattern.search(line)
                    if energy_match:
                        try:
                            mutual_auth_energies.append(float(energy_match.group(1)))
                        except ValueError:
                            print(f"Warning (in {log_file_path} MA): Could not parse Mutual Auth Energy: {line.strip()}")
                        # continue

                    # Mutual Auth CPU Time: Try specific "Mutual Time CPU:" first
                    cpu_match_ma_specific = mutual_auth_specific_cpu_pattern.search(line)
                    if cpu_match_ma_specific:
                        try:
                            mutual_auth_cpu_times.append(int(cpu_match_ma_specific.group(1)))
                        except ValueError:
                            print(f"Warning (in {log_file_path} MA): Could not parse Mutual Auth Specific CPU: {line.strip()}")
                    else:
                        # Fallback: Check for generic "Time CPU:" within MUTUAL_AUTH block (for 1.txt compatibility)
                        cpu_match_ma_generic = full_scheme_cpu_pattern.search(line) # Same as full_scheme_cpu_pattern
                        if cpu_match_ma_generic:
                            try:
                                mutual_auth_cpu_times.append(int(cpu_match_ma_generic.group(1)))
                            except ValueError:
                                print(f"Warning (in {log_file_path} MA): Could not parse Mutual Auth Generic CPU: {line.strip()}")
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"An error occurred while processing {log_file_path}: {e}")
    
    return full_scheme_energies, full_scheme_cpu_times, mutual_auth_energies, mutual_auth_cpu_times

if __name__ == "__main__":
    log_file_base_name = "{}.txt"
    num_simulations = 10
    output_excel_file = "simulation_results_detailed.xlsx" # Renamed for clarity

    # --- Initialize Excel Workbook and Sheet ---
    wb = Workbook()
    ws = wb.active
    ws.title = "Simulation Results"

    # --- Set Headers ---
    headers = [
        "55 Nodes", 
        "Number of Simulation", 
        "Avg Full Scheme Total Energy (mJ)", 
        "Avg Full Scheme Time CPU (ms)", # From "Time CPU:" in FULL_SCHEME block
        "Avg Mutual Auth Total Energy (mJ)",
        "Avg Mutual Auth Time CPU (ms)"  # From "Mutual Time CPU:" or fallback in MUTUAL_AUTH block
    ]
    ws.append(headers)

    # Style for headers
    header_font = Font(bold=True)
    for col_idx, header_text in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center")
    
    # Adjust column widths
    ws.column_dimensions['A'].width = 15
    ws.column_dimensions['B'].width = 22
    ws.column_dimensions['C'].width = 35
    ws.column_dimensions['D'].width = 35 
    ws.column_dimensions['E'].width = 35
    ws.column_dimensions['F'].width = 35

    # --- Data Processing and Excel Writing ---
    grand_total_full_energy_sum = 0.0
    grand_total_full_energy_points = 0
    grand_total_full_cpu_sum = 0
    grand_total_full_cpu_points = 0
    
    grand_total_mutual_energy_sum = 0.0
    grand_total_mutual_energy_points = 0
    grand_total_mutual_cpu_sum = 0
    grand_total_mutual_cpu_points = 0
    
    current_excel_row = 2 

    for i in range(1, num_simulations + 1):
        log_file = log_file_base_name.format(i)
        
        sim_avg_full_energy = None
        sim_avg_full_cpu = None
        sim_avg_mutual_energy = None
        sim_avg_mutual_cpu = None
        
        ws.cell(row=current_excel_row, column=1, value="") 
        ws.cell(row=current_excel_row, column=2, value=i)

        if not os.path.exists(log_file):
            print(f"File not found: {log_file}. Skipping.")
            ws.cell(row=current_excel_row, column=3, value="N/A (File Missing)")
            ws.cell(row=current_excel_row, column=4, value="N/A (File Missing)")
            ws.cell(row=current_excel_row, column=5, value="N/A (File Missing)")
            ws.cell(row=current_excel_row, column=6, value="N/A (File Missing)")
            current_excel_row += 1
            continue

        full_energies, full_cpus, mutual_energies, mutual_cpus = parse_metrics_from_file(log_file)

        if full_energies:
            file_total_full_energy = sum(full_energies)
            sim_avg_full_energy = file_total_full_energy / len(full_energies)
            grand_total_full_energy_sum += file_total_full_energy
            grand_total_full_energy_points += len(full_energies)
        
        if full_cpus:
            file_total_full_cpu = sum(full_cpus)
            sim_avg_full_cpu = file_total_full_cpu / len(full_cpus)
            grand_total_full_cpu_sum += file_total_full_cpu
            grand_total_full_cpu_points += len(full_cpus)

        if mutual_energies:
            file_total_mutual_energy = sum(mutual_energies)
            sim_avg_mutual_energy = file_total_mutual_energy / len(mutual_energies)
            grand_total_mutual_energy_sum += file_total_mutual_energy
            grand_total_mutual_energy_points += len(mutual_energies)

        if mutual_cpus:
            file_total_mutual_cpu = sum(mutual_cpus)
            sim_avg_mutual_cpu = file_total_mutual_cpu / len(mutual_cpus)
            grand_total_mutual_cpu_sum += file_total_mutual_cpu
            grand_total_mutual_cpu_points += len(mutual_cpus)

        # Write data to Excel
        cell_fs_e = ws.cell(row=current_excel_row, column=3)
        if sim_avg_full_energy is not None:
            cell_fs_e.value = sim_avg_full_energy
            cell_fs_e.number_format = '0.000'
        else:
            cell_fs_e.value = "N/A"
        
        cell_fs_cpu = ws.cell(row=current_excel_row, column=4)
        if sim_avg_full_cpu is not None:
            cell_fs_cpu.value = sim_avg_full_cpu
            cell_fs_cpu.number_format = '0.000'
        else:
            cell_fs_cpu.value = "N/A"

        cell_ma_e = ws.cell(row=current_excel_row, column=5)
        if sim_avg_mutual_energy is not None:
            cell_ma_e.value = sim_avg_mutual_energy
            cell_ma_e.number_format = '0.000'
        else:
            cell_ma_e.value = "N/A"

        cell_ma_cpu = ws.cell(row=current_excel_row, column=6)
        if sim_avg_mutual_cpu is not None:
            cell_ma_cpu.value = sim_avg_mutual_cpu
            cell_ma_cpu.number_format = '0.000'
        else:
            cell_ma_cpu.value = "N/A"
            
        current_excel_row += 1

    # --- Write TOTAL AVG row ---
    ws.cell(row=current_excel_row, column=1, value="") 
    total_avg_label_cell = ws.cell(row=current_excel_row, column=2, value="TOTAL AVG")
    total_avg_label_cell.font = Font(bold=True)
    total_avg_label_cell.alignment = Alignment(horizontal="right")

    cell_total_fs_e = ws.cell(row=current_excel_row, column=3)
    if grand_total_full_energy_points > 0:
        overall_avg_full_energy = grand_total_full_energy_sum / grand_total_full_energy_points
        cell_total_fs_e.value = overall_avg_full_energy
        cell_total_fs_e.number_format = '0.000'
    else:
        cell_total_fs_e.value = "N/A"
    cell_total_fs_e.font = Font(bold=True)

    cell_total_fs_cpu = ws.cell(row=current_excel_row, column=4)
    if grand_total_full_cpu_points > 0:
        overall_avg_full_cpu = grand_total_full_cpu_sum / grand_total_full_cpu_points
        cell_total_fs_cpu.value = overall_avg_full_cpu
        cell_total_fs_cpu.number_format = '0.000'
    else:
        cell_total_fs_cpu.value = "N/A"
    cell_total_fs_cpu.font = Font(bold=True)

    cell_total_ma_e = ws.cell(row=current_excel_row, column=5)
    if grand_total_mutual_energy_points > 0:
        overall_avg_mutual_energy = grand_total_mutual_energy_sum / grand_total_mutual_energy_points
        cell_total_ma_e.value = overall_avg_mutual_energy
        cell_total_ma_e.number_format = '0.000'
    else:
        cell_total_ma_e.value = "N/A"
    cell_total_ma_e.font = Font(bold=True)
    
    cell_total_ma_cpu = ws.cell(row=current_excel_row, column=6)
    if grand_total_mutual_cpu_points > 0:
        overall_avg_mutual_cpu = grand_total_mutual_cpu_sum / grand_total_mutual_cpu_points
        cell_total_ma_cpu.value = overall_avg_mutual_cpu
        cell_total_ma_cpu.number_format = '0.000'
    else:
        cell_total_ma_cpu.value = "N/A"
    cell_total_ma_cpu.font = Font(bold=True)

    # --- Save the Excel file ---
    try:
        wb.save(output_excel_file)
        print(f"\nResults successfully written to {output_excel_file}")
    except Exception as e:
        print(f"Error saving Excel file: {e}")