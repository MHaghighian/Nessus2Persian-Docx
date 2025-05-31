import ast
import pprint

INPUT_FILE = "_nessus_vulns copy.py"
OUTPUT_FILE = "_nessus_vulns copy_rtl.py"
VAR_NAME = "vulns_rus"

RTL_KEYS = {'plugin_output', 'synopsis', 'solution', 'description'}

def add_rtl_to_selected_keys(data):
    if isinstance(data, dict):
        new_dict = {}
        for k, v in data.items():
            if k in RTL_KEYS and isinstance(v, str):
                if v.strip():
                    new_dict[k] = "\u202B" + v + "\u202C"
                else:
                    new_dict[k] = v
            else:
                new_dict[k] = add_rtl_to_selected_keys(v)
        return new_dict
    elif isinstance(data, list):
        return [add_rtl_to_selected_keys(i) for i in data]
    else:
        return data

def process_file(input_path, output_path, var_name=VAR_NAME):
    with open(input_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    start_idx = None
    brace_count = 0
    for i, line in enumerate(lines):
        if var_name in line and '=' in line:
            if '{' in line:
                start_idx = i
                brace_count += line.count('{') - line.count('}')
                break

    if start_idx is None:
        raise ValueError(f"متغیر {var_name} پیدا نشد.")

    end_idx = start_idx
    for j in range(start_idx + 1, len(lines)):
        brace_count += lines[j].count('{') - lines[j].count('}')
        if brace_count == 0:
            end_idx = j
            break

    dict_text = "".join(lines[start_idx:end_idx+1])
    dict_text = dict_text.split('=',1)[1].strip()

    vulns_dict = ast.literal_eval(dict_text)

    vulns_dict_rtl = add_rtl_to_selected_keys(vulns_dict)

    pretty_dict_str = pprint.pformat(vulns_dict_rtl, width=120, indent=4, sort_dicts=False)

    before = "".join(lines[:start_idx])
    after = "".join(lines[end_idx+1:])
    new_var_def_line = f"{var_name} = {pretty_dict_str}\n"

    output_text = before + new_var_def_line + after

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(output_text)

    print(f"فایل پردازش شده و در '{output_path}' ذخیره شد.")

if __name__ == "__main__":
    process_file(INPUT_FILE, OUTPUT_FILE)
