import requests
import pandas as pd
import json
import io
import os
import atexit
from flask import Flask, jsonify, render_template, request, send_file
from apscheduler.schedulers.background import BackgroundScheduler
import tempfile
from datetime import datetime
import html # <-- NEW: Import the html library for escaping

# --- Configuration ---
CSV_DATA_URL = "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv"
LOCAL_JSON_FILE = "owasp_asvs.json"

# --- Part 1: Data Fetching Logic ---

def fetch_and_process_data():
    """
    Fetches the CSV, correctly maps its columns to the required JSON structure, and saves it.
    """
    print("🔄 Attempting to fetch and process the latest data...")
    try:
        response = requests.get(CSV_DATA_URL, timeout=15)
        response.raise_for_status()

        df = pd.read_csv(io.StringIO(response.text))

        data_to_save = []
        for _, row in df.iterrows():
            level = row['L']
            
            new_item = {
                "Category": row['chapter_id'],
                "Verification Topic": row['chapter_name'],
                "Sub Category": row['section_id'],
                "Sub Topic": row['section_name'],
                "Control": row['req_id'],
                "Verification Description": row['req_description'],
                "L1": "Y" if level >= 1 else "N",
                "L2": "Y" if level >= 2 else "N",
                "L3": "Y" if level >= 3 else "N"
            }
            data_to_save.append(new_item)

        with open(LOCAL_JSON_FILE, 'w', encoding='utf-8') as f:
            json.dump(data_to_save, f, indent=2, ensure_ascii=False)
        
        print(f"✅ Success! Data has been updated and saved to '{LOCAL_JSON_FILE}'")

    except Exception as e:
        print(f"❌ ERROR during data fetch: {e}")

# --- Part 2: Flask Web Server ---

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/data')
def get_data():
    if not os.path.exists(LOCAL_JSON_FILE):
        return jsonify({"error": f"Data file '{LOCAL_JSON_FILE}' not found. It may be fetching for the first time."}), 404
    
    with open(LOCAL_JSON_FILE, 'r', encoding='utf-8') as f:
        data = json.load(f)
    return jsonify(data)

@app.route('/api/export/xml', methods=['POST'])
def export_xml():
    try:
        selections = request.json
        if not selections:
            return jsonify({'error': 'No data provided'}), 400

        xml_file_path = create_large_xml_file(selections)
        return send_file(xml_file_path, mimetype='application/xml', as_attachment=True, download_name=f'owasp_asvs_export_{datetime.now().strftime("%Y-%m-%d")}.xml')

    except Exception as e:
        print(f"Error during XML export: {e}") # Log the error for debugging
        return jsonify({'error': 'An internal error occurred during XML export.'}), 500

def wrap_with_cdata(text):
    if not text or not isinstance(text, str) or not text.strip(): return "<![CDATA[]]>"
    # Escape the closing CDATA sequence if it appears in the text
    safe_text = text.replace("]]>", "]]]]><![CDATA[>")
    return f"<![CDATA[{safe_text}]]>"

def create_large_xml_file(selections):
    """
    Creates an XML file from the selected data, with robust escaping for all fields.
    """
    temp_file = tempfile.NamedTemporaryFile(delete=False, mode='w', encoding='utf-8', newline='\n', suffix=".xml")
    
    with temp_file as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n<OWASP_ASVS_Results>\n')
        for idx, selection in enumerate(selections, start=1):
            for item in selection.get('items', []):
                # --- THIS SECTION IS NOW FIXED ---
                # Use html.escape() on all data to prevent invalid XML.
                # Use str() to prevent errors if data is not a string.
                def sanitize(key, data_source=item):
                    return html.escape(str(data_source.get(key, ""))).strip()

                f.write('  <Result>\n')
                f.write(f'    <selection index="{idx}">\n')
                f.write(f'      <Level>{sanitize("level", selection)}</Level>\n')
                f.write(f'      <Vulnerability_Name>{sanitize("vulnerabilityName", selection)}</Vulnerability_Name>\n')
                f.write(f'      <Category>{sanitize("Category")}</Category>\n')
                f.write(f'      <Sub_Category>{sanitize("Sub Category")}</Sub_Category>\n')
                f.write(f'      <Verification_Topic>{sanitize("Verification Topic")}</Verification_Topic>\n')
                f.write(f'      <Control>{sanitize("Control")}</Control>\n')
                f.write(f'      <Result>{sanitize("Result")}</Result>\n')
                f.write(f'      <Verification_Description>{sanitize("Verification Description")}</Verification_Description>\n')
                
                # CDATA is best for large, potentially complex user input fields
                f.write(f'      <Description>{wrap_with_cdata(selection.get("description", ""))}</Description>\n')
                f.write(f'      <Remediation>{wrap_with_cdata(selection.get("remediation", ""))}</Remediation>\n')
                f.write(f'      <Request>{wrap_with_cdata(selection.get("request", ""))}</Request>\n')
                f.write(f'      <Response>{wrap_with_cdata(selection.get("response", ""))}</Response>\n')
                
                f.write(f'      <Severity>{sanitize("severity", selection)}</Severity>\n')
                f.write(f'      <Impact>{sanitize("impact", selection)}</Impact>\n')
                f.write(f'      <Likelihood>{sanitize("likelihood", selection)}</Likelihood>\n')
                f.write(f'      <Timestamp>{sanitize("timestamp", selection)}</Timestamp>\n')
                f.write('    </selection>\n')
                f.write('  </Result>\n')
        f.write('</OWASP_ASVS_Results>\n')
        
    return temp_file.name

# --- Part 3: Main Execution and Automatic Scheduling ---

if __name__ == '__main__':
    fetch_and_process_data()

    scheduler = BackgroundScheduler()
    scheduler.add_job(func=fetch_and_process_data, trigger="interval", weeks=1)
    scheduler.start()

    atexit.register(lambda: scheduler.shutdown())

    app.run(debug=True, use_reloader=False)