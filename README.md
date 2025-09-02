# S.O.A.L. - SECNORA OWASP ASVS LAB

This is a web application that provides a dynamic filtering and selection interface for the OWASP Application Security Verification Standard (ASVS).

The application automatically fetches the latest ASVS data from the official OWASP GitHub repository and allows users to filter, select, and export security requirements.

## Features

-   **Automatic Data Updates**: Fetches the ASVS data from a remote CSV file daily using a background scheduler. No manual file updates needed.
-   **Dynamic Filtering**: Filter requirements by Level (L1, L2, L3), Category, Sub Category, and Control.
-   **Vulnerability Assessment**: Add vulnerability details, descriptions, remediation steps, and severity ratings.
-   **Save Selections**: Group and save multiple findings.
-   **XML Export**: Export your saved findings into a structured XML file for reporting.
-   **Dark/Light Mode**: Toggle between themes for user comfort.

## Project Structure


/
|-- app.py              # Main Flask application with scheduler
|-- update_data.py      # Script to fetch and process CSV data
|-- requirements.txt    # Python dependencies
|-- owasp_asvs.json     # Data file (created/updated automatically)
|-- /templates
|   |-- index.html      # Frontend HTML
|-- /static
|   |-- styles.css      # Custom CSS
|   |-- script.js       # Frontend JavaScript logic


## Setup and Installation

1.  **Clone the repository or create the files** as provided.

2.  **Create a virtual environment** (recommended):
    ```bash
    python -m venv venv
    source venv/bin/activate  # On Windows use `venv\Scripts\activate`
    ```

3.  **Install the dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

## How to Run

1.  **Start the Flask application**:
    ```bash
    python app.py
    ```

2.  On the first run, the application will automatically download the ASVS data and create the `owasp_asvs.json` file. This might take a few seconds.

3.  **Open your web browser** and navigate to:
    [http://127.0.0.1:5001](http://127.0.0.1:5001)

The application will now be running. The background scheduler will automatically check for and download new data every 24 hours.
