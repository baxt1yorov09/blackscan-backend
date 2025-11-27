from flask import Flask, render_template, request, send_file
from flask_cors import CORS   # <--- YANGI QATOR
import os, subprocess, datetime, zipfile, time

app = Flask(__name__)
CORS(app)                     # <--- YANGI QATOR (barcha saytlardan kirishga ruxsat)
os.makedirs("scans", exist_ok=True)

def run(cmd, timeout=180):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return "Ishladi", r.stdout + r.stderr
    except Exception as e:
        return "Xato/Vaqt", str(e)[:200]

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        target = request.form["target"].strip()
        if not target.startswith(("http://", "https://")):
            target = "http://" + target

        scan_id = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        folder = f"scans/{scan_id}"
        os.makedirs(folder, exist_ok=True)
        logs = {}

        logs["1. Nuclei"]     = run(f"nuclei -u {target} -severity critical,high,medium -silent -o {folder}/nuclei.txt")
        logs["2. Nikto"]      = run(f"nikto -h {target} -output {folder}/nikto.txt")
        logs["3. FFUF"]       = run(f"ffuf -u {target}/FUZZ -w /usr/share/wordlists/dirb/common.txt -fc 404 -t 50 -timeout 8 -silent")
        logs["4. SQLMap"]     = run(f'sqlmap -u "{target}" --batch --risk=1 --level=2 --threads=5 --random-agent')
        logs["5. DALFOX"]     = run(f"dalfox url {target} --skip-bav --silence -o {folder}/dalfox.txt")
        logs["6. COMMIX"]     = run(f"commix --url={target} --batch --output-file={folder}/commix.txt", timeout=300)
        logs["7. Gospider"]   = run(f"gospider -s {target} -d 2 -t 15 -c 10 --quiet -o {folder}/gospider")
        logs["8. Katana"]     = run(f"katana -u {target} -silent -headless -o {folder}/katana.txt")

        return render_template("index.html", logs=logs, target=target, scan_id=scan_id)

    return render_template("index.html")

@app.route("/download/<scan_id>")
def download(scan_id):
    zip_path = f"scans/{scan_id}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(f"scans/{scan_id}"):
            for file in files:
                zf.write(os.path.join(root, file), os.path.relpath(os.path.join(root, file), "scans"))
    return send_file(zip_path, as_attachment=True, download_name=f"BlackScan_{scan_id}.zip")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
