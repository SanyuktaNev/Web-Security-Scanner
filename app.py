from datetime import datetime
import os
from flask_migrate import Migrate

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    send_file,
    flash
)

from flask_sqlalchemy import SQLAlchemy

# Import all scanner modules
from scanner.crawler import crawl_website
from scanner.headers import analyze_headers, analyze_cookies, analyze_cors
from scanner.forms import get_forms
from scanner.sqli import test_sql_injection
from scanner.xss import test_xss
from scanner.csrf import test_csrf
from scanner.ssl_tls import check_ssl_tls
from scanner.sensitive_files import check_sensitive_files
from scanner.open_redirect import test_open_redirect
from scanner.info_disclosure import check_info_disclosure
from scanner.report import generate_report, get_summary

app = Flask(__name__)
app.secret_key = "your-secret-key-change-this-in-production"

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
migrate = Migrate(app, db)




class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(500), nullable=False)
    high = db.Column(db.Integer, default=0)
    medium = db.Column(db.Integer, default=0)
    low = db.Column(db.Integer, default=0)
    critical = db.Column(db.Integer, default=0)
    info = db.Column(db.Integer, default=0)
    scan_time = db.Column(db.DateTime, default=datetime.utcnow)
    findings = db.relationship("Finding", backref="scan", lazy=True, cascade="all, delete-orphan")


class Finding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    severity = db.Column(db.String(20))
    issue = db.Column(db.String(500))
    url = db.Column(db.String(500))
    finding_type = db.Column(db.String(50))
    scan_id = db.Column(db.Integer, db.ForeignKey("scan.id"))




def run_full_scan(target_url, max_depth=2, max_urls=50):
    """
    Run a complete security scan on the target URL.
    Returns (findings_list, discovered_urls).
    """
    all_findings = []
    discovered_urls = []

    
    try:
        discovered_urls = crawl_website(target_url, max_depth=max_depth, max_urls=max_urls)
    except Exception as e:
        all_findings.append({
            "severity": "Info",
            "issue": f"Crawl error: {str(e)}",
            "url": target_url,
            "type": "crawl"
        })

    
    if target_url not in discovered_urls:
        discovered_urls.insert(0, target_url)

   
    for url in discovered_urls:
        try:
            
            forms = get_forms(url)

            header_findings = analyze_headers(url)
            all_findings.extend(header_findings)

            
            cookie_findings = analyze_cookies(url)
            all_findings.extend(cookie_findings)

          
            cors_findings = analyze_cors(url)
            all_findings.extend(cors_findings)

            
            sqli_findings = test_sql_injection(url, forms=forms)
            all_findings.extend(sqli_findings)

            xss_findings = test_xss(url, forms=forms)
            all_findings.extend(xss_findings)

            csrf_findings = test_csrf(url, forms=forms)
            all_findings.extend(csrf_findings)

            redirect_findings = test_open_redirect(url)
            all_findings.extend(redirect_findings)

            
            info_findings = check_info_disclosure(url)
            all_findings.extend(info_findings)

        except Exception as e:
            all_findings.append({
                "severity": "Info",
                "issue": f"Scan error for {url}: {str(e)}",
                "url": url,
                "type": "scan_error"
            })

    try:
        ssl_findings = check_ssl_tls(target_url)
        all_findings.extend(ssl_findings)
    except Exception:
        pass

   
    try:
        sensitive_findings = check_sensitive_files(target_url)
        all_findings.extend(sensitive_findings)
    except Exception:
        pass

   
    seen = set()
    unique_findings = []
    for f in all_findings:
        key = (f.get("issue", ""), f.get("url", ""))
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    return unique_findings, discovered_urls




@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if not url:
            flash("Please enter a URL", "error")
            return render_template("index.html")

       
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        
        all_findings, discovered_urls = run_full_scan(url)

        summary = get_summary(all_findings)
        high = summary["high"]
        medium = summary["medium"]
        low = summary["low"]
        critical = summary["critical"]
        info = summary["info"]

        
        scan = Scan(
            target_url=url,
            high=high,
            medium=medium,
            low=low,
            critical=critical,
            info=info
        )
        db.session.add(scan)
        db.session.commit()

        for finding in all_findings:
            finding_record = Finding(
                severity=finding.get("severity", "Low"),
                issue=finding.get("issue", ""),
                url=finding.get("url", ""),
                finding_type=finding.get("type", "unknown"),
                scan_id=scan.id
            )
            db.session.add(finding_record)

        db.session.commit()

        
        report_dir = os.path.join(app.root_path, "reports")
        os.makedirs(report_dir, exist_ok=True)
        report_filename = os.path.join(report_dir, f"scan_report_{scan.id}.txt")
        generate_report(all_findings, report_filename, url)

        return render_template(
            "results.html",
            target=url,
            findings=all_findings,
            urls=discovered_urls,
            high=high,
            medium=medium,
            low=low,
            critical=critical,
            info=info,
            scan_id=scan.id
        )

    return render_template("index.html")


@app.route("/history")
def history():
    scans = Scan.query.order_by(Scan.id.desc()).all()
    return render_template("history.html", scans=scans)


@app.route("/scan/<int:scan_id>")
def scan_details(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    return render_template("scan_details.html", scan=scan)


@app.route("/download/<int:scan_id>")
def download_report(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    report_path = os.path.join(app.root_path, "reports", f"scan_report_{scan.id}.txt")

    if os.path.exists(report_path):
        return send_file(report_path, as_attachment=True, download_name=f"security_scan_{scan.id}.txt")
    else:
        flash("Report file not found", "error")
        return redirect(url_for("scan_details", scan_id=scan_id))


@app.route("/delete/<int:scan_id>", methods=["POST"])
def delete_scan(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    db.session.delete(scan)
    db.session.commit()

    
    report_path = os.path.join(app.root_path, "reports", f"scan_report_{scan.id}.txt")
    if os.path.exists(report_path):
        os.remove(report_path)

    flash("Scan deleted successfully", "success")
    return redirect(url_for("history"))



if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True, host="0.0.0.0", port=5000)