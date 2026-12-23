
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash
)
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import os

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "change-this-development-secret"
)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///iot_scanner.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


# ---------------- DATABASE MODELS ----------------

class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(50), nullable=False)
    device_type = db.Column(db.String(50))
    manufacturer = db.Column(db.String(100))
    model = db.Column(db.String(100))
    firmware = db.Column(db.String(100))

    # Administrator-verified configuration
    default_credentials = db.Column(db.Boolean, default=False)
    firmware_current = db.Column(db.Boolean, default=True)
    management_https = db.Column(db.Boolean, default=True)

    # Comma-separated observed ports and unnecessary services
    open_ports = db.Column(db.String(200), default="")
    unnecessary_services = db.Column(db.String(200), default="")

    cve_id = db.Column(db.String(50), default="")
    cve_severity = db.Column(db.String(20), default="High")

    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_date = db.Column(db.DateTime, default=datetime.utcnow)
    devices_scanned = db.Column(db.Integer, default=0)
    vulnerabilities_found = db.Column(db.Integer, default=0)
    status = db.Column(db.String(30), default="Completed")


class Finding(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    scan_id = db.Column(db.Integer, db.ForeignKey("scan.id"))
    device_id = db.Column(db.Integer, db.ForeignKey("device.id"))

    title = db.Column(db.String(200))
    description = db.Column(db.Text)
    severity = db.Column(db.String(20))
    cve_id = db.Column(db.String(50), default="")
    remediation = db.Column(db.Text)

    status = db.Column(db.String(20), default="Open")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    device = db.relationship("Device")


# ---------------- VULNERABILITY ASSESSMENT ----------------

def assess_device(device, scan_id):

    findings = []

    def add_finding(title, description, severity,
                    remediation, cve=""):

        findings.append(
            Finding(
                scan_id=scan_id,
                device_id=device.id,
                title=title,
                description=description,
                severity=severity,
                cve_id=cve,
                remediation=remediation
            )
        )

    # 1. Default credentials
    if device.default_credentials:

        add_finding(
            "Factory Default Credentials",
            "Administrator-confirmed factory credentials remain enabled.",
            "Critical",
            "Change the default administrator username and password. "
            "Use a unique password and enable MFA if supported."
        )

    # 2. Outdated firmware
    if not device.firmware_current:

        severity = device.cve_severity or "High"

        add_finding(
            "Outdated Firmware",
            "The installed firmware has been marked as outdated. "
            "Verify the exact model and version against manufacturer advisories.",
            severity,
            "Back up the device configuration. Obtain firmware from "
            "the official manufacturer, verify its integrity, install "
            "during an approved maintenance window, and verify the version.",
            device.cve_id
        )

    # 3. Telnet
    ports = [
        p.strip() for p in device.open_ports.split(",")
        if p.strip()
    ]

    if "23" in ports:

        add_finding(
            "Telnet Service Exposed",
            "Telnet port 23 is reported as open. Telnet does not "
            "provide encrypted management communication.",
            "High",
            "Disable Telnet through the device administration interface. "
            "Use a secure management method if required."
        )

    # 4. SSH
    if "22" in ports:

        add_finding(
            "SSH Service Exposed",
            "SSH port 22 is reported as open. Its presence alone "
            "does not prove a vulnerability.",
            "Medium",
            "Verify that SSH is required. Restrict access to trusted "
            "management devices and use secure authentication."
        )

    # 5. HTTP management interface
    if "80" in ports and not device.management_https:

        add_finding(
            "Unencrypted Management Interface",
            "HTTP management is reported without HTTPS protection.",
            "High",
            "Enable HTTPS management using a trusted certificate "
            "where supported. Disable HTTP management if possible."
        )

    # 6. Other unnecessary services
    services = [
        s.strip() for s in device.unnecessary_services.split(",")
        if s.strip()
    ]

    for service in services:

        add_finding(
            "Unnecessary Service: " + service,
            "Administrator-reported unnecessary service.",
            "Medium",
            "Disable the service through the official device settings "
            "if it is not required for normal operation."
        )

    # 7. CVE reference validation reminder
    if device.cve_id and not device.firmware_current:

        if not any(f.cve_id == device.cve_id for f in findings):
            add_finding(
                "Known CVE Requires Review",
                "A CVE reference was supplied. Confirm applicability "
                "to this exact model and firmware version.",
                device.cve_severity,
                "Check the official CVE record and manufacturer advisory "
                "before applying the recommended security update.",
                device.cve_id
            )

    return findings


# ---------------- DASHBOARD ----------------

@app.route("/")
def dashboard():

    devices = Device.query.order_by(Device.id.desc()).all()

    findings = Finding.query.all()

    scans = Scan.query.order_by(
        Scan.id.desc()
    ).limit(5).all()

    total_devices = len(devices)

    open_findings = Finding.query.filter_by(status="Open").all()

    critical = sum(1 for f in open_findings if f.severity == "Critical")
    high = sum(1 for f in open_findings if f.severity == "High")
    medium = sum(1 for f in open_findings if f.severity == "Medium")
    low = sum(1 for f in open_findings if f.severity == "Low")

    secure_devices = sum(
        1 for d in devices
        if not any(
            f.device_id == d.id and f.status == "Open"
            for f in open_findings
        )
    )

    return render_template(
        "dashboard.html",
        devices=devices,
        scans=scans,
        total_devices=total_devices,
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        secure_devices=secure_devices
    )


# ---------------- DEVICE MANAGEMENT ----------------

@app.route("/devices")
def devices():

    all_devices = Device.query.order_by(Device.id.desc()).all()

    return render_template(
        "devices.html",
        devices=all_devices
    )


@app.route("/add_device", methods=["POST"])
def add_device():

    device = Device(
        name=request.form["name"],
        ip_address=request.form["ip_address"],
        device_type=request.form["device_type"],
        manufacturer=request.form["manufacturer"],
        model=request.form.get("model", ""),
        firmware=request.form["firmware"],

        default_credentials=(
            request.form.get("default_credentials") == "yes"
        ),

        firmware_current=(
            request.form.get("firmware_current") == "yes"
        ),

        management_https=(
            request.form.get("management_https") == "yes"
        ),

        open_ports=request.form.get("open_ports", ""),
        unnecessary_services=request.form.get(
            "unnecessary_services", ""
        ),

        cve_id=request.form.get("cve_id", ""),
        cve_severity=request.form.get("cve_severity", "High")
    )

    db.session.add(device)
    db.session.commit()

    flash("Device registered successfully.")

    return redirect(url_for("devices"))


# ---------------- SCAN FUNCTION ----------------

@app.route("/run_scan", methods=["POST"])
def run_scan():

    devices = Device.query.all()

    if not devices:
        flash("Register at least one device before assessing.")
        return redirect(url_for("dashboard"))

    scan = Scan(
        devices_scanned=len(devices),
        vulnerabilities_found=0,
        status="Completed"
    )

    db.session.add(scan)
    db.session.flush()

    total = 0

    for device in devices:

        new_findings = assess_device(device, scan.id)

        for finding in new_findings:
            db.session.add(finding)
            total += 1

    scan.vulnerabilities_found = total

    db.session.commit()

    flash("Security assessment completed successfully.")

    return redirect(url_for("dashboard"))


# ---------------- VULNERABILITY MANAGEMENT ----------------

@app.route("/vulnerabilities")
def vulnerabilities():

    findings = Finding.query.order_by(
        Finding.id.desc()
    ).all()

    return render_template(
        "vulnerabilities.html",
        findings=findings
    )


@app.route("/remediate/<int:id>", methods=["POST"])
def remediate(id):

    finding = db.session.get(Finding, id)

    if finding:
        finding.status = "Fixed"
        db.session.commit()

        flash("Finding marked as remediated. Verify with a new assessment.")

    return redirect(url_for("vulnerabilities"))


# ---------------- SCAN HISTORY ----------------

@app.route("/history")
def history():

    scans = Scan.query.order_by(
        Scan.id.desc()
    ).all()

    return render_template(
        "history.html",
        scans=scans
    )


# ---------------- DATABASE INITIALIZATION ----------------

with app.app_context():
    db.create_all()


# ---------------- START APPLICATION ----------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
