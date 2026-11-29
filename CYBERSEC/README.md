# CYBERSEC — Cybersecurity Incident & Threat Intelligence Platform

CYBERSEC is a web application designed to help organizations manage their assets, vulnerabilities, and security incidents. It provides role-based access, incident tracking, analyst assignments, and security reports.

**Technologies:** HTML, CSS, JavaScript, Django, PHP, MySQL.

## Features

- User authentication with Admin, Manager, and Analyst roles.
- Dashboard displaying cybersecurity information.
- Asset, vulnerability, and incident management.
- Incident assignments and status tracking.
- Security event records and reports.

## How to Run Locally

### 1. Database
1. Start **Apache** and **MySQL** in XAMPP.
2. Open `http://localhost/phpmyadmin/`.
3. Import `database/project.sql`.

### 2. Django Website

Open the `CYBERSEC` folder in VS Code and run these commands in PowerShell:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python manage.py runserver
```

Open `http://127.0.0.1:8000/` in your browser.

### 3. PHP Reports

1. Copy the files from `php/` into `C:\xampp\htdocs\cybersec_php\`.
2. Copy `config.example.php` and rename the copy to `config.local.php`.
3. Access the reports through the **Security Reports** page on the Django website.

## Test Accounts

| Role | Email | Password |
|---|---|---|
| Admin | `4412114@upm.edu.sa` | `12345Raghad%` |
| Manager | `R.su2004@gmail.com` | `12345Jody@` |
| Analyst | `ramy@999.com` | `Ramy@12345` |

**Registration code:** `team-invite-2026`
